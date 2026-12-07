"""Access sets against a real database.

The scenario (``loadtest/access_set_scenario.py``) has nested cross-table
policies.  Every way of writing them must let every kind of session read,
update and insert exactly the same rows as the hand-written policies.
"""

import re
import typing
import unittest

import sqlalchemy as sa
import testing.postgresql
from alembic import autogenerate
from alembic import operations as alembic_operations
from alembic.operations import ops as alembic_ops_module
from alembic.runtime import migration
from sqlalchemy import orm

from loadtest import access_set_scenario as scenario
from rls import access_set
from rls import alembic_ops
from rls import create_policies
from rls import policy
from rls import register

SIZES = scenario.Sizes.for_accounts(600)
INSERT_ACCOUNTS = [1, 67, 77, 80, 81, 82, 100, 300]
HELPERS = 7  # access sets of the scenario with a database object each


def _start() -> tuple[testing.postgresql.Postgresql, sa.Engine]:
    postgresql = testing.postgresql.Postgresql(
        postgres_args="-h 127.0.0.1 -F -c logging_collector=off"
    )
    url = sa.make_url(postgresql.url()).set(drivername="postgresql+psycopg")
    engine = sa.create_engine(url)
    with engine.begin() as connection:
        scenario.create_schema(connection, SIZES)
    return postgresql, engine


def _all_visibility(engine: sa.Engine) -> dict[str, dict[str, typing.Any]]:
    with engine.connect() as connection:
        return {
            name: scenario.visibility(connection, settings, INSERT_ACCOUNTS)
            for name, settings in scenario.sessions().items()
        }


class EquivalenceTests(unittest.TestCase):
    postgresql: testing.postgresql.Postgresql
    engine: sa.Engine
    expected: dict[str, dict[str, typing.Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.postgresql, cls.engine = _start()
        with cls.engine.begin() as connection:
            scenario.apply_variant(connection, "baseline")
        cls.expected = _all_visibility(cls.engine)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.dispose()
        cls.postgresql.stop()

    def _apply(self, variant: str) -> None:
        with self.engine.begin() as connection:
            scenario.apply_variant(connection, variant)

    def test_the_scenario_exercises_every_rule(self) -> None:
        """Each session type sees something different, so equal results
        mean something."""
        e = self.expected
        self.assertEqual(e["unset"]["account.select"][0], 0)
        self.assertEqual(e["bypass"]["account.select"][0], SIZES.accounts)
        self.assertEqual(e["admin"]["note.select"][0], e["bypass"]["note.select"][0])
        self.assertLess(e["admin"]["note.update"][0], e["admin"]["note.select"][0])
        self.assertLess(e["provider"]["account.select"][0], SIZES.accounts // 5)
        self.assertEqual(e["big_provider"]["account.select"][0], SIZES.accounts)
        # Own account plus the two others of the chain; the guide.
        self.assertEqual(e["account"]["account.select"][0], 3)
        self.assertEqual(e["account"]["account.update"][0], 1)
        self.assertEqual(e["account"]["provider.select"][0], 1)
        # The linked account reads the account it acts for, may update it but
        # not the notes.
        self.assertEqual(e["linked"]["account.update"][0], 1)
        self.assertEqual(e["linked"]["note.select"][0], 3)
        self.assertEqual(e["linked"]["note.update"][0], 0)
        self.assertEqual(e["account_linked"]["account.select"][0], 4)
        self.assertEqual(e["account"]["note.insert"], (scenario.ACCOUNT,))

    def test_every_variant_matches_the_hand_written_policies(self) -> None:
        for variant in scenario.VARIANTS[1:]:
            with self.subTest(variant):
                self._apply(variant)
                actual = _all_visibility(self.engine)
                for session, expected in self.expected.items():
                    for key, value in expected.items():
                        self.assertEqual(
                            actual[session][key], value, f"{variant} {session} {key}"
                        )

    def _helpers(self) -> dict[str, tuple[str, str, bool, list[str] | None]]:
        """The access set helpers: name -> (kind, owner, security definer, config)."""
        with self.engine.connect() as connection:
            rows = connection.execute(
                sa.text(
                    "SELECT p.proname, 'function', pg_get_userbyid(p.proowner), "
                    "p.prosecdef, p.proconfig FROM pg_proc p "
                    "WHERE p.proname LIKE 'rls_access_set_%' "
                    "UNION ALL SELECT c.relname, 'view', pg_get_userbyid(c.relowner), "
                    "false, c.reloptions FROM pg_class c "
                    "WHERE c.relkind = 'v' AND c.relname LIKE 'rls_access_set_%'"
                )
            ).all()
        return {row[0]: tuple(row[1:]) for row in rows}  # type: ignore[misc]

    def test_helper_objects(self) -> None:
        self._apply("function")
        helpers = self._helpers()
        self.assertEqual(len(helpers), HELPERS)
        for kind, _, definer, config in helpers.values():
            self.assertEqual((kind, definer), ("function", False))
            self.assertEqual(config, ["search_path=pg_catalog, pg_temp"])

        self._apply("definer_function")
        self.assertTrue(all(h[2] for h in self._helpers().values()))

        self._apply("view_rls_owner")
        helpers = self._helpers()
        self.assertEqual(len(helpers), HELPERS)
        for kind, owner, _, options in helpers.values():
            self.assertEqual(kind, "view")
            self.assertEqual(owner, scenario.ACCESS_SET_RLS_OWNER)
            self.assertEqual(options, ["security_barrier=true"])

    def test_create_policies_can_run_again(self) -> None:
        self._apply("mixed")
        base = scenario.build("mixed")
        with self.engine.begin() as connection:
            create_policies.create_policies_no_commit(base, connection)
        self.assertEqual(len(self._helpers()), HELPERS)
        self.assertEqual(_all_visibility(self.engine), self.expected)

    def _scans(self, statement: str) -> int:
        with self.engine.connect() as connection, connection.begin() as transaction:
            scenario.set_session(connection, scenario.sessions()["provider"])
            plan = connection.execute(sa.text(f"EXPLAIN {statement}")).scalars().all()
            transaction.rollback()
        # Scans of the application's tables: the policies' tree.  (Not the
        # catalog lookups of the views' privilege checks, nor SubPlan
        # labels, which a large tree has few of.)
        return sum(bool(re.search(r" Scan .* on (?!pg_)", line)) for line in plan)

    def test_helpers_shrink_the_plan(self) -> None:
        """The plan, and the planning work, shrinks with a helper whose
        owner is not subject to RLS; a view owned by a role that is gets
        the whole tree back."""
        statement = "UPDATE account SET guide_id = guide_id WHERE id = 70"
        counts = {}
        for variant in ("baseline", "inline", "function", "view", "view_rls_owner"):
            self._apply(variant)
            counts[variant] = self._scans(statement)
        self.assertGreater(counts["baseline"], 10)
        # Inline access sets keep the whole tree (plus the unset-value checks).
        self.assertGreaterEqual(counts["inline"], counts["baseline"])
        self.assertLess(counts["function"] * 3, counts["baseline"])
        # The view variant replaces some of the policies' subqueries only.
        self.assertLess(counts["view"], counts["baseline"])
        self.assertGreater(counts["view_rls_owner"], counts["view"])


def _count_as_other(
    engine: sa.Engine, statement: str, session: str = "provider"
) -> int | str:
    """The count ``statement`` returns to access_set_other in ``session``,
    or "denied" if a view raised that it may not read its tables."""
    try:
        with engine.connect() as connection, connection.begin():
            scenario.set_session(connection, scenario.sessions()[session])
            connection.execute(sa.text("SET LOCAL ROLE access_set_other"))
            return connection.execute(sa.text(statement)).scalar_one()
    except sa.exc.DataError as error:
        if "permission denied for the tables access set" in str(error):
            return "denied"
        raise


class GrantTests(unittest.TestCase):
    """Roles need access to the helpers of the policies they are subject to."""

    postgresql: testing.postgresql.Postgresql
    engine: sa.Engine

    @classmethod
    def setUpClass(cls) -> None:
        cls.postgresql, cls.engine = _start()
        with cls.engine.begin() as connection:
            connection.execute(sa.text("CREATE ROLE access_set_other"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.dispose()
        cls.postgresql.stop()

    def _note_count(self, strategy: access_set.Strategy, grant_to: list[str]) -> int:
        provider_accounts = access_set.AccessSet.from_sqla(
            "grant_accounts",
            lambda provider: (
                sa.select(scenario.T_ACCOUNT_PRACTICE.c.account_id)
                .select_from(
                    scenario.T_ACCOUNT_PRACTICE.join(
                        scenario.T_PROVIDER_PRACTICE,
                        scenario.T_PROVIDER_PRACTICE.c.practice_id
                        == scenario.T_ACCOUNT_PRACTICE.c.practice_id,
                    )
                )
                .where(scenario.T_PROVIDER_PRACTICE.c.provider_id == provider)
            ),
            [scenario.PROVIDER_ID],
            strategy,
            grant_to=grant_to,
        )

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        register.table_policies(
            sa.Table("note", Base.metadata, sa.Column("account_id", sa.Integer)),
            [
                policy.Policy.from_sqla(
                    expr=lambda: provider_accounts.contains(
                        scenario.T_NOTE.c.account_id
                    ),
                    condition_args=[],
                    cmd=policy.Command.select,
                )
            ],
        )
        with self.engine.begin() as connection:
            scenario.drop_policies(connection)
            create_policies.create_policies_no_commit(Base, connection)
        with self.engine.connect() as connection, connection.begin():
            scenario.set_session(connection, scenario.sessions()["provider"])
            return connection.execute(sa.text("SELECT count(*) FROM note")).scalar_one()

    def test_views_need_table_wide_select_on_their_tables(self) -> None:
        """A view reads with its owner's privileges; a role granted it gets
        keys only if it may select from every table it reads, table-wide
        (as the inline subquery's columns would need)."""
        table = scenario.T_PROVIDER_PRACTICE
        used = access_set.AccessSet.from_sqla(
            "privileged",
            lambda provider: sa.select(table.c.practice_id).where(
                table.c.provider_id == provider
            ),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        with self.engine.begin() as connection:
            create_policies.create_access_set(connection, ddl)
        counts: list[int | str] = []
        try:
            for grant in (
                None,
                (
                    "GRANT SELECT (provider_id, practice_id) ON provider_practice "
                    "TO access_set_other"
                ),
                "GRANT SELECT ON provider_practice TO access_set_other",
            ):
                with self.engine.begin() as connection:
                    if grant:
                        connection.execute(sa.text(grant))
                counts.append(
                    _count_as_other(
                        self.engine, f"SELECT count(*) FROM {ddl.qualified_name}"
                    )
                )
        finally:
            with self.engine.begin() as connection:
                connection.execute(
                    sa.text("REVOKE ALL ON provider_practice FROM access_set_other")
                )
                connection.execute(sa.text(ddl.drop))
        self.assertEqual(counts[:2], ["denied", "denied"])
        self.assertGreater(typing.cast(int, counts[2]), 0)

    def test_negated_views_deny_roles_that_may_not_read_their_tables(self) -> None:
        """The view gives no keys to a role that may not read its tables;
        NOT contains() must not turn that into every row (the inline
        subquery would raise an error)."""
        table = scenario.T_PROVIDER_PRACTICE
        used = access_set.AccessSet.from_sqla(
            "denied_negated",
            lambda provider: sa.select(table.c.practice_id).where(
                table.c.provider_id == provider
            ),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
        )
        guarded = sa.table("negated_rows", sa.column("practice_id", sa.Integer))
        expr = str(
            sa.not_(used.contains(guarded.c.practice_id)).compile(
                dialect=policy._POSTGRES_DIALECT,
                compile_kwargs={"literal_binds": True},
            )
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        with self.engine.begin() as connection:
            create_policies.create_access_set(connection, ddl)
            for statement in (
                "CREATE TABLE negated_rows (practice_id int)",
                "INSERT INTO negated_rows SELECT generate_series(1, 5)",
                "ALTER TABLE negated_rows ENABLE ROW LEVEL SECURITY",
                f"CREATE POLICY negated ON negated_rows FOR SELECT USING ({expr})",
                "GRANT SELECT ON negated_rows TO access_set_other",
            ):
                connection.execute(sa.text(statement.replace(":", "\\:")))
        counts: list[int | str] = []
        try:
            for grant in (
                None,
                "GRANT SELECT ON provider_practice TO access_set_other",
            ):
                with self.engine.begin() as connection:
                    if grant:
                        connection.execute(sa.text(grant))
                # Also with the context unset: the view returns no keys to
                # anyone then, but must refuse the denied role first.
                for session in ("provider", "unset"):
                    counts.append(
                        _count_as_other(
                            self.engine, "SELECT count(*) FROM negated_rows", session
                        )
                    )
        finally:
            with self.engine.begin() as connection:
                connection.execute(sa.text("DROP TABLE negated_rows"))
                connection.execute(
                    sa.text("REVOKE ALL ON provider_practice FROM access_set_other")
                )
                connection.execute(sa.text(ddl.drop))
        # Denied: an error, as the inline subquery would raise.  Allowed:
        # the rows outside the provider's practices; unset, every row.
        self.assertEqual(counts[:2], ["denied", "denied"])
        self.assertGreater(typing.cast(int, counts[2]), 0)
        self.assertEqual(counts[3], 5)

    def test_negated_views_check_privileges_even_when_proven_empty(self) -> None:
        """Postgres skips a view whose query it proves empty (WHERE false,
        an empty IN), privilege check included; the policy checks too."""
        table = scenario.T_PROVIDER_PRACTICE
        used = access_set.AccessSet.from_sqla(
            "proven_empty",
            lambda provider: sa.select(table.c.practice_id).where(
                table.c.provider_id == provider, table.c.practice_id.in_([])
            ),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
        )
        guarded = sa.table("empty_rows", sa.column("practice_id", sa.Integer))
        expr = str(
            sa.not_(used.contains(guarded.c.practice_id)).compile(
                dialect=policy._POSTGRES_DIALECT,
                compile_kwargs={"literal_binds": True},
            )
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        with self.engine.begin() as connection:
            create_policies.create_access_set(connection, ddl)
            for statement in (
                "CREATE TABLE empty_rows (practice_id int)",
                "INSERT INTO empty_rows SELECT generate_series(1, 5)",
                "ALTER TABLE empty_rows ENABLE ROW LEVEL SECURITY",
                f"CREATE POLICY negated ON empty_rows FOR SELECT USING ({expr})",
                "GRANT SELECT ON empty_rows TO access_set_other",
            ):
                connection.execute(sa.text(statement.replace(":", "\\:")))
        try:
            counts = [
                _count_as_other(self.engine, "SELECT count(*) FROM empty_rows"),
            ]
            with self.engine.begin() as connection:
                connection.execute(
                    sa.text("GRANT SELECT ON provider_practice TO access_set_other")
                )
            counts.append(
                _count_as_other(self.engine, "SELECT count(*) FROM empty_rows")
            )
        finally:
            with self.engine.begin() as connection:
                connection.execute(sa.text("DROP TABLE empty_rows"))
                connection.execute(
                    sa.text("REVOKE ALL ON provider_practice FROM access_set_other")
                )
                connection.execute(sa.text(ddl.drop))
        # The empty set grants every row, but only to a role allowed to read.
        self.assertEqual(counts, ["denied", 5])

    def test_views_need_usage_on_the_schemas_of_their_tables(self) -> None:
        """SELECT on a table is not enough to read it without USAGE on its
        schema; the inline subquery would fail, so the view gives nothing."""
        hidden = sa.table(
            "hidden_keys",
            sa.column("owner", sa.Integer),
            sa.column("k", sa.Integer),
            schema="hidden_schema",
        )
        used = access_set.AccessSet.from_sqla(
            "in_hidden_schema",
            lambda provider: sa.select(hidden.c.k).where(hidden.c.owner == provider),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        with self.engine.begin() as connection:
            for statement in (
                "CREATE SCHEMA hidden_schema",
                "CREATE TABLE hidden_schema.hidden_keys (owner int, k int)",
                f"INSERT INTO hidden_schema.hidden_keys VALUES ({scenario.PROVIDER}, 1)",
                "GRANT SELECT ON hidden_schema.hidden_keys TO access_set_other",
            ):
                connection.execute(sa.text(statement))
            create_policies.create_access_set(connection, ddl)
        counts: list[int | str] = []
        try:
            for grant in (
                None,
                "GRANT USAGE ON SCHEMA hidden_schema TO access_set_other",
            ):
                with self.engine.begin() as connection:
                    if grant:
                        connection.execute(sa.text(grant))
                counts.append(
                    _count_as_other(
                        self.engine, f"SELECT count(*) FROM {ddl.qualified_name}"
                    )
                )
        finally:
            with self.engine.begin() as connection:
                connection.execute(sa.text(ddl.drop))
                connection.execute(sa.text("DROP SCHEMA hidden_schema CASCADE"))
        self.assertEqual(counts, ["denied", 1])

    def test_granted_roles_can_use_the_helper(self) -> None:
        for strategy in (access_set.Strategy.function, access_set.Strategy.view):
            for grant_to in (["PUBLIC"], [scenario.APP_ROLE]):
                with self.subTest(strategy=strategy, grant_to=grant_to):
                    self.assertGreater(self._note_count(strategy, grant_to), 0)

    def test_other_roles_cannot(self) -> None:
        for strategy in (access_set.Strategy.function, access_set.Strategy.view):
            with (
                self.subTest(strategy=strategy),
                self.assertRaisesRegex(sa.exc.ProgrammingError, "permission denied"),
            ):
                self._note_count(strategy, ["access_set_other"])

    def test_default_privileges_do_not_reach_the_helper(self) -> None:
        """Default privileges would give a new helper to other roles; only
        grant_to may use it."""
        grants = [
            "GRANT SELECT ON TABLES TO access_set_other",
            "GRANT SELECT ON TABLES TO PUBLIC",
            "GRANT EXECUTE ON FUNCTIONS TO access_set_other",
        ]
        with self.engine.begin() as connection:
            for grant in grants:
                connection.execute(sa.text(f"ALTER DEFAULT PRIVILEGES {grant}"))
        self.addCleanup(self._revoke_defaults, grants)
        for strategy, check in (
            (
                access_set.Strategy.function,
                "has_function_privilege(:role, p.oid, 'EXECUTE')",
            ),
            (access_set.Strategy.view, "has_table_privilege(:role, c.oid, 'SELECT')"),
        ):
            with self.subTest(strategy=strategy):
                self.assertGreater(self._note_count(strategy, [scenario.APP_ROLE]), 0)
                if strategy is access_set.Strategy.function:
                    helper = (
                        "FROM pg_proc p WHERE p.proname LIKE 'rls_access_set_grant%'"
                    )
                else:
                    helper = (
                        "FROM pg_class c WHERE c.relname LIKE 'rls_access_set_grant%'"
                    )
                with self.engine.connect() as connection:
                    for role, allowed in (
                        (scenario.APP_ROLE, True),
                        ("access_set_other", False),
                        (scenario.ACCESS_SET_RLS_OWNER, False),
                    ):
                        self.assertEqual(
                            connection.execute(
                                sa.text(f"SELECT {check} {helper}"), {"role": role}
                            ).scalar_one(),
                            allowed,
                            role,
                        )

    def _revoke_defaults(self, grants: list[str]) -> None:
        with self.engine.begin() as connection:
            for grant in grants:
                revoke = grant.replace("GRANT", "REVOKE", 1).replace(" TO ", " FROM ")
                connection.execute(sa.text(f"ALTER DEFAULT PRIVILEGES {revoke}"))


class PolicyShapeTests(unittest.TestCase):
    """Access sets whose queries or uses differ from the scenario's."""

    postgresql: testing.postgresql.Postgresql
    engine: sa.Engine

    @classmethod
    def setUpClass(cls) -> None:
        cls.postgresql, cls.engine = _start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.dispose()
        cls.postgresql.stop()

    def _count(
        self,
        table: str,
        expr: typing.Callable[[], sa.ColumnElement],
        sessions: dict[str, dict[str, str]],
    ) -> dict[str, int]:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        register.table_policies(
            sa.Table(table, Base.metadata, sa.Column("id", sa.Integer)),
            [
                policy.Policy.from_sqla(
                    expr=expr, condition_args=[], cmd=policy.Command.select
                )
            ],
        )
        with self.engine.begin() as connection:
            scenario.drop_policies(connection)
            create_policies.create_policies_no_commit(Base, connection)
        counts = {}
        for name, settings in sessions.items():
            with self.engine.connect() as connection, connection.begin():
                scenario.set_session(connection, settings)
                counts[name] = connection.execute(
                    sa.text(f"SELECT count(*) FROM {table}")
                ).scalar_one()
        return counts

    def test_an_aggregate_access_set_has_no_keys_while_unset(self) -> None:
        sessions = {"unset": {}, "account": {"account_id": str(scenario.ACCOUNT)}}
        for strategy in access_set.Strategy:
            with self.subTest(strategy):
                used = access_set.AccessSet.from_sqla(
                    "aggregate",
                    lambda a: sa.select(
                        sa.func.coalesce(sa.func.max(scenario.T_ACCOUNT.c.id), 1)
                    ).where(scenario.T_ACCOUNT.c.id == a),
                    [scenario.ACCOUNT_ID],
                    strategy,
                )
                counts = self._count(
                    "note", _membership(used, scenario.T_NOTE.c.account_id), sessions
                )
                self.assertEqual(counts, {"unset": 0, "account": 3})

    def test_negated_access_sets_agree_with_null_keys(self) -> None:
        """An account without a guide has the key NULL; NOT contains() must
        allow every provider whatever the strategy."""
        with self.engine.connect() as connection:
            unguided = connection.execute(
                sa.text("SELECT min(id) FROM account WHERE guide_id IS NULL")
            ).scalar_one()
        sessions = {
            "unguided": {"account_id": str(unguided)},
            "guided": {"account_id": str(scenario.ACCOUNT)},
            "unset": {},
        }
        results = {}
        for strategy in access_set.Strategy:
            used = access_set.AccessSet.from_sqla(
                "guides",
                lambda a: sa.select(scenario.T_ACCOUNT.c.guide_id).where(
                    scenario.T_ACCOUNT.c.id == a
                ),
                [scenario.ACCOUNT_ID],
                strategy,
            )
            results[strategy] = self._count(
                "provider",
                _negated(used, scenario.T_PROVIDER.c.id),
                sessions,
            )
        providers = SIZES.providers
        self.assertEqual(
            results[access_set.Strategy.inline],
            {"unguided": providers, "guided": providers - 1, "unset": providers},
        )
        self.assertEqual(
            results[access_set.Strategy.function], results[access_set.Strategy.inline]
        )
        self.assertEqual(
            results[access_set.Strategy.view], results[access_set.Strategy.inline]
        )

    def test_helpers_are_created_in_the_current_schema(self) -> None:
        """A helper of the same name elsewhere on the search_path (which
        reads that schema's tables) does not stand in for it."""
        used = access_set.AccessSet.from_sqla(
            "tenant",
            lambda p: sa.select(scenario.T_PROVIDER_PRACTICE.c.practice_id).where(
                scenario.T_PROVIDER_PRACTICE.c.provider_id == p
            ),
            [scenario.PROVIDER_ID],
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        with self.engine.begin() as connection:
            create_policies.create_access_set(connection, ddl)
            connection.execute(sa.text("CREATE SCHEMA tenant"))
            connection.execute(sa.text("SET LOCAL search_path TO tenant, public"))
            create_policies.create_access_set(connection, ddl)
            schemas = (
                connection.execute(
                    sa.text(
                        "SELECT n.nspname FROM pg_proc p "
                        "JOIN pg_namespace n ON n.oid = p.pronamespace "
                        "WHERE p.proname = :name ORDER BY 1"
                    ),
                    {"name": ddl.name},
                )
                .scalars()
                .all()
            )
        self.assertEqual(schemas, ["public", "tenant"])


def _membership(
    used: access_set.AccessSet, column: sa.ColumnElement
) -> typing.Callable[[], sa.ColumnElement]:
    return lambda: used.contains(column)


def _negated(
    used: access_set.AccessSet, column: sa.ColumnElement
) -> typing.Callable[[], sa.ColumnElement]:
    return lambda: sa.not_(used.contains(column))


def _flat_ops(ops: alembic_ops_module.UpgradeOps) -> list[typing.Any]:
    flat: list[typing.Any] = []
    for op in ops.ops:
        if isinstance(op, alembic_ops_module.ModifyTableOps):
            flat.extend(op.ops)
        else:
            flat.append(op)
    return flat


class AlembicTests(unittest.TestCase):
    postgresql: testing.postgresql.Postgresql
    engine: sa.Engine

    @classmethod
    def setUpClass(cls) -> None:
        cls.postgresql, cls.engine = _start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.dispose()
        cls.postgresql.stop()

    def _autogenerate(self, base: type[orm.DeclarativeBase]) -> list[typing.Any]:
        with self.engine.connect() as connection:
            context = migration.MigrationContext.configure(
                connection, opts={"target_metadata": base.metadata}
            )
            script = autogenerate.produce_migrations(context, base.metadata)
        assert script.upgrade_ops is not None
        return _flat_ops(script.upgrade_ops)

    def _run(self, ops: list[typing.Any]) -> None:
        with self.engine.begin() as connection:
            operations = alembic_operations.Operations(
                migration.MigrationContext.configure(connection)
            )
            for op in ops:
                operations.invoke(op)

    def _lk_ops(
        self, base: type[orm.DeclarativeBase], default_schema_only: bool = False
    ) -> list[typing.Any]:
        """Autogenerate for the lk_* tables only (and, optionally, only the
        default schema, which Alembic's filters call None)."""

        def include_name(name: str | None, type_: str, parent: object) -> bool:
            if type_ == "schema":
                return name is None or not default_schema_only
            return type_ != "table" or (name or "").startswith("lk_note")

        with self.engine.connect() as connection:
            context = migration.MigrationContext.configure(
                connection,
                opts={"target_metadata": base.metadata, "include_name": include_name},
            )
            script = autogenerate.produce_migrations(context, base.metadata)
        assert script.upgrade_ops is not None
        return _flat_ops(script.upgrade_ops)

    def _lk_base(
        self, tables: dict[str, bool], helper_schema: str | None = "helpers"
    ) -> type[orm.DeclarativeBase]:
        """Tables lk_<name>, whose policy uses a function access set in the
        helpers schema if the value is True."""
        current_provider_practices = access_set.AccessSet.from_sqla(
            "lk_practices",
            lambda provider: sa.select(
                scenario.T_PROVIDER_PRACTICE.c.practice_id
            ).where(scenario.T_PROVIDER_PRACTICE.c.provider_id == provider),
            [scenario.PROVIDER_ID],
            access_set.Strategy.function,
            schema=helper_schema,
        )

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        for name, uses_access_set in tables.items():
            table = sa.Table(
                name,
                Base.metadata,
                sa.Column("id", sa.Integer, primary_key=True),
                sa.Column("practice_id", sa.Integer),
            )
            column = sa.table(name, sa.column("practice_id", sa.Integer)).c.practice_id
            register.table_policies(
                table,
                [
                    policy.Policy.from_sqla(
                        expr=_membership(current_provider_practices, column)
                        if uses_access_set
                        else sa.false,
                        condition_args=[],
                        cmd=policy.Command.select,
                    )
                ],
            )
        return Base

    def _helpers_schema(self) -> list[str]:
        with self.engine.connect() as connection:
            return list(
                connection.execute(
                    sa.text(
                        "SELECT proname FROM pg_proc "
                        "WHERE pronamespace = 'helpers'::regnamespace"
                    )
                ).scalars()
            )

    def test_helpers_of_excluded_tables_are_not_created(self) -> None:
        """include_object leaves a table out: no helper only its policies
        use is created (it could read tables that are left out too)."""
        with self.engine.begin() as connection:
            connection.execute(sa.text("CREATE SCHEMA IF NOT EXISTS helpers"))
        base = self._lk_base({"lk_note_f": False, "lk_excluded": True})

        def include_object(
            obj: typing.Any, name: str | None, type_: str, *args: typing.Any
        ) -> bool:
            return not (type_ == "table" and name == "lk_excluded")

        with self.engine.connect() as connection:
            context = migration.MigrationContext.configure(
                connection,
                opts={
                    "target_metadata": base.metadata,
                    "include_object": include_object,
                },
            )
            script = autogenerate.produce_migrations(context, base.metadata)
        assert script.upgrade_ops is not None
        ops = _flat_ops(script.upgrade_ops)
        self.assertFalse(
            any(isinstance(op, alembic_ops.CreateAccessSetOp) for op in ops)
        )
        self.assertNotIn("lk_excluded", {getattr(op, "table_name", None) for op in ops})

    def test_filters_see_existing_tables_as_alembic_shows_them(self) -> None:
        """A filter that leaves out only new tables (compare_to is None)
        includes an existing one, whose new policy needs its helper."""
        with self.engine.begin() as connection:
            connection.execute(sa.text("CREATE SCHEMA IF NOT EXISTS helpers"))
            self._lk_base({"lk_note_g": False}).metadata.create_all(connection)
        base = self._lk_base({"lk_note_g": True})

        def only_existing(
            obj: typing.Any,
            name: str | None,
            type_: str,
            reflected: bool,
            compare_to: typing.Any,
        ) -> bool:
            return not (type_ == "table" and not reflected and compare_to is None)

        try:
            with self.engine.connect() as connection:
                context = migration.MigrationContext.configure(
                    connection,
                    opts={
                        "target_metadata": base.metadata,
                        "include_object": only_existing,
                    },
                )
                script = autogenerate.produce_migrations(context, base.metadata)
            assert script.upgrade_ops is not None
            ops = _flat_ops(script.upgrade_ops)
            self.assertTrue(
                any(isinstance(op, alembic_ops.CreatePolicyOp) for op in ops)
            )
            self.assertTrue(
                any(isinstance(op, alembic_ops.CreateAccessSetOp) for op in ops)
            )
        finally:
            with self.engine.begin() as connection:
                connection.execute(sa.text("DROP TABLE lk_note_g"))

    def test_unused_helpers_are_found_and_dropped_with_their_policies(self) -> None:
        with self.engine.begin() as connection:
            connection.execute(sa.text("CREATE SCHEMA IF NOT EXISTS helpers"))
        first = self._lk_base({"lk_note_a": True, "lk_note_b": False})
        with self.engine.begin() as connection:
            first.metadata.create_all(connection)
        self._run(self._lk_ops(first))
        self.assertEqual(len(self._helpers_schema()), 1)

        # lk_note_a goes, with its policy: the helper, in a schema nothing
        # in the metadata uses any more, goes once the policy is dropped.
        ops = self._lk_ops(self._lk_base({"lk_note_b": False}))
        names = [type(op).__name__ for op in ops]
        self.assertEqual(
            names, ["DropPolicyOp", "DropAccessSetFunctionOp", "DropTableOp"]
        )
        self._run(ops)
        self.assertEqual(self._helpers_schema(), [])

    def test_default_schema_filters_see_the_default_schema_as_none(self) -> None:
        first = self._lk_base({"lk_note_e": True}, helper_schema=None)
        with self.engine.begin() as connection:
            first.metadata.create_all(connection)
        self._run(self._lk_ops(first, default_schema_only=True))
        ops = self._lk_ops(
            self._lk_base({"lk_note_e": False}, helper_schema=None),
            default_schema_only=True,
        )
        self.assertTrue(any(isinstance(op, alembic_ops.DropAccessSetOp) for op in ops))
        self._run(ops)

    def test_helpers_still_used_by_other_policies_are_kept(self) -> None:
        with self.engine.begin() as connection:
            connection.execute(sa.text("CREATE SCHEMA IF NOT EXISTS helpers"))
            # A table this migration does not manage (see _lk_ops).
            self._lk_base({"lk_other": True}).metadata.create_all(connection)
            create_policies.create_policies_no_commit(
                self._lk_base({"lk_other": True}), connection
            )
        first = self._lk_base({"lk_note_c": True})
        with self.engine.begin() as connection:
            first.metadata.create_all(connection)
        self._run(self._lk_ops(first))

        ops = self._lk_ops(self._lk_base({"lk_note_c": False}))
        self.assertIn("DropPolicyOp", [type(op).__name__ for op in ops])
        self.assertFalse(any(isinstance(op, alembic_ops.DropAccessSetOp) for op in ops))
        self._run(ops)
        self.assertEqual(len(self._helpers_schema()), 1)

    def test_compare_metadata_reports_access_set_operations(self) -> None:
        """alembic check (and compare_metadata) turns every operation into a
        diff tuple; the RLS ones must have one, or it raises instead of
        reporting the pending changes."""
        with self.engine.begin() as connection:
            scenario.apply_variant(connection, "baseline")
            scenario.drop_policies(connection)
        base = scenario.build("view")
        with self.engine.connect() as connection:
            context = migration.MigrationContext.configure(
                connection, opts={"target_metadata": base.metadata}
            )
            diffs = {
                diff[0]
                for diff in autogenerate.compare_metadata(context, base.metadata)
                if isinstance(diff, tuple)
            }
        self.assertLessEqual({"create_rls_access_set_view", "create_policy"}, diffs)

    def test_round_trip(self) -> None:
        with self.engine.begin() as connection:
            scenario.apply_variant(connection, "baseline")
        expected = _all_visibility(self.engine)
        with self.engine.begin() as connection:
            scenario.drop_policies(connection)

        function_base = scenario.build("function")
        ops = self._autogenerate(function_base)
        creates = [
            i for i, op in enumerate(ops) if isinstance(op, alembic_ops.CreatePolicyOp)
        ]
        helpers = [
            i
            for i, op in enumerate(ops)
            if isinstance(op, alembic_ops.CreateAccessSetOp)
        ]
        self.assertEqual(len(helpers), HELPERS)
        self.assertLess(max(helpers), min(creates))
        self._run(ops)
        self.assertEqual(_all_visibility(self.engine), expected)
        self.assertEqual(self._autogenerate(function_base), [])

        # provider_accounts becomes a view: the new view is created before
        # the policies that use it, the old function dropped after the
        # policies that used it.
        mixed_base = scenario.build("mixed")
        ops = self._autogenerate(mixed_base)
        kinds = [
            (type(op).__name__, getattr(op, "kind", None))
            for op in ops
            if isinstance(
                op, alembic_ops.CreateAccessSetOp | alembic_ops.DropAccessSetOp
            )
        ]
        self.assertEqual(
            kinds,
            [
                ("CreateAccessSetViewOp", "VIEW"),
                ("DropAccessSetFunctionOp", "FUNCTION"),
            ],
        )
        drop_index = next(
            i for i, op in enumerate(ops) if isinstance(op, alembic_ops.DropAccessSetOp)
        )
        self.assertTrue(
            all(
                i < drop_index
                for i, op in enumerate(ops)
                if isinstance(op, alembic_ops.DropPolicyOp)
            )
        )
        self._run(ops)
        self.assertEqual(_all_visibility(self.engine), expected)
        self.assertEqual(self._autogenerate(mixed_base), [])

        # The downgrade restores the function from the stored statements.
        self._run([op.reverse() for op in reversed(ops)])
        self.assertEqual(self._autogenerate(function_base), [])
        self.assertEqual(_all_visibility(self.engine), expected)

        # Without access sets, autogenerate drops every helper.
        ops = self._autogenerate(scenario.build("baseline"))
        drops = [op for op in ops if isinstance(op, alembic_ops.DropAccessSetOp)]
        self.assertEqual(len(drops), HELPERS)
        self._run(ops)
        self.assertEqual(self._autogenerate(scenario.build("baseline")), [])
        self.assertEqual(_all_visibility(self.engine), expected)


if __name__ == "__main__":
    unittest.main()
