"""Access sets against a real database.

The scenario (``loadtest/access_set_scenario.py``) has nested cross-table
policies.  Every way of writing them must let every kind of session read,
update and insert exactly the same rows as the hand-written policies.
"""

import re
import typing
import unittest
import warnings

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
from rls import paths
from rls import policy
from rls import register
from test import test_paths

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

        self._apply("view")
        helpers = self._helpers()
        self.assertEqual(len(helpers), HELPERS)
        for kind, _, _, options in helpers.values():
            self.assertEqual(kind, "view")
            self.assertEqual(options, ["security_barrier=true"])

    def test_views_must_be_owned_by_a_role_that_bypasses_rls(self) -> None:
        """A view owned by a role subject to the policies of the tables it
        reads gives no benefit and evaluates them as that role: creating one
        fails, unless the role bypasses row level security."""
        used = access_set.AccessSet.from_sqla(
            "owned",
            lambda p: sa.select(scenario.T_PROVIDER_PRACTICE.c.practice_id).where(
                scenario.T_PROVIDER_PRACTICE.c.provider_id == p
            ),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
            owner=scenario.ACCESS_SET_RLS_OWNER,
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        self._apply("baseline")
        with (
            self.assertRaisesRegex(access_set.AccessSetOwnerError, "provider_practice"),
            self.engine.begin() as connection,
        ):
            create_policies.create_access_set(connection, ddl)
        with self.engine.begin() as connection:
            connection.execute(
                sa.text(f"ALTER ROLE {scenario.ACCESS_SET_RLS_OWNER} BYPASSRLS")
            )
        try:
            with self.engine.begin() as connection:
                create_policies.create_access_set(connection, ddl)
                connection.execute(sa.text(ddl.drop))
        finally:
            with self.engine.begin() as connection:
                connection.execute(
                    sa.text(f"ALTER ROLE {scenario.ACCESS_SET_RLS_OWNER} NOBYPASSRLS")
                )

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

    def test_create_policies_owns_the_tables_of_the_metadata(self) -> None:
        """Policies that are not declared (an earlier version of a renamed
        one, a hand-written one) are dropped, except ExternalPolicy names,
        and RLS is disabled on tables that declare no policies: path proofs
        read only the declarations."""

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        declared = policy.Policy.from_sqla(
            expr=sa.true, condition_args=[], cmd=policy.Command.select
        )
        register.table_policies(
            sa.Table("owned", Base.metadata, sa.Column("id", sa.Integer)),
            [declared, policy.ExternalPolicy(name="by_hand_declared")],
        )
        sa.Table("owned_none", Base.metadata, sa.Column("id", sa.Integer))
        try:
            with self.engine.begin() as connection:
                Base.metadata.create_all(connection)
                for statement in (
                    "CREATE POLICY by_hand_declared ON owned FOR SELECT USING (true)",
                    (
                        "CREATE POLICY stale ON owned AS RESTRICTIVE FOR SELECT "
                        "USING (false)"
                    ),
                    (
                        f"CREATE POLICY {declared.name.rsplit('_', 1)[0]}_zzzzzzzz "
                        "ON owned FOR SELECT USING (true)"
                    ),
                    "ALTER TABLE owned_none ENABLE ROW LEVEL SECURITY",
                    "ALTER TABLE owned_none FORCE ROW LEVEL SECURITY",
                    "CREATE POLICY leftover ON owned_none FOR SELECT USING (true)",
                ):
                    connection.execute(sa.text(statement))
                create_policies.create_policies_no_commit(Base, connection)
                names = (
                    connection.execute(
                        sa.text(
                            "SELECT c.relname || '.' || p.polname FROM pg_policy p "
                            "JOIN pg_class c ON c.oid = p.polrelid "
                            "WHERE c.relname LIKE 'owned%' ORDER BY 1"
                        )
                    )
                    .scalars()
                    .all()
                )
                flags = connection.execute(
                    sa.text(
                        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                        "WHERE oid = 'owned_none'::regclass"
                    )
                ).one()
            self.assertEqual(
                names, sorted([f"owned.{declared.name}", "owned.by_hand_declared"])
            )
            self.assertEqual(tuple(flags), (False, False))
        finally:
            with self.engine.begin() as connection:
                connection.execute(sa.text("DROP TABLE IF EXISTS owned, owned_none"))

    def test_helpers_shrink_the_plan(self) -> None:
        """The plan, and the planning work, shrinks with helpers, including
        the ones Policy.from_path chooses."""
        statement = "UPDATE account SET guide_id = guide_id WHERE id = 70"
        counts = {}
        for variant in ("baseline", "inline", "function", "view", "auto"):
            self._apply(variant)
            counts[variant] = self._scans(statement)
        self.assertGreater(counts["baseline"], 10)
        # Inline access sets keep the whole tree (plus the unset-value checks).
        self.assertGreaterEqual(counts["inline"], counts["baseline"])
        self.assertLess(counts["function"] * 3, counts["baseline"])
        # The helper variants replace some of the policies' subqueries only.
        self.assertLess(counts["view"], counts["baseline"])
        self.assertLess(counts["auto"], counts["baseline"])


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

    def test_helpers_refuse_roles_without_the_tables_privileges(self) -> None:
        """Views read their tables with the owner's privileges; a role
        granted the view but not the tables gets an error, as reading the
        tables would.  (Invoker functions read them as the caller.)"""
        for strategy, definer, source in ((access_set.Strategy.view, False, "{name}"),):
            with self.subTest(strategy=strategy):
                used = access_set.AccessSet.from_sqla(
                    "privileges",
                    lambda provider: sa.select(
                        scenario.T_PROVIDER_PRACTICE.c.practice_id
                    ).where(scenario.T_PROVIDER_PRACTICE.c.provider_id == provider),
                    [scenario.PROVIDER_ID],
                    strategy,
                    security_definer=definer,
                )
                ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
                with self.engine.begin() as connection:
                    create_policies.create_access_set(connection, ddl)
                provider = scenario.sessions()["provider"]
                statement = "SELECT count(*) FROM " + source.format(
                    name=ddl.qualified_name
                )
                with self.engine.connect() as connection, connection.begin():
                    scenario.set_session(connection, provider)
                    connection.execute(sa.text(f"SET LOCAL ROLE {scenario.APP_ROLE}"))
                    self.assertGreater(
                        connection.execute(sa.text(statement)).scalar_one(), 0
                    )
                self.assertEqual(_count_as_other(self.engine, statement), "denied")

    def test_columns_of_no_known_table_need_table_wide_select(self) -> None:
        """sqlalchemy.column("practice_id") could come from any table the view
        reads, and a whole row reads every column, so a column grant on the
        others is not enough; literal SQL
        could read any table at all, so views refuse it."""
        table = scenario.T_PROVIDER_PRACTICE
        queries: dict[str, typing.Callable[[typing.Any], sa.Select]] = {
            "unbound": lambda provider: (
                sa.select(sa.column("practice_id", sa.Integer))
                .select_from(table)
                .where(table.c.provider_id == provider)
            ),
            "literal": lambda provider: (
                sa.select(sa.literal_column("practice_id", sa.Integer))
                .select_from(table)
                .where(table.c.provider_id == provider)
            ),
            "whole_row": lambda provider: sa.select(
                sa.func.to_jsonb(table.table_valued())
                .op("->>")("practice_id")
                .cast(sa.Integer)
            ).where(table.c.provider_id == provider),
            "text": lambda provider: sa.select(table.c.practice_id).where(
                table.c.provider_id == provider, sa.text("true")
            ),
        }
        for name, query in queries.items():
            if name not in ("unbound", "whole_row"):
                # Literal SQL could read any table: views refuse it.
                with self.assertRaisesRegex(ValueError, "literal SQL"):
                    access_set.AccessSet.from_sqla(
                        name,
                        query,
                        [scenario.PROVIDER_ID],
                        access_set.Strategy.view,
                    )
                access_set.AccessSet.from_sqla(
                    name, query, [scenario.PROVIDER_ID], access_set.Strategy.function
                )
                continue
            with self.subTest(name):
                used = access_set.AccessSet.from_sqla(
                    name,
                    query,
                    [scenario.PROVIDER_ID],
                    access_set.Strategy.view,
                )
                ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
                with self.engine.begin() as connection:
                    create_policies.create_access_set(connection, ddl)
                counts: list[int | str] = []
                try:
                    for grant in (
                        (
                            "GRANT SELECT (provider_id, practice_id) ON "
                            "provider_practice TO access_set_other"
                        ),
                        "GRANT SELECT ON provider_practice TO access_set_other",
                    ):
                        with self.engine.begin() as connection:
                            connection.execute(sa.text(grant))
                        counts.append(
                            _count_as_other(
                                self.engine,
                                f"SELECT count(*) FROM {ddl.qualified_name}",
                            )
                        )
                finally:
                    with self.engine.begin() as connection:
                        connection.execute(
                            sa.text(
                                "REVOKE ALL ON provider_practice FROM access_set_other"
                            )
                        )
                self.assertEqual(counts[0], "denied")
                self.assertGreater(typing.cast(int, counts[1]), 0)

    def test_owner_keywords_are_resolved(self) -> None:
        """owner="CURRENT_USER" is rendered as the keyword; the object's
        owner is the role it resolves to."""
        used = access_set.AccessSet.from_sqla(
            "keyword_owner",
            lambda provider: sa.select(
                scenario.T_PROVIDER_PRACTICE.c.practice_id
            ).where(scenario.T_PROVIDER_PRACTICE.c.provider_id == provider),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
            owner="CURRENT_USER",
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        for _ in range(2):
            with self.engine.begin() as connection:
                create_policies.create_access_set(connection, ddl)
        with self.engine.begin() as connection:
            access_set.check_object_owners(
                connection, [("VIEW", ddl.qualified_name, "CURRENT_USER")]
            )
            with self.assertRaises(access_set.AccessSetOwnerError):
                access_set.check_object_owners(
                    connection, [("VIEW", ddl.qualified_name, "access_set_other")]
                )

    def test_views_that_read_no_tables(self) -> None:
        used = access_set.AccessSet.from_sqla(
            "no_tables",
            lambda provider: sa.select(
                sa.func.generate_series(provider, provider + 2, type_=sa.Integer)
            ),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        with self.engine.begin() as connection:
            create_policies.create_access_set(connection, ddl)
        with self.engine.connect() as connection, connection.begin():
            scenario.set_session(connection, scenario.sessions()["provider"])
            count = connection.execute(
                sa.text(f"SELECT count(*) FROM {ddl.qualified_name}")
            ).scalar_one()
        self.assertEqual(count, 3)

    def test_objects_the_current_role_created_are_reused(self) -> None:
        """A migration role that is not an administrator owns the helpers it
        creates, and running again reuses them."""
        used = access_set.AccessSet.from_sqla(
            "mine",
            lambda provider: sa.select(
                scenario.T_PROVIDER_PRACTICE.c.practice_id
            ).where(scenario.T_PROVIDER_PRACTICE.c.provider_id == provider),
            [scenario.PROVIDER_ID],
            access_set.Strategy.function,
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        with self.engine.begin() as connection:
            connection.execute(sa.text("CREATE ROLE access_set_migrator"))
            connection.execute(
                sa.text("GRANT CREATE ON SCHEMA public TO access_set_migrator")
            )
            connection.execute(
                sa.text("GRANT SELECT ON provider_practice TO access_set_migrator")
            )
        try:
            for _ in range(2):
                with self.engine.begin() as connection:
                    connection.execute(sa.text("SET LOCAL ROLE access_set_migrator"))
                    create_policies.create_access_set(connection, ddl)
        finally:
            with self.engine.begin() as connection:
                connection.execute(sa.text("DROP OWNED BY access_set_migrator"))
                connection.execute(sa.text("DROP ROLE access_set_migrator"))

    def test_objects_other_roles_created_under_the_name_are_rejected(self) -> None:
        """Helper names are predictable: a role that may create objects could
        create one first, returning any keys."""
        used = access_set.AccessSet.from_sqla(
            "planted",
            lambda provider: sa.select(
                scenario.T_PROVIDER_PRACTICE.c.practice_id
            ).where(scenario.T_PROVIDER_PRACTICE.c.provider_id == provider),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        with self.engine.begin() as connection:
            connection.execute(
                sa.text("GRANT CREATE ON SCHEMA public TO access_set_other")
            )
            connection.execute(sa.text("SET LOCAL ROLE access_set_other"))
            connection.execute(
                sa.text(
                    f"CREATE VIEW {ddl.qualified_name} (set_key) AS "
                    "SELECT g FROM generate_series(1, 100) g"
                )
            )
        self.addCleanup(self._drop_planted, ddl)
        with (
            self.assertRaisesRegex(access_set.AccessSetOwnerError, "access_set_other"),
            self.engine.begin() as connection,
        ):
            create_policies.create_access_set(connection, ddl)

    def _drop_planted(self, ddl: access_set.AccessSetDDL) -> None:
        with self.engine.begin() as connection:
            connection.execute(sa.text(ddl.drop))
            connection.execute(
                sa.text("REVOKE CREATE ON SCHEMA public FROM access_set_other")
            )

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

    def test_selecting_from_the_helper_gives_no_keys_while_unset(self) -> None:
        """A role granted the helper can call it directly, without the
        policy's unset-value check; the helper has its own, so even a query
        that is not strict in the value (coalesce) returns nothing."""
        sessions = {"unset": {}, "account": {"account_id": str(scenario.ACCOUNT)}}
        account = scenario.T_ACCOUNT.c.id
        queries = {
            "not strict": lambda a: sa.select(account).where(
                account == sa.func.coalesce(a, account)
            ),
            "aggregate": lambda a: sa.select(
                sa.func.coalesce(sa.func.max(account), 1)
            ).where(account == a),
            # Would divide by zero on every row while the value is unset.
            "computed from the value": lambda a: sa.select(
                sa.func.max(account / sa.func.coalesce(a, 0))
            ).where(account == sa.func.coalesce(a, account)),
        }
        for strategy in (access_set.Strategy.function, access_set.Strategy.view):
            for label, query in queries.items():
                with self.subTest(strategy=strategy, query=label):
                    used = access_set.AccessSet.from_sqla(
                        "direct", query, [scenario.ACCOUNT_ID], strategy
                    )
                    self._count(
                        "note", _membership(used, scenario.T_NOTE.c.account_id), {}
                    )
                    ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
                    source = (
                        f"{ddl.qualified_name}()"
                        if strategy is access_set.Strategy.function
                        else ddl.qualified_name
                    )
                    counts = {}
                    for name, settings in sessions.items():
                        with self.engine.connect() as connection, connection.begin():
                            scenario.set_session(connection, settings)
                            counts[name] = connection.execute(
                                sa.text(f"SELECT count(*) FROM {source}")
                            ).scalar_one()
                    self.assertEqual(counts, {"unset": 0, "account": 1})

    def test_conditions_that_fail_while_unset_are_not_evaluated(self) -> None:
        """A plain key, but a condition on another table that fails while
        the value is unset: Postgres evaluates it when scanning that table,
        before any check on the key, so the helper checks the value first."""
        note = scenario.T_NOTE
        account = scenario.T_ACCOUNT

        def query(a: typing.Any) -> sa.Select:
            return (
                sa.select(account.c.id)
                .select_from(account.join(note, note.c.account_id == account.c.id))
                .where(note.c.id / sa.func.coalesce(a, 0) > -1)
            )

        for strategy in (access_set.Strategy.function, access_set.Strategy.view):
            with self.subTest(strategy=strategy):
                used = access_set.AccessSet.from_sqla(
                    "unset_condition", query, [scenario.ACCOUNT_ID], strategy
                )
                ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
                with self.engine.begin() as connection:
                    create_policies.create_access_set(connection, ddl)
                source = (
                    f"{ddl.qualified_name}()"
                    if strategy is access_set.Strategy.function
                    else ddl.qualified_name
                )
                try:
                    with self.engine.connect() as connection, connection.begin():
                        scenario.set_session(connection, {})
                        count = connection.execute(
                            sa.text(f"SELECT count(*) FROM {source}")
                        ).scalar_one()
                finally:
                    with self.engine.begin() as connection:
                        connection.execute(sa.text(ddl.drop))
                self.assertEqual(count, 0)

    def test_left_out_tables_still_need_select_on_their_key(self) -> None:
        """priv_note -> priv_account leaves priv_account out; the subquery
        over it would fail for a role that may not select its key, or not
        use its schema, so the policy grants such a role nothing."""
        account_arg = scenario.ACCOUNT_ID

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Account(Base):
            __tablename__ = "priv_account"
            __table_args__ = {"schema": "priv_schema"}  # noqa: RUF012
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(account_arg, name="own")
            ]

        class Note(Base):
            __tablename__ = "priv_note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            account_id: orm.Mapped[int] = orm.mapped_column(
                sa.ForeignKey("priv_schema.priv_account.id")
            )
            account: orm.Mapped[Account] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("account", condition_arg=account_arg)
            ]

        with self.engine.begin() as connection:
            connection.execute(sa.text("CREATE SCHEMA priv_schema"))
            Base.metadata.create_all(connection)
            connection.execute(
                sa.text("INSERT INTO priv_schema.priv_account VALUES (1)")
            )
            connection.execute(sa.text("INSERT INTO priv_note VALUES (10, 1)"))
            create_policies.create_policies_no_commit(Base, connection)
            connection.execute(sa.text("CREATE ROLE note_reader"))
            connection.execute(sa.text("GRANT SELECT ON priv_note TO note_reader"))
        try:
            counts = []
            for grant in (
                None,
                "GRANT SELECT (id) ON priv_schema.priv_account TO note_reader",
                "GRANT USAGE ON SCHEMA priv_schema TO note_reader",
            ):
                if grant:
                    with self.engine.begin() as connection:
                        connection.execute(sa.text(grant))
                with self.engine.connect() as connection, connection.begin():
                    connection.execute(sa.text("SET LOCAL ROLE note_reader"))
                    connection.execute(sa.text("SET LOCAL rls.account_id = '1'"))
                    counts.append(
                        connection.execute(
                            sa.text("SELECT count(*) FROM priv_note")
                        ).scalar_one()
                    )
            # The key's column grant alone is not enough without USAGE.
            self.assertEqual(counts, [0, 0, 1])
        finally:
            with self.engine.begin() as connection:
                connection.execute(sa.text("DROP OWNED BY note_reader"))
                connection.execute(sa.text("DROP ROLE note_reader"))
                Base.metadata.drop_all(connection)
                connection.execute(sa.text("DROP SCHEMA priv_schema CASCADE"))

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

    def test_composite_keys_with_null_fields_agree(self) -> None:
        """A key of a composite type compares as a record: (1, NULL) equals
        (1, NULL), so the inline subquery matches it; the helpers must not
        drop it (only a NULL key), or NOT contains() grants more."""

        class Pair(sa.types.UserDefinedType):
            cache_ok = True

            def get_col_spec(self, **kw: typing.Any) -> str:
                return "rls_pair"

        keys = sa.table(
            "pair_keys", sa.column("owner", sa.Integer), sa.column("k", Pair())
        )
        rows = sa.table(
            "pair_rows", sa.column("id", sa.Integer), sa.column("k", Pair())
        )
        try:
            with self.engine.begin() as connection:
                for statement in (
                    "CREATE TYPE rls_pair AS (a int, b int)",
                    "CREATE TABLE pair_keys (owner int, k rls_pair)",
                    "CREATE TABLE pair_rows (id int, k rls_pair)",
                    "INSERT INTO pair_keys VALUES (1, ROW(1, NULL))",
                    "INSERT INTO pair_rows VALUES (1, ROW(1, NULL)), (2, ROW(2, 2))",
                    f"GRANT SELECT ON pair_keys, pair_rows TO {scenario.APP_ROLE}",
                ):
                    connection.execute(sa.text(statement))
            visible = {}
            for strategy in access_set.Strategy:
                used = access_set.AccessSet.from_sqla(
                    "pair_keys_of",
                    lambda a: sa.select(keys.c.k).where(keys.c.owner == a),
                    [scenario.ACCOUNT_ID],
                    strategy,
                )

                class Base(orm.DeclarativeBase):
                    pass

                register.base_wrapper(Base)
                register.table_policies(
                    sa.Table("pair_rows", Base.metadata, sa.Column("id", sa.Integer)),
                    [
                        policy.Policy.from_sqla(
                            expr=_negated(used, rows.c.k),
                            condition_args=[],
                            cmd=policy.Command.select,
                        )
                    ],
                )
                with self.engine.begin() as connection:
                    create_policies.create_policies_no_commit(Base, connection)
                with self.engine.connect() as connection, connection.begin():
                    scenario.set_session(connection, {"account_id": "1"})
                    visible[strategy] = (
                        connection.execute(sa.text("SELECT id FROM pair_rows"))
                        .scalars()
                        .all()
                    )
            self.assertEqual(visible[access_set.Strategy.inline], [2])
            for strategy in access_set.Strategy:
                self.assertEqual(visible[strategy], [2], strategy)
        finally:
            with self.engine.begin() as connection:
                connection.execute(
                    sa.text("DROP TABLE IF EXISTS pair_rows, pair_keys CASCADE")
                )
                connection.execute(sa.text("DROP TYPE IF EXISTS rls_pair CASCADE"))

    def _owned_view_base(self, owner: str) -> type[orm.DeclarativeBase]:
        """provider_practice with its own policy, and note with a policy
        using a view of it owned by ``owner``."""
        used = access_set.AccessSet.from_sqla(
            "owned_practices",
            lambda p: sa.select(scenario.T_PROVIDER_PRACTICE.c.practice_id).where(
                scenario.T_PROVIDER_PRACTICE.c.provider_id == p
            ),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
            owner=owner,
        )

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        register.table_policies(
            sa.Table("provider_practice", Base.metadata, sa.Column("provider_id")),
            [
                policy.Policy.from_sqla(
                    expr=lambda p: scenario.T_PROVIDER_PRACTICE.c.provider_id == p,
                    condition_args=[scenario.PROVIDER_ID],
                    cmd=policy.Command.all,
                )
            ],
        )
        register.table_policies(
            sa.Table("note", Base.metadata, sa.Column("account_id")),
            [
                policy.Policy.from_sqla(
                    expr=_membership(used, scenario.T_NOTE.c.account_id),
                    condition_args=[],
                    cmd=policy.Command.select,
                )
            ],
        )
        return Base

    def test_view_owners_are_checked_once_rls_is_set(self) -> None:
        """create_policies_no_commit enables and forces RLS after creating the
        helpers: their owners are checked against the final settings."""
        with self.engine.begin() as connection:
            scenario.drop_policies(connection)
            connection.execute(
                sa.text(
                    "ALTER TABLE provider_practice NO FORCE ROW LEVEL SECURITY, "
                    "DISABLE ROW LEVEL SECURITY"
                )
            )
        with (
            self.assertRaisesRegex(access_set.AccessSetOwnerError, "provider_practice"),
            self.engine.begin() as connection,
        ):
            create_policies.create_policies_no_commit(
                self._owned_view_base(scenario.ACCESS_SET_RLS_OWNER), connection
            )

    def test_owning_the_tables_through_a_role_counts(self) -> None:
        """A view owner that inherits the role owning the tables it reads
        bypasses their RLS when it is not forced."""
        with self.engine.begin() as connection:
            scenario.drop_policies(connection)
            connection.execute(sa.text("CREATE ROLE access_set_table_owner"))
            connection.execute(
                sa.text("CREATE ROLE access_set_member IN ROLE access_set_table_owner")
            )
            connection.execute(
                sa.text("GRANT CREATE ON SCHEMA public TO access_set_member")
            )
            connection.execute(
                sa.text("ALTER TABLE provider_practice OWNER TO access_set_table_owner")
            )
        try:
            base = self._owned_view_base("access_set_member")
            base.metadata.info["rls_modes"]["provider_practice"] = policy.RlsMode.enable
            with self.engine.begin() as connection:
                create_policies.create_policies_no_commit(base, connection)
            with self.engine.begin() as connection:
                connection.execute(
                    sa.text("ALTER TABLE provider_practice FORCE ROW LEVEL SECURITY")
                )
                with self.assertRaises(access_set.AccessSetOwnerError):
                    create_policies.create_policies_no_commit(
                        self._owned_view_base("access_set_member"), connection
                    )
        finally:
            with self.engine.begin() as connection:
                scenario.drop_policies(connection)
                connection.execute(
                    sa.text("ALTER TABLE provider_practice OWNER TO CURRENT_USER")
                )
                connection.execute(sa.text("DROP OWNED BY access_set_member"))
                connection.execute(sa.text("DROP ROLE access_set_member"))
                connection.execute(sa.text("DROP ROLE access_set_table_owner"))

    def test_helpers_no_policy_uses_are_dropped(self) -> None:
        """doc's staff policy reads a view until team_staff gets a
        restrictive policy, then auto writes it inline: the view, still
        granted and bypassing row level security, must not stay behind."""
        base = test_paths._models()
        staff = test_paths._resolved(base, "doc")["staff"]
        ddl = typing.cast(access_set.AccessSetDDL, staff.access_sets[0].ddl)
        self.assertIs(ddl.kind, access_set.AccessSetKind.view)

        def team_staff_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path(
                    "staff", condition_arg=test_paths.STAFF_ID, name="own"
                ),
                policy.Policy.from_sqla(
                    expr=lambda: sa.false(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    policy_type=policy.PolicyType.restrictive,
                    name="none",
                ),
            ]

        flipped = test_paths._models(team_staff_policies=team_staff_policies)

        def exists() -> bool:
            with self.engine.connect() as connection:
                return connection.execute(
                    sa.text("SELECT to_regclass(:name) IS NOT NULL"),
                    {"name": ddl.qualified_name},
                ).scalar_one()

        try:
            with self.engine.begin() as connection:
                base.metadata.create_all(connection)
                create_policies.create_policies_no_commit(base, connection)
            self.assertTrue(exists())
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", paths.PathPolicyWarning)
                with self.engine.begin() as connection:
                    create_policies.create_policies_no_commit(flipped, connection)
            self.assertFalse(exists())
        finally:
            with self.engine.begin() as connection:
                tables = ", ".join(base.metadata.tables)
                connection.execute(sa.text(f"DROP TABLE {tables} CASCADE"))

    def test_helpers_kept_only_by_other_objects_are_refused(self) -> None:
        """A report view reading doc's staff helper keeps it after the path
        goes inline: still callable, with nothing checking it any more."""
        base = test_paths._models()
        ddl = typing.cast(
            access_set.AccessSetDDL,
            test_paths._resolved(base, "doc")["staff"].access_sets[0].ddl,
        )

        def team_staff_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path(
                    "staff", condition_arg=test_paths.STAFF_ID, name="own"
                ),
                policy.Policy.from_sqla(
                    expr=lambda: sa.false(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    policy_type=policy.PolicyType.restrictive,
                    name="none",
                ),
            ]

        flipped = test_paths._models(team_staff_policies=team_staff_policies)
        try:
            with self.engine.begin() as connection:
                base.metadata.create_all(connection)
                create_policies.create_policies_no_commit(base, connection)
                connection.execute(
                    sa.text(
                        f"CREATE VIEW report_v AS SELECT set_key FROM "
                        f"{ddl.qualified_name}"
                    )
                )
            with (
                warnings.catch_warnings(),
                self.assertRaisesRegex(access_set.AccessSetOwnerError, "report_v"),
                self.engine.begin() as connection,
            ):
                warnings.simplefilter("ignore", paths.PathPolicyWarning)
                create_policies.create_policies_no_commit(flipped, connection)
        finally:
            with self.engine.begin() as connection:
                connection.execute(sa.text("DROP VIEW IF EXISTS report_v"))
                connection.execute(
                    sa.text(f"DROP TABLE {', '.join(base.metadata.tables)} CASCADE")
                )

    def test_helpers_in_schemas_no_longer_declared_are_dropped(self) -> None:
        """A retired helper may live in a schema nothing declares any more."""
        used = access_set.AccessSet.from_sqla(
            "retired",
            lambda provider: sa.select(
                scenario.T_PROVIDER_PRACTICE.c.practice_id
            ).where(scenario.T_PROVIDER_PRACTICE.c.provider_id == provider),
            [scenario.PROVIDER_ID],
            access_set.Strategy.view,
            schema="retired_helpers",
        )
        ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
        with self.engine.begin() as connection:
            connection.execute(sa.text("CREATE SCHEMA IF NOT EXISTS retired_helpers"))
            create_policies.create_access_set(connection, ddl)
        base = test_paths._models()
        try:
            with self.engine.begin() as connection:
                base.metadata.create_all(connection)
                create_policies.create_policies_no_commit(base, connection)
                self.assertIsNone(
                    connection.execute(
                        sa.text("SELECT to_regclass(:name)"),
                        {"name": ddl.qualified_name},
                    ).scalar_one()
                )
        finally:
            with self.engine.begin() as connection:
                connection.execute(
                    sa.text(f"DROP TABLE {', '.join(base.metadata.tables)} CASCADE")
                )
                connection.execute(sa.text("DROP SCHEMA retired_helpers CASCADE"))

    def test_one_key_paths_match_inline_through_views(self) -> None:
        """Postgres evaluates the inline subquery as the owner of a view the
        table is read through, while a function runs as the session: an
        unprovable one-key path must be written inline."""
        guide = policy.ConditionArg(comparator_name="guide_id", type=sa.Integer)

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Patient(Base):
            __tablename__ = "fv_patient"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            guide_id: orm.Mapped[int] = orm.mapped_column(unique=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_sqla(
                    expr=lambda: sa.true(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    roles=["fv_clinician"],
                    name="clinicians",
                )
            ]

        class Note(Base):
            __tablename__ = "fv_note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            patient_id: orm.Mapped[int] = orm.mapped_column(
                sa.ForeignKey("fv_patient.id")
            )
            patient: orm.Mapped[Patient] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path(
                    "patient",
                    condition_arg=guide,
                    column="guide_id",
                    cmd=policy.Command.select,
                    name="guide",
                )
            ]

        try:
            with self.engine.begin() as connection:
                for statement in (
                    "CREATE ROLE fv_clinician",
                    "CREATE ROLE fv_reporter",
                ):
                    connection.execute(sa.text(statement))
                Base.metadata.create_all(connection)
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", paths.PathPolicyWarning)
                    create_policies.create_policies_no_commit(Base, connection)
                for statement in (
                    "INSERT INTO fv_patient VALUES (1, 7)",
                    "INSERT INTO fv_note VALUES (100, 1)",
                    "GRANT SELECT ON fv_patient, fv_note TO fv_clinician, fv_reporter",
                    "CREATE VIEW fv_note_v AS SELECT * FROM fv_note",
                    "ALTER VIEW fv_note_v OWNER TO fv_reporter",
                    "GRANT SELECT ON fv_note_v TO fv_clinician",
                ):
                    connection.execute(sa.text(statement))
            seen = {}
            for source in ("fv_note", "fv_note_v"):
                with self.engine.connect() as connection, connection.begin():
                    connection.execute(sa.text("SET LOCAL ROLE fv_clinician"))
                    connection.execute(sa.text("SET LOCAL rls.guide_id = '7'"))
                    seen[source] = (
                        connection.execute(sa.text(f"SELECT id FROM {source}"))
                        .scalars()
                        .all()
                    )
            # As inline: through the view, patient is read as fv_reporter,
            # whose policies grant nothing.
            self.assertEqual(seen, {"fv_note": [100], "fv_note_v": []})
        finally:
            with self.engine.begin() as connection:
                connection.execute(
                    sa.text("DROP TABLE IF EXISTS fv_note, fv_patient CASCADE")
                )
                for role in ("fv_clinician", "fv_reporter"):
                    connection.execute(
                        sa.text(
                            f"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE "
                            f"rolname = '{role}') THEN DROP OWNED BY {role}; "
                            f"DROP ROLE {role}; END IF; END $$"
                        )
                    )

    def test_renamed_path_policies_do_not_outlive_their_proof(self) -> None:
        """Deploy 1 writes doc's staff path as a view; deploy 2 renames the
        policy; deploy 3 restricts team_staff. The old policy, no longer
        declared, must not keep showing docs through its view."""

        def models(doc_name: str, restricted: bool) -> type[orm.DeclarativeBase]:
            def team_staff_policies() -> list[typing.Any]:
                declared: list[typing.Any] = [
                    policy.Policy.from_path(
                        "staff", condition_arg=test_paths.STAFF_ID, name="own"
                    )
                ]
                if restricted:
                    declared.append(
                        policy.Policy.from_sqla(
                            expr=lambda: sa.false(),
                            condition_args=[],
                            cmd=policy.Command.select,
                            policy_type=policy.PolicyType.restrictive,
                            name="none",
                        )
                    )
                return declared

            def doc_policies() -> list[typing.Any]:
                return [
                    policy.Policy.from_path(
                        "member",
                        "team",
                        "staff",
                        condition_arg=test_paths.STAFF_ID,
                        name=doc_name,
                    )
                ]

            return test_paths._models(team_staff_policies, doc_policies)

        first = models("staff", False)
        try:
            with self.engine.begin() as connection:
                first.metadata.create_all(connection)
                for statement in (
                    "INSERT INTO staff VALUES (1)",
                    "INSERT INTO team VALUES (10)",
                    "INSERT INTO team_staff VALUES (10, 1)",
                    "INSERT INTO member VALUES (100, 10, 1), (101, 10, 1)",
                    "INSERT INTO doc VALUES (1000, 100), (1001, 101)",
                    "CREATE ROLE path_renamed",
                    (
                        "GRANT SELECT ON staff, team, team_staff, member, doc "
                        "TO path_renamed"
                    ),
                ):
                    connection.execute(sa.text(statement))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", paths.PathPolicyWarning)
                for base in (
                    first,
                    models("by_staff", False),
                    models("by_staff", True),
                ):
                    with self.engine.begin() as connection:
                        create_policies.create_policies_no_commit(base, connection)
            with self.engine.connect() as connection, connection.begin():
                connection.execute(sa.text("SET LOCAL ROLE path_renamed"))
                connection.execute(sa.text("SET LOCAL rls.staff_id = '1'"))
                docs = connection.execute(sa.text("SELECT id FROM doc")).all()
            self.assertEqual(docs, [])
        finally:
            with self.engine.begin() as connection:
                connection.execute(
                    sa.text(f"DROP TABLE {', '.join(first.metadata.tables)} CASCADE")
                )
                connection.execute(
                    sa.text(
                        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE "
                        "rolname = 'path_renamed') THEN DROP OWNED BY path_renamed; "
                        "DROP ROLE path_renamed; END IF; END $$"
                    )
                )

    def test_helpers_check_the_tables_their_path_left_out(self) -> None:
        """doc's staff view leaves team and staff out; a role granted the view
        reads it directly only if it may select their keys, as the subquery
        over every table would require."""
        base = test_paths._models()
        ddl = typing.cast(
            access_set.AccessSetDDL,
            test_paths._resolved(base, "doc")["staff"].access_sets[0].ddl,
        )
        try:
            with self.engine.begin() as connection:
                base.metadata.create_all(connection)
                create_policies.create_policies_no_commit(base, connection)
                for statement in (
                    "INSERT INTO staff VALUES (1)",
                    "INSERT INTO team VALUES (10)",
                    "INSERT INTO team_staff VALUES (10, 1)",
                    "INSERT INTO member VALUES (100, 10, 1)",
                    "CREATE ROLE path_reader",
                    "GRANT SELECT ON member, team_staff, team TO path_reader",
                ):
                    connection.execute(sa.text(statement))
            keys = []
            for grant in (None, "GRANT SELECT (id) ON staff TO path_reader"):
                if grant:
                    with self.engine.begin() as connection:
                        connection.execute(sa.text(grant))
                with self.engine.connect() as connection, connection.begin():
                    connection.execute(sa.text("SET LOCAL ROLE path_reader"))
                    connection.execute(sa.text("SET LOCAL rls.staff_id = '1'"))
                    keys.append(
                        connection.execute(
                            sa.text(f"SELECT set_key FROM {ddl.qualified_name}")
                        )
                        .scalars()
                        .all()
                    )
            self.assertEqual(keys, [[], [100]])
        finally:
            with self.engine.begin() as connection:
                connection.execute(
                    sa.text(f"DROP TABLE {', '.join(base.metadata.tables)} CASCADE")
                )
                connection.execute(
                    sa.text(
                        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE "
                        "rolname = 'path_reader') THEN DROP OWNED BY path_reader; "
                        "DROP ROLE path_reader; END IF; END $$"
                    )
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
        # Nor checked: the migration does not create it.
        self.assertFalse(
            any(isinstance(op, alembic_ops.CheckAccessSetOwnersOp) for op in ops)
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

    def test_migrations_check_the_access_set_owners(self) -> None:
        """A migration ends by checking the access set objects' owners: it
        would otherwise trust objects it finds under the helpers' names."""
        with self.engine.begin() as connection:
            scenario.apply_variant(connection, "baseline")
            scenario.drop_policies(connection)
        ops = self._autogenerate(scenario.build("auto"))
        check = ops[-1]
        self.assertIsInstance(check, alembic_ops.CheckAccessSetOwnersOp)
        self.assertEqual({kind for kind, _, _ in check.objects}, {"FUNCTION", "VIEW"})
        self._run(ops)
        # The rendered migration carries all of it.
        rendered = autogenerate.render_python_code(
            alembic_ops_module.UpgradeOps(ops=[check])
        )
        self.assertIn("objects=[[", rendered)
        # An object another role created under a helper's name is rejected.
        with self.engine.begin() as connection:
            connection.execute(sa.text("CREATE ROLE alembic_other"))
            connection.execute(
                sa.text("GRANT CREATE ON SCHEMA public TO alembic_other")
            )
            connection.execute(sa.text("SET LOCAL ROLE alembic_other"))
            connection.execute(sa.text("CREATE VIEW planted (set_key) AS SELECT 1"))
        try:
            with (
                self.assertRaisesRegex(access_set.AccessSetOwnerError, "planted"),
                self.engine.begin() as connection,
            ):
                alembic_operations.Operations(
                    migration.MigrationContext.configure(connection)
                ).invoke(
                    alembic_ops.CheckAccessSetOwnersOp((), [("VIEW", "planted", None)])
                )
        finally:
            with self.engine.begin() as connection:
                connection.execute(sa.text("DROP VIEW planted"))
                connection.execute(sa.text("DROP OWNED BY alembic_other"))
                connection.execute(sa.text("DROP ROLE alembic_other"))
            with self.engine.begin() as connection:
                scenario.drop_policies(connection)

    @staticmethod
    def _path_models(restricted: bool, with_path: bool) -> type[orm.DeclarativeBase]:
        """test_paths' models: team_staff optionally restricted (team 11
        hidden), doc with a path policy that reads team_staff (a view while
        team_staff is not restricted) or with none."""

        def team_staff() -> list[typing.Any]:
            declared: list[typing.Any] = [
                policy.Policy.from_path(
                    "staff", condition_arg=test_paths.STAFF_ID, name="own"
                )
            ]
            if restricted:
                declared.append(
                    policy.Policy.from_sqla(
                        expr=lambda: sa.literal_column("team_staff.team_id") != 11,
                        condition_args=[],
                        cmd=policy.Command.select,
                        policy_type=policy.PolicyType.restrictive,
                        name="not_eleven",
                    )
                )
            return declared

        def doc() -> list[typing.Any]:
            if not with_path:
                return []
            return [
                policy.Policy.from_path(
                    "member",
                    "team",
                    "staff",
                    condition_arg=test_paths.STAFF_ID,
                    name="staff",
                )
            ]

        return test_paths._models(team_staff, doc)

    def _scratch_database(self) -> sa.Engine:
        """An empty database, so that autogenerate sees only these models."""
        with self.engine.connect().execution_options(
            isolation_level="AUTOCOMMIT"
        ) as connection:
            connection.execute(sa.text("DROP DATABASE IF EXISTS rls_scratch"))
            connection.execute(sa.text("CREATE DATABASE rls_scratch"))
        engine = sa.create_engine(
            self.engine.url.set(database="rls_scratch"), poolclass=sa.pool.NullPool
        )

        def drop() -> None:
            engine.dispose()
            with self.engine.connect().execution_options(
                isolation_level="AUTOCOMMIT"
            ) as connection:
                connection.execute(sa.text("DROP DATABASE IF EXISTS rls_scratch"))
                connection.execute(
                    sa.text(
                        "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE "
                        "rolname = 'scratch_reader') THEN DROP ROLE scratch_reader; "
                        "END IF; END $$"
                    )
                )

        self.addCleanup(drop)
        return engine

    @staticmethod
    def _produce(
        engine: sa.Engine, base: type[orm.DeclarativeBase], **opts: typing.Any
    ) -> list[typing.Any]:
        with engine.connect() as connection:
            context = migration.MigrationContext.configure(
                connection, opts={"target_metadata": base.metadata, **opts}
            )
            script = autogenerate.produce_migrations(context, base.metadata)
        assert script.upgrade_ops is not None
        return _flat_ops(script.upgrade_ops)

    @staticmethod
    def _run_on(engine: sa.Engine, ops: list[typing.Any]) -> None:
        with engine.begin() as connection:
            operations = alembic_operations.Operations(
                migration.MigrationContext.configure(connection)
            )
            for op in ops:
                operations.invoke(op)

    @staticmethod
    def _staff_docs(engine: sa.Engine) -> list[int]:
        """Fill the models' tables (once), then the docs staff 1 sees:
        members 100 (team 10) and 101 (team 11) have docs 1000 and 1001."""
        with engine.begin() as connection:
            if not connection.execute(sa.text("SELECT count(*) FROM staff")).scalar():
                for statement in (
                    "CREATE ROLE scratch_reader",
                    (
                        "GRANT SELECT ON staff, team, team_staff, member, doc "
                        "TO scratch_reader"
                    ),
                    "INSERT INTO staff VALUES (1)",
                    "INSERT INTO team VALUES (10), (11)",
                    "INSERT INTO team_staff VALUES (10, 1), (11, 1)",
                    "INSERT INTO member VALUES (100, 10, 1), (101, 11, 1)",
                    "INSERT INTO doc VALUES (1000, 100), (1001, 101)",
                ):
                    connection.execute(sa.text(statement))
        with engine.connect() as connection, connection.begin():
            connection.execute(sa.text("SET LOCAL ROLE scratch_reader"))
            connection.execute(sa.text("SET LOCAL rls.staff_id = '1'"))
            return list(
                connection.execute(sa.text("SELECT id FROM doc ORDER BY id"))
                .scalars()
                .all()
            )

    def test_filtered_out_tables_without_declarations_warn(self) -> None:
        """A table left out of the run that declares no policies but has
        some, or row level security, in the database: paths treat it as
        having none, so the run warns."""
        engine = self._scratch_database()
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        self.addCleanup(warnings.resetwarnings)
        base = self._path_models(False, False)
        self._run_on(engine, self._produce(engine, base))

        def without_doc(
            obj: typing.Any, name: str | None, type_: str, *args: typing.Any
        ) -> bool:
            return not (type_ == "table" and name == "doc")

        with warnings.catch_warnings():
            warnings.simplefilter("error", alembic_ops.ExcludedTablePoliciesWarning)
            self._produce(engine, base, include_object=without_doc)
        for change, message in (
            ("ALTER TABLE doc ENABLE ROW LEVEL SECURITY", "row level security"),
            ("CREATE POLICY by_hand ON doc FOR SELECT USING (false)", "by_hand"),
        ):
            with self.subTest(change):
                with engine.begin() as connection:
                    connection.execute(sa.text(change))
                with self.assertWarnsRegex(
                    alembic_ops.ExcludedTablePoliciesWarning, message
                ):
                    self._produce(engine, base, include_object=without_doc)

    def test_compare_metadata_reports_every_rls_operation(self) -> None:
        """alembic check (and compare_metadata) turns every operation into a
        diff tuple; the RLS ones must have one, or it raises instead of
        reporting the pending changes."""
        engine = self._scratch_database()
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        self.addCleanup(warnings.resetwarnings)

        def diffs(base: type[orm.DeclarativeBase]) -> set[str]:
            with engine.connect() as connection:
                context = migration.MigrationContext.configure(
                    connection, opts={"target_metadata": base.metadata}
                )
                return {
                    diff[0]
                    for diff in autogenerate.compare_metadata(context, base.metadata)
                    if isinstance(diff, tuple)
                }

        first = self._path_models(False, True)
        self.assertLessEqual(
            {
                "add_table",
                "enable_rls",
                "create_rls_access_set_view",
                "create_policy",
                "check_rls_access_set_owners",
            },
            diffs(first),
        )
        self._run_on(engine, self._produce(engine, first))
        self.assertEqual(diffs(first), set())
        # Restricting team_staff rewrites doc's policy, dropping its view.
        self.assertLessEqual(
            {"create_policy", "drop_policy", "drop_rls_access_set_view"},
            diffs(self._path_models(True, True)),
        )
        # A table that no longer declares policies has RLS disabled.
        self.assertIn("disable_rls", diffs(self._path_models(False, False)))

    def test_merged_revisions_need_autogenerating_again(self) -> None:
        """Two revisions autogenerated from the same parent: one restricts
        team_staff, the other adds doc's path policy, proven (a view) against
        team_staff's policies from before.  Merged, the view shows docs the
        restriction hides (assumption 5); autogenerating again against the
        merged database, as ``alembic check`` does, rewrites doc's policy."""
        engine = self._scratch_database()
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        self.addCleanup(warnings.resetwarnings)
        self._run_on(engine, self._produce(engine, self._path_models(False, False)))
        restrict = self._produce(engine, self._path_models(True, False))
        add_doc = self._produce(engine, self._path_models(False, True))
        self._run_on(engine, restrict)
        self._run_on(engine, add_doc)
        merged = self._path_models(True, True)
        (staff,) = test_paths._resolved(merged, "doc").values()
        self.assertEqual(test_paths._strategies(staff), [access_set.Strategy.inline])
        # The merged migrations leak doc 1001, of a member of team 11.
        self.assertEqual(self._staff_docs(engine), [1000, 1001])
        again = self._produce(engine, merged)
        changes = {(type(op).__name__, getattr(op, "table_name", None)) for op in again}
        self.assertIn(("DropPolicyOp", "doc"), changes)
        self.assertIn(("CreatePolicyOp", "doc"), changes)
        self._run_on(engine, again)
        self.assertEqual(self._staff_docs(engine), [1000])
        self.assertEqual(
            [
                op
                for op in self._produce(engine, merged)
                if not isinstance(op, alembic_ops.CheckAccessSetOwnersOp)
            ],
            [],
        )

    def test_filtered_out_tables_with_stale_policies_warn(self) -> None:
        """A run that restricts team_staff but whose filters leave doc out
        keeps doc's view, proven against team_staff's old policies; it
        warns, naming doc.  Without the filter it rewrites doc's policy."""
        engine = self._scratch_database()
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        self.addCleanup(warnings.resetwarnings)
        self._run_on(engine, self._produce(engine, self._path_models(False, True)))
        restricted = self._path_models(True, True)

        def without_doc(
            obj: typing.Any, name: str | None, type_: str, *args: typing.Any
        ) -> bool:
            return not (type_ == "table" and name == "doc")

        with self.assertWarnsRegex(alembic_ops.ExcludedTablePoliciesWarning, "'doc'"):
            filtered = self._produce(engine, restricted, include_object=without_doc)
        self.assertNotIn("doc", {getattr(op, "table_name", None) for op in filtered})
        self._run_on(engine, filtered)
        self.assertEqual(self._staff_docs(engine), [1000, 1001])
        # Without the filter: no warning, and doc's policy is rewritten.
        with warnings.catch_warnings():
            warnings.simplefilter("error", alembic_ops.ExcludedTablePoliciesWarning)
            self._run_on(engine, self._produce(engine, restricted))
        self.assertEqual(self._staff_docs(engine), [1000])
        # Up to date: filtering doc out no longer warns.
        with warnings.catch_warnings():
            warnings.simplefilter("error", alembic_ops.ExcludedTablePoliciesWarning)
            self._produce(engine, restricted, include_object=without_doc)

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
        # The view owners are checked last, once RLS is set.
        self.assertIsInstance(ops[-1], alembic_ops.CheckAccessSetOwnersOp)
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
