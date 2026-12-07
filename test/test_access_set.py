"""Unit tests of access sets (no database)."""

import typing
import unittest

import pydantic
import sqlalchemy as sa
from alembic import autogenerate
from alembic.operations import ops as alembic_ops_module
from sqlalchemy import orm

from rls import access_set
from rls import alembic_ops
from rls import policy
from rls import register

PROVIDER_ID = policy.ConditionArg(comparator_name="provider_id", type=sa.Integer)
team_accounts = sa.table(
    "team_accounts",
    sa.column("account_id", sa.Integer),
    sa.column("team_id", sa.Integer),
)
team_providers = sa.table(
    "team_providers",
    sa.column("provider_id", sa.Integer),
    sa.column("team_id", sa.Integer),
)
notes = sa.table("notes", sa.column("account_id", sa.Integer))


def _query(provider: sa.ColumnElement) -> sa.Select:
    return (
        sa.select(team_accounts.c.account_id)
        .select_from(
            team_accounts.join(
                team_providers, team_providers.c.team_id == team_accounts.c.team_id
            )
        )
        .where(team_providers.c.provider_id == provider)
    )


def _access_set(
    strategy: access_set.Strategy = access_set.Strategy.function, **kw: typing.Any
) -> access_set.AccessSet:
    return access_set.AccessSet.from_sqla(
        "provider_accounts", _query, [PROVIDER_ID], strategy, **kw
    )


def _policy(used: access_set.AccessSet) -> policy.Policy:
    return policy.Policy.from_sqla(
        expr=lambda: used.contains(notes.c.account_id),
        condition_args=[],
        cmd=policy.Command.all,
        name="team",
    )


SETTING = (
    "(SELECT CAST(nullif(current_setting('rls.provider_id', true), '') AS INTEGER))"
)


class RenderTests(unittest.TestCase):
    def test_views_check_table_wide_select_on_every_table(self) -> None:
        sql_ = _access_set(access_set.Strategy.view).query_sql
        for table in ("team_accounts", "team_providers"):
            self.assertIn(
                f"pg_catalog.has_table_privilege(CAST('{table}' AS regclass), "
                "'SELECT')",
                sql_,
            )
        # Functions and inline read the tables as the session.
        self.assertNotIn("has_table_privilege", _access_set().query_sql)

    def test_views_refuse_what_they_cannot_check(self) -> None:
        """A view reads with its owner's privileges; queries whose reads
        cannot be told are refused (a function accepts them)."""
        queries: dict[str, typing.Callable[[typing.Any], sa.Select]] = {
            "literal": lambda provider: sa.select(
                sa.literal_column("(SELECT id FROM secret LIMIT 1)", sa.Integer)
            ).where(team_providers.c.provider_id == provider),
            "superscript": lambda provider: sa.select(
                sa.literal_column("²", sa.Integer)
            ).where(team_providers.c.provider_id == provider),
            "text": lambda provider: sa.select(team_providers.c.team_id).where(
                team_providers.c.provider_id == provider, sa.text("true")
            ),
            "text from": lambda provider: (
                sa.select(sa.column("id", sa.Integer))
                .select_from(sa.text("secret"))
                .where(sa.column("provider_id") == provider)
            ),
            "order by name": lambda provider: (
                sa.select(team_providers.c.team_id)
                .where(team_providers.c.provider_id == provider)
                .order_by("team_id")
                .limit(1)
            ),
            "values": lambda provider: sa.select(
                sa.values(sa.column("id", sa.Integer), name="v").data([(1,)]).c.id
            ).where(provider.is_not(None)),
        }
        for label, query in queries.items():
            with self.subTest(label):
                with self.assertRaisesRegex(ValueError, "cannot be checked"):
                    access_set.AccessSet.from_sqla(
                        "refused", query, [PROVIDER_ID], access_set.Strategy.view
                    )
                access_set.AccessSet.from_sqla(
                    "refused", query, [PROVIDER_ID], access_set.Strategy.function
                )
        # Context values, numbers, functions, aliases, samples and
        # subqueries are fine.
        alias = team_providers.alias("s")
        sample = team_accounts.tablesample(sa.func.bernoulli(100))
        inner = (
            sa.select(team_providers.c.team_id)
            .where(team_providers.c.provider_id == 1)
            .subquery()
        )
        accepted = access_set.AccessSet.from_sqla(
            "accepted",
            lambda provider: (
                sa.select(sa.func.coalesce(sample.c.account_id, 0))
                .select_from(sample.join(alias, alias.c.team_id == sample.c.team_id))
                .where(
                    alias.c.provider_id == provider,
                    sample.c.team_id.in_(sa.select(inner)),
                )
                .limit(sa.literal_column("1"))
            ),
            [PROVIDER_ID],
            access_set.Strategy.view,
        )
        for table in ("team_accounts", "team_providers"):
            self.assertIn(f"CAST('{table}' AS regclass)", accepted.query_sql)

    def test_owner_names_are_read_whatever_they_contain(self) -> None:
        for owner, rendered in (
            ("weird OWNER TO x", '"weird OWNER TO x"'),
            ("CURRENT_USER", "CURRENT_USER"),
            ("plain", "plain"),
        ):
            used = _access_set(access_set.Strategy.view, owner=owner)
            ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
            self.assertEqual(access_set._owner_name(ddl), rendered)

    def test_offline_checks_quote_with_a_tag_their_body_lacks(self) -> None:
        statement = alembic_ops._raise_if(
            "SELECT false", {}, "never", before="SELECT '$rls_check$'"
        )
        tag = statement.split(" ", 2)[1]
        self.assertEqual(tag, "$rls_check_$")
        self.assertTrue(statement.endswith(tag))
        self.assertEqual(statement.count(tag), 2)

    def test_inline_is_a_correlated_exists(self) -> None:
        expr = _policy(_access_set(access_set.Strategy.inline)).expr
        self.assertIn(
            "EXISTS (SELECT 1 \nFROM team_accounts JOIN team_providers ON team_providers.team_id = "
            "team_accounts.team_id \nWHERE team_providers.provider_id = ",
            expr,
        )
        self.assertTrue(
            expr.endswith("AND team_accounts.account_id = notes.account_id)))")
        )

    def test_inline_uses_a_derived_table_when_needed(self) -> None:
        """When the key is not a column, or the access set reads a table with the
        policy table's name (whose columns the policy's column would refer
        to), the query becomes a derived table."""
        unnested = access_set.AccessSet.from_sqla(
            "unnested",
            lambda p: sa.select(
                sa.func.unnest(
                    sa.table("groups", sa.column("ids")).c.ids, type_=sa.Integer
                )
            ),
            [PROVIDER_ID],
            access_set.Strategy.inline,
        )
        same_table = sa.table("team_accounts", sa.column("account_id", sa.Integer))
        for used, column, alias in (
            (unnested, notes.c.account_id, "rls_access_set_unnested"),
            (
                _access_set(access_set.Strategy.inline),
                same_table.c.account_id,
                "rls_access_set_provider_accounts",
            ),
        ):
            with self.subTest(alias):
                sql_text = str(used.contains(column).compile())
                self.assertIn(f") AS {alias} \nWHERE {alias}.set_key = ", sql_text)

    def test_the_unset_check_is_part_of_the_policy(self) -> None:
        """contains() is false while a context value is unset, and the check
        comes first, so the access set does not run.  The database object
        checks too, for roles that select from it directly: in the query's
        WHERE, before conditions that could fail on an unset value, and on
        the key.  Only the plain joins Policy.from_path writes skip the
        former: a condition without column references (in a query joining
        several tables) would make Postgres plan the joins far longer."""
        for strategy in access_set.Strategy:
            with self.subTest(strategy):
                used = _access_set(strategy)
                self.assertIn(f"AND {SETTING} IS NOT NULL", used.query_sql)
                generated = _access_set(strategy, _generated=True)
                self.assertNotIn(f"AND {SETTING} IS NOT NULL", generated.query_sql)
                self.assertIn(f"WHERE CASE WHEN ({SETTING} IS NOT NULL", used.query_sql)
                self.assertIn(
                    "THEN rls_access_set_keys.set_key END IS DISTINCT FROM NULL",
                    used.query_sql,
                )
                expr = _policy(used).expr
                if strategy is access_set.Strategy.view:
                    # The view checks it after the session's privileges,
                    # which a check in the policy would skip.
                    self.assertNotIn(f"{SETTING} IS NOT NULL", expr)
                else:
                    self.assertIn(f"OR ({SETTING} IS NOT NULL AND ", expr)

    def test_inline_keeps_limits_groups_and_distinct_outside(self) -> None:
        """A condition pushed into a query with LIMIT, OFFSET, GROUP BY,
        HAVING or DISTINCT could select other keys, so those queries are
        derived tables."""
        for change in (
            lambda q: q.order_by(team_accounts.c.account_id).limit(1),
            lambda q: q.offset(1),
            lambda q: q.group_by(team_accounts.c.account_id),
            lambda q: q.group_by(team_accounts.c.account_id).having(
                sa.func.count() > 1
            ),
            lambda q: q.distinct(),
        ):
            used = access_set.AccessSet.from_sqla(
                "limited",
                lambda p, change=change: change(_query(p)),
                [PROVIDER_ID],
                access_set.Strategy.inline,
            )
            sql_text = str(used.contains(notes.c.account_id).compile())
            self.assertIn(") AS rls_access_set_limited \nWHERE ", sql_text)

    def test_inline_treats_any_table_or_alias_of_the_same_name_as_a_collision(
        self,
    ) -> None:
        other_notes = sa.table("notes", sa.column("account_id"), schema="other")
        aliased = sa.table("team_providers", sa.column("team_id")).alias("notes")
        subquery = sa.select(team_providers.c.team_id).subquery("notes")
        cte = sa.select(team_providers.c.team_id).cte("notes")
        for name, query in (
            ("schema", lambda p: _query(p).where(other_notes.c.account_id == p)),
            ("alias", lambda p: _query(p).where(aliased.c.team_id == p)),
            (
                "subquery",
                lambda p: _query(p).join(
                    subquery, subquery.c.team_id == team_accounts.c.team_id
                ),
            ),
            (
                "cte",
                lambda p: _query(p).join(cte, cte.c.team_id == team_accounts.c.team_id),
            ),
        ):
            with self.subTest(name):
                used = access_set.AccessSet.from_sqla(
                    "collides", query, [PROVIDER_ID], access_set.Strategy.inline
                )
                sql_text = str(used.contains(notes.c.account_id).compile())
                self.assertIn(
                    ") AS rls_access_set_collides \nWHERE "
                    "rls_access_set_collides.set_key = notes.account_id",
                    sql_text,
                )

    def test_the_derived_table_never_takes_the_policy_table_name(self) -> None:
        used = access_set.AccessSet.from_sqla(
            "keys",
            lambda p: sa.select(
                sa.func.abs(team_accounts.c.account_id, type_=sa.Integer)
            ).where(team_accounts.c.team_id == p),
            [PROVIDER_ID],
            access_set.Strategy.inline,
        )
        shadowed = sa.table("rls_access_set_keys", sa.column("set_key", sa.Integer))
        sql_text = str(used.contains(shadowed.c.set_key).compile())
        self.assertIn(
            ") AS rls_access_set_q_keys \nWHERE rls_access_set_q_keys.set_key = "
            "rls_access_set_keys.set_key",
            sql_text,
        )

    def test_anonymous_aliases_count_as_collisions(self) -> None:
        """team_providers.alias() renders as team_providers_1, only known once compiled: a
        policy table of that name would capture the key's reference."""
        anonymous = team_providers.alias()
        used = access_set.AccessSet.from_sqla(
            "anon",
            lambda p: (
                sa.select(team_accounts.c.account_id)
                .select_from(
                    team_accounts.join(
                        anonymous, anonymous.c.team_id == team_accounts.c.team_id
                    )
                )
                .where(anonymous.c.provider_id == p)
            ),
            [PROVIDER_ID],
            access_set.Strategy.inline,
        )
        team_providers_1 = sa.table(
            "team_providers_1", sa.column("account_id", sa.Integer)
        )
        sql_text = str(used.contains(team_providers_1.c.account_id).compile())
        self.assertIn("JOIN team_providers AS team_providers_1", sql_text)
        self.assertIn(
            ") AS rls_access_set_anon \nWHERE "
            "rls_access_set_anon.set_key = team_providers_1.account_id",
            sql_text,
        )

    def test_literal_sql_counts_as_a_collision(self) -> None:
        """Literal SQL can name any table or alias, e.g. one called notes
        that would capture the policy's reference to its own row."""
        hidden = sa.text("note_keys AS notes")
        for name, query in (
            (
                "text",
                lambda p: (
                    sa.select(team_accounts.c.account_id)
                    .select_from(team_accounts, hidden)
                    .where(team_accounts.c.team_id == p)
                ),
            ),
            (
                "literal_column",
                lambda p: sa.select(team_accounts.c.account_id).where(
                    team_accounts.c.team_id == p,
                    sa.literal_column("EXISTS (SELECT 1 FROM note_keys AS notes)"),
                ),
            ),
        ):
            with self.subTest(name):
                used = access_set.AccessSet.from_sqla(
                    "literal", query, [PROVIDER_ID], access_set.Strategy.inline
                )
                sql_text = str(used.contains(notes.c.account_id).compile())
                self.assertIn(
                    ") AS rls_access_set_literal \nWHERE "
                    "rls_access_set_literal.set_key = notes.account_id",
                    sql_text,
                )
        # Context values and numbers are literal too, but name no table.
        plain = access_set.AccessSet.from_sqla(
            "plain",
            lambda p: (
                sa.select(team_accounts.c.account_id)
                .where(team_accounts.c.team_id == p)
                .limit(sa.literal_column("1"))
            ),
            [PROVIDER_ID],
            access_set.Strategy.inline,
        )
        self.assertIsNotNone(access_set._from_names(plain.query))

    def test_names_are_compared_as_postgres_truncates_them(self) -> None:
        """A derived table alias, or a table the query reads, whose name
        Postgres truncates to the policy table's name collides with it."""
        long = "x" * 80
        used = access_set.AccessSet.from_sqla(
            long,
            lambda p: sa.select(
                sa.func.abs(team_accounts.c.account_id, type_=sa.Integer)
            ).where(team_accounts.c.team_id == p),
            [PROVIDER_ID],
            access_set.Strategy.inline,
        )
        truncated = f"rls_access_set_{long}"[:63]
        shadowed = sa.table(truncated, sa.column("set_key", sa.Integer))
        sql_text = str(used.contains(shadowed.c.set_key).compile())
        alias = f"rls_access_set_q_{long}"[:63]
        self.assertIn(f") AS {alias} \nWHERE {alias}.set_key = ", sql_text)
        # A table the query reads, truncated to the policy table's name.
        long_table = sa.table("t" * 70, sa.column("k", sa.Integer))
        reads = access_set.AccessSet.from_sqla(
            "reads_long",
            lambda p: sa.select(long_table.c.k).where(long_table.c.k == p),
            [PROVIDER_ID],
            access_set.Strategy.inline,
        )
        policy_table = sa.table("t" * 63, sa.column("k", sa.Integer))
        sql_text = str(reads.contains(policy_table.c.k).compile())
        self.assertIn(") AS rls_access_set_reads_long \nWHERE ", sql_text)

    def test_functions_are_parallel_restricted_unless_declared_safe(self) -> None:
        """Postgres trusts the label, and a query may call functions that
        are not parallel safe."""
        default = typing.cast(access_set.AccessSetDDL, _access_set().ddl)
        self.assertIn(" PARALLEL RESTRICTED ", default.create[0])
        safe = typing.cast(access_set.AccessSetDDL, _access_set(parallel_safe=True).ddl)
        self.assertIn(" PARALLEL SAFE ", safe.create[0])
        self.assertNotEqual(default.name, safe.name)
        with self.assertRaisesRegex(ValueError, "parallel_safe"):
            _access_set(access_set.Strategy.view, parallel_safe=True)

    def test_views_check_usage_on_the_schemas_they_read(self) -> None:
        sql_text = _access_set(access_set.Strategy.view).query_sql
        for table in ("team_accounts", "team_providers"):
            self.assertIn(
                "pg_catalog.has_schema_privilege((SELECT pg_catalog.pg_class.relnamespace "
                "\nFROM pg_catalog.pg_class \nWHERE pg_catalog.pg_class.oid = "
                f"CAST('{table}' AS regclass)), 'USAGE')",
                sql_text,
            )

    def test_function_is_an_in_subquery(self) -> None:
        used = _access_set()
        self.assertTrue(
            _policy(used).expr.endswith(
                f"IS NOT NULL AND coalesce(notes.account_id IN "
                f"(SELECT {used.object_name}()), false))"
            )
        )

    def test_view_is_a_correlated_exists_over_the_view(self) -> None:
        used = _access_set(access_set.Strategy.view)
        self.assertIn(
            f"EXISTS (SELECT 1 \nFROM {used.object_name} \n"
            f"WHERE {used.object_name}.set_key = notes.account_id)",
            _policy(used).expr,
        )

    def test_bypass_is_checked_first(self) -> None:
        for strategy in access_set.Strategy:
            with self.subTest(strategy):
                self.assertTrue(
                    _policy(_access_set(strategy)).expr.startswith(
                        "(SELECT CAST(nullif(current_setting('rls.bypass_rls'"
                    )
                )

    def test_schema_qualified_columns_and_helpers(self) -> None:
        table = sa.table("Notes", sa.column("account_id"), schema="App")
        used = _access_set(access_set.Strategy.view, schema="Helpers")
        expr = policy.Policy.from_sqla(
            expr=lambda: used.contains(table.c.account_id),
            condition_args=[],
            cmd=policy.Command.select,
        ).expr
        self.assertIn(f'FROM "Helpers".{used.object_name}', expr)
        self.assertIn('= "App"."Notes".account_id', expr)


class PolicyIntegrationTests(unittest.TestCase):
    def test_policy_records_the_access_sets_and_their_context_fields(self) -> None:
        used = _access_set()
        p = _policy(used)
        self.assertEqual(p.access_sets, (used,))
        self.assertEqual(p.comparator_names, ("provider_id",))

    def test_policies_without_access_sets_are_unchanged(self) -> None:
        p = policy.Policy.from_sqla(
            expr=lambda x: sa.column("owner_id") == x,
            condition_args=[PROVIDER_ID],
            cmd=policy.Command.all,
        )
        self.assertEqual(p.access_sets, ())
        self.assertEqual(p.comparator_names, ("provider_id",))

    def test_a_access_set_used_twice_is_recorded_once(self) -> None:
        used = _access_set()
        p = policy.Policy.from_sqla(
            expr=lambda: sa.or_(
                used.contains(notes.c.account_id), used.contains(notes.c.account_id)
            ),
            check_expr=lambda: used.contains(notes.c.account_id),
            condition_args=[],
            cmd=policy.Command.update,
        )
        self.assertEqual(p.access_sets, (used,))

    def test_prebuilt_and_negated_expressions_are_recorded(self) -> None:
        used, other = _access_set(), _access_set(access_set.Strategy.view)
        prebuilt = used.contains(notes.c.account_id)
        p = policy.Policy.from_sqla(
            expr=lambda: sa.and_(prebuilt, sa.not_(other.contains(notes.c.account_id))),
            condition_args=[],
            cmd=policy.Command.select,
        )
        self.assertEqual(p.access_sets, (used, other))
        self.assertIn(" AND NOT ", p.expr)
        # A view's membership checks the session's privileges first.
        self.assertIn(
            "AND NOT CASE WHEN (SELECT pg_catalog.has_table_privilege(", p.expr
        )
        self.assertIn("THEN EXISTS (SELECT 1", p.expr)

    def test_changing_the_access_set_renames_the_helper_and_policy(self) -> None:
        base = _access_set()
        variants = [
            _access_set(access_set.Strategy.view),
            _access_set(security_definer=True),
            _access_set(owner="access_set_owner"),
            _access_set(grant_to=["app"]),
            _access_set(schema="other"),
            access_set.AccessSet.from_sqla(
                "provider_accounts",
                lambda p: _query(p).where(team_accounts.c.account_id > 0),
                [PROVIDER_ID],
            ),
        ]
        names = {base.object_name} | {v.object_name for v in variants}
        self.assertEqual(len(names), len(variants) + 1)
        policy_names = {_policy(base).name} | {_policy(v).name for v in variants}
        self.assertEqual(len(policy_names), len(variants) + 1)
        self.assertEqual(_access_set().object_name, base.object_name)
        self.assertEqual(_access_set(), base)

    def test_object_names_fit_postgres_identifiers(self) -> None:
        used = access_set.AccessSet.from_sqla("x" * 80, _query, [PROVIDER_ID])
        name = typing.cast(str, used.object_name)
        self.assertLessEqual(len(name.encode()), 63)
        self.assertTrue(name.startswith("rls_access_set_xxx"))

    def test_context_validation_covers_access_set_fields(self) -> None:
        class Context(pydantic.BaseModel):
            account_id: int

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base, Context)
        used = _access_set()
        with self.assertRaisesRegex(ValueError, "provider_id"):
            # Mapping the class registers its policies, which raises.
            type(
                "Note",
                (Base,),
                {
                    "__tablename__": "notes",
                    "id": orm.mapped_column(sa.Integer, primary_key=True),
                    "__rls_policies__": [_policy(used)],
                },
            )

    def test_session_access_sets_lists_helpers_once(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        function, view = _access_set(), _access_set(access_set.Strategy.view)
        inline = _access_set(access_set.Strategy.inline)

        class Note(Base):
            __tablename__ = "notes"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                _policy(function),
                _policy(inline),
                policy.Policy.from_sqla(
                    expr=lambda: view.contains(notes.c.account_id),
                    condition_args=[],
                    cmd=policy.Command.select,
                    name="other",
                ),
            ]

        class Other(Base):
            __tablename__ = "others"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [_policy(function)]

        # Mapping the classes registered their policies.
        self.assertEqual(
            {Note.__tablename__, Other.__tablename__}, set(Base.metadata.tables)
        )
        self.assertEqual(
            sorted(
                u.object_name or "" for u in access_set.used_access_sets(Base.metadata)
            ),
            sorted([function.object_name or "", view.object_name or ""]),
        )


class DDLTests(unittest.TestCase):
    def test_function(self) -> None:
        ddl = typing.cast(access_set.AccessSetDDL, _access_set().ddl)
        create, comment, revoke, revoke_inherited, grant = ddl.statements
        self.assertTrue(
            create.startswith(
                f"CREATE FUNCTION {ddl.name}() RETURNS SETOF INTEGER LANGUAGE sql "
                "STABLE PARALLEL RESTRICTED SET search_path = pg_catalog, pg_temp\n"
                "BEGIN ATOMIC\nSELECT rls_access_set_keys.set_key \n"
                "FROM (SELECT team_accounts.account_id AS set_key"
            )
        )
        self.assertNotIn("SECURITY DEFINER", create)
        self.assertTrue(comment.startswith(f"COMMENT ON FUNCTION {ddl.name}() IS "))
        self.assertEqual(revoke, f"REVOKE ALL ON FUNCTION {ddl.name}() FROM PUBLIC")
        self.assertTrue(revoke_inherited.startswith("DO $rls_revoke$"))
        self.assertIn(f"'{ddl.name}()'::regprocedure", revoke_inherited)
        self.assertIn("'REVOKE ALL ON FUNCTION %s FROM %s'", revoke_inherited)
        self.assertEqual(grant, f"GRANT EXECUTE ON FUNCTION {ddl.name}() TO PUBLIC")
        self.assertEqual(ddl.drop, f"DROP FUNCTION IF EXISTS {ddl.name}()")

    def test_definer_function_with_owner_and_roles(self) -> None:
        ddl = typing.cast(
            access_set.AccessSetDDL,
            _access_set(
                security_definer=True,
                owner="Set Owner",
                grant_to=["app", "PUBLIC"],
                schema="Helpers",
            ).ddl,
        )
        name = f'"Helpers".{ddl.name}'
        self.assertIn(
            "STABLE PARALLEL RESTRICTED SECURITY DEFINER SET search_path", ddl.create[0]
        )
        self.assertEqual(
            ddl.create[1:2] + ddl.create[3:],
            (
                f"REVOKE ALL ON FUNCTION {name}() FROM PUBLIC",
                f"GRANT EXECUTE ON FUNCTION {name}() TO app, PUBLIC",
                f'ALTER FUNCTION {name}() OWNER TO "Set Owner"',
            ),
        )

    def test_view(self) -> None:
        ddl = typing.cast(
            access_set.AccessSetDDL,
            _access_set(access_set.Strategy.view, owner="owner", grant_to=["app"]).ddl,
        )
        self.assertTrue(
            ddl.create[0].startswith(
                f"CREATE VIEW {ddl.name} (set_key) WITH (security_barrier) AS\n"
                "SELECT rls_access_set_keys.set_key \n"
                "FROM (SELECT team_accounts.account_id AS set_key"
            )
        )
        self.assertIn(f"'{ddl.name}'::regclass", ddl.create[1])
        self.assertIn("'REVOKE ALL ON TABLE %s FROM %s'", ddl.create[1])
        self.assertEqual(
            ddl.create[2:],
            (
                f"GRANT SELECT ON {ddl.name} TO app",
                f"ALTER VIEW {ddl.name} OWNER TO owner",
            ),
        )
        self.assertEqual(ddl.drop, f"DROP VIEW IF EXISTS {ddl.name}")

    def test_inline_has_no_helper(self) -> None:
        used = _access_set(access_set.Strategy.inline)
        self.assertIsNone(used.object_name)
        self.assertIsNone(used.ddl)

    def test_comment_round_trip(self) -> None:
        for strategy in (access_set.Strategy.function, access_set.Strategy.view):
            ddl = typing.cast(
                access_set.AccessSetDDL, _access_set(strategy, schema="s").ddl
            )
            self.assertEqual(access_set.AccessSetDDL.from_comment(ddl.comment), ddl)
        for comment in (
            None,
            "",
            "other",
            f"{access_set.ACCESS_SET_MARKER}{{",
            "rls_access_set",
        ):
            self.assertIsNone(access_set.AccessSetDDL.from_comment(comment))

    def test_reflected_helpers_are_bound_to_their_schema(self) -> None:
        for strategy in (access_set.Strategy.function, access_set.Strategy.view):
            ddl = typing.cast(access_set.AccessSetDDL, _access_set(strategy).ddl)
            bound = ddl.in_schema("Tenant")
            self.assertEqual(bound.schema, "Tenant")
            self.assertIn(f'"Tenant".{ddl.name}', bound.create[0])
            self.assertTrue(all(f'"Tenant".{ddl.name}' in st for st in bound.create))
            self.assertIn(f'"Tenant".{ddl.name}', bound.drop)
            qualified = typing.cast(
                access_set.AccessSetDDL, _access_set(strategy, schema="s").ddl
            )
            self.assertIs(qualified.in_schema("other"), qualified)

    def test_schemas_with_quotes_are_escaped_in_literals(self) -> None:
        """The helper's name also appears in string literals (its revoke
        block casts it to regprocedure or regclass)."""
        for strategy in (access_set.Strategy.function, access_set.Strategy.view):
            ddl = typing.cast(access_set.AccessSetDDL, _access_set(strategy).ddl)
            bound = ddl.in_schema("tenant's")
            text = "\n".join(bound.create)
            literal = (
                f"'\"tenant''s\".{ddl.name}()'"
                if strategy is access_set.Strategy.function
                else f"'\"tenant''s\".{ddl.name}'"
            )
            self.assertIn(literal, text)
            self.assertNotIn("'\"tenant's\".", text)
            self.assertIn(f'"tenant\'s".{ddl.name}', bound.create[0])

    def test_the_comment_is_quoted(self) -> None:
        ddl = typing.cast(access_set.AccessSetDDL, _access_set().ddl)
        comment = ddl.statements[1]
        literal = comment.split(" IS ", 1)[1]
        self.assertEqual(literal[1:-1].replace("''", "'"), ddl.comment)


class ValidationTests(unittest.TestCase):
    def test_invalid_declarations(self) -> None:
        cases: list[tuple[type[Exception], str, typing.Callable[[], object]]] = [
            (
                ValueError,
                "lowercase identifier",
                lambda: access_set.AccessSet.from_sqla("Bad", _query, [PROVIDER_ID]),
            ),
            (
                ValueError,
                "no condition_args",
                lambda: access_set.AccessSet.from_sqla(
                    "x", lambda: sa.select(team_accounts.c.account_id), []
                ),
            ),
            (
                ValueError,
                "exactly one column",
                lambda: access_set.AccessSet.from_sqla(
                    "x",
                    lambda p: sa.select(
                        team_accounts.c.account_id, team_accounts.c.team_id
                    ),
                    [PROVIDER_ID],
                ),
            ),
            (
                TypeError,
                "must return a sqlalchemy Select",
                lambda: access_set.AccessSet.from_sqla(
                    "x", lambda p: team_accounts.c.account_id == p, [PROVIDER_ID]
                ),
            ),
            (
                TypeError,
                "has no type",
                lambda: access_set.AccessSet.from_sqla(
                    "x", lambda p: sa.select(sa.column("untyped")), [PROVIDER_ID]
                ),
            ),
            (
                ValueError,
                "security_definer",
                lambda: _access_set(access_set.Strategy.view, security_definer=True),
            ),
            (
                ValueError,
                "owner",
                lambda: _access_set(access_set.Strategy.inline, owner="o"),
            ),
            (
                ValueError,
                "nested access sets are not supported",
                lambda: access_set.AccessSet.from_sqla(
                    "outer",
                    lambda p: _query(p).where(
                        _access_set().contains(team_accounts.c.account_id)
                    ),
                    [PROVIDER_ID],
                ),
            ),
            (TypeError, "grant_to", lambda: _access_set(grant_to="app")),
            (ValueError, "grant_to", lambda: _access_set(grant_to=[])),
            (
                ValueError,
                "bound to the policy's table",
                lambda: _access_set().contains(sa.column("account_id")),
            ),
            (
                ValueError,
                "bound to the policy's table",
                lambda: _access_set().contains(sa.literal_column("notes.account_id")),
            ),
        ]
        for error, message, build in cases:
            with self.subTest(message), self.assertRaisesRegex(error, message):
                build()


class AlembicRenderTests(unittest.TestCase):
    def test_render_create_and_drop(self) -> None:
        """One operation per kind of helper, without a kind argument."""
        for strategy, kind_op, kind in (
            (
                access_set.Strategy.function,
                "function",
                alembic_ops.CreateAccessSetFunctionOp,
            ),
            (access_set.Strategy.view, "view", alembic_ops.CreateAccessSetViewOp),
        ):
            with self.subTest(kind_op):
                ddl = typing.cast(
                    access_set.AccessSetDDL, _access_set(strategy, schema="s").ddl
                )
                create = alembic_ops.CreateAccessSetOp.from_ddl(ddl)
                self.assertIsInstance(create, kind)
                drop = create.reverse()
                self.assertIsInstance(drop, alembic_ops.DropAccessSetOp)
                self.assertEqual(drop.KIND, ddl.kind)
                self.assertEqual(drop.to_ddl(), ddl)
                self.assertEqual(drop.reverse().to_ddl(), ddl)
                self.assertEqual(
                    create.to_diff_tuple(),
                    (f"create_rls_access_set_{kind_op}", "s", ddl.name),
                )
                rendered = autogenerate.render_python_code(
                    alembic_ops_module.UpgradeOps(ops=[create, drop])
                )
                self.assertIn(
                    "typing.cast(alembic_ops.RLSOp, op)."
                    f"create_rls_access_set_{kind_op}("
                    f"name={ddl.name!r}, create={list(ddl.create)!r}, "
                    f"drop={ddl.drop!r}, schemaname='s')",
                    rendered,
                )
                self.assertIn(
                    f"typing.cast(alembic_ops.RLSOp, op).drop_rls_access_set_{kind_op}(",
                    rendered,
                )
                self.assertNotIn("kind=", rendered)


if __name__ == "__main__":
    unittest.main()
