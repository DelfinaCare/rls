"""Unit tests of session lookups (no database)."""

import typing
import unittest

import pydantic
import sqlalchemy as sa
from alembic import autogenerate
from alembic.operations import ops as alembic_ops_module
from sqlalchemy import orm

from rls import alembic_ops
from rls import lookup
from rls import policy
from rls import register

PROVIDER_ID = policy.ConditionArg(comparator_name="provider_id", type=sa.Integer)
members = sa.table(
    "members", sa.column("account_id", sa.Integer), sa.column("team_id", sa.Integer)
)
staff = sa.table(
    "staff", sa.column("provider_id", sa.Integer), sa.column("team_id", sa.Integer)
)
notes = sa.table("notes", sa.column("account_id", sa.Integer))


def _query(provider: sa.ColumnElement) -> sa.Select:
    return (
        sa.select(members.c.account_id)
        .select_from(members.join(staff, staff.c.team_id == members.c.team_id))
        .where(staff.c.provider_id == provider)
    )


def _lookup(
    strategy: lookup.Strategy = lookup.Strategy.function, **kw: typing.Any
) -> lookup.SessionLookup:
    return lookup.SessionLookup.from_sqla(
        "team_patients", _query, [PROVIDER_ID], strategy, **kw
    )


def _policy(used: lookup.SessionLookup) -> policy.Policy:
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
    def test_inline_is_a_correlated_exists(self) -> None:
        expr = _policy(_lookup(lookup.Strategy.inline)).expr
        self.assertIn(
            "EXISTS (SELECT 1 \nFROM members JOIN staff ON staff.team_id = "
            "members.team_id \nWHERE staff.provider_id = ",
            expr,
        )
        self.assertTrue(
            expr.endswith(
                f"{SETTING} IS NOT NULL AND members.account_id = notes.account_id))"
            )
        )

    def test_inline_uses_a_derived_table_when_needed(self) -> None:
        """When the key is not a column, or the lookup reads a table with the
        policy table's name (whose columns the policy's column would refer
        to), the query becomes a derived table."""
        unnested = lookup.SessionLookup.from_sqla(
            "unnested",
            lambda p: sa.select(
                sa.func.unnest(
                    sa.table("groups", sa.column("ids")).c.ids, type_=sa.Integer
                )
            ),
            [PROVIDER_ID],
            lookup.Strategy.inline,
        )
        same_table = sa.table("members", sa.column("account_id", sa.Integer))
        for used, column, alias in (
            (unnested, notes.c.account_id, "rls_lookup_unnested"),
            (
                _lookup(lookup.Strategy.inline),
                same_table.c.account_id,
                "rls_lookup_team_patients",
            ),
        ):
            with self.subTest(alias):
                sql_text = str(used.contains(column).compile())
                self.assertIn(f") AS {alias} \nWHERE {alias}.lookup_key = ", sql_text)

    def test_queries_that_may_aggregate_check_their_result(self) -> None:
        """An aggregate without GROUP BY returns a row even when the unset
        check removes every input row, so such queries check the result
        too; plain queries are left as they are."""
        aggregate = lookup.SessionLookup.from_sqla(
            "aggregate",
            lambda p: sa.select(
                sa.func.coalesce(sa.func.max(members.c.account_id), 1)
            ).where(members.c.team_id == p),
            [PROVIDER_ID],
        )
        self.assertIn(
            "FROM (SELECT coalesce(max(members.account_id), 1)", aggregate.query_sql
        )
        self.assertIn(") AS rls_lookup_query", aggregate.query_sql)
        self.assertEqual(aggregate.query_sql.count(f"{SETTING} IS NOT NULL"), 2)
        self.assertNotIn("rls_lookup_query", _lookup().query_sql)

    def test_inline_keeps_limits_groups_and_distinct_outside(self) -> None:
        """A condition pushed into a query with LIMIT, OFFSET, GROUP BY,
        HAVING or DISTINCT could select other keys, so those queries are
        derived tables."""
        for change in (
            lambda q: q.order_by(members.c.account_id).limit(1),
            lambda q: q.offset(1),
            lambda q: q.group_by(members.c.account_id),
            lambda q: q.group_by(members.c.account_id).having(sa.func.count() > 1),
            lambda q: q.distinct(),
        ):
            used = lookup.SessionLookup.from_sqla(
                "limited",
                lambda p, change=change: change(_query(p)),
                [PROVIDER_ID],
                lookup.Strategy.inline,
            )
            sql_text = str(used.contains(notes.c.account_id).compile())
            self.assertIn(") AS rls_lookup_limited \nWHERE ", sql_text)

    def test_inline_treats_any_table_or_alias_of_the_same_name_as_a_collision(
        self,
    ) -> None:
        other_notes = sa.table("notes", sa.column("account_id"), schema="other")
        aliased = sa.table("staff", sa.column("team_id")).alias("notes")
        subquery = sa.select(staff.c.team_id).subquery("notes")
        cte = sa.select(staff.c.team_id).cte("notes")
        for name, query in (
            ("schema", lambda p: _query(p).where(other_notes.c.account_id == p)),
            ("alias", lambda p: _query(p).where(aliased.c.team_id == p)),
            (
                "subquery",
                lambda p: _query(p).join(
                    subquery, subquery.c.team_id == members.c.team_id
                ),
            ),
            ("cte", lambda p: _query(p).join(cte, cte.c.team_id == members.c.team_id)),
        ):
            with self.subTest(name):
                used = lookup.SessionLookup.from_sqla(
                    "collides", query, [PROVIDER_ID], lookup.Strategy.inline
                )
                sql_text = str(used.contains(notes.c.account_id).compile())
                self.assertIn(
                    ") AS rls_lookup_collides \nWHERE "
                    "rls_lookup_collides.lookup_key = notes.account_id",
                    sql_text,
                )

    def test_the_derived_table_never_takes_the_policy_table_name(self) -> None:
        used = lookup.SessionLookup.from_sqla(
            "keys",
            lambda p: sa.select(
                sa.func.abs(members.c.account_id, type_=sa.Integer)
            ).where(members.c.team_id == p),
            [PROVIDER_ID],
            lookup.Strategy.inline,
        )
        shadowed = sa.table("rls_lookup_keys", sa.column("lookup_key", sa.Integer))
        sql_text = str(used.contains(shadowed.c.lookup_key).compile())
        self.assertIn(
            ") AS rls_lookup_q_keys \nWHERE rls_lookup_q_keys.lookup_key = "
            "rls_lookup_keys.lookup_key",
            sql_text,
        )

    def test_function_is_an_in_subquery(self) -> None:
        used = _lookup()
        self.assertTrue(
            _policy(used).expr.endswith(
                f"OR coalesce(notes.account_id IN (SELECT {used.helper_name}()), false)"
            )
        )

    def test_view_is_a_correlated_exists_over_the_view(self) -> None:
        used = _lookup(lookup.Strategy.view)
        self.assertIn(
            f"EXISTS (SELECT 1 \nFROM {used.helper_name} \n"
            f"WHERE {used.helper_name}.lookup_key = notes.account_id)",
            _policy(used).expr,
        )

    def test_bypass_is_checked_first(self) -> None:
        for strategy in lookup.Strategy:
            with self.subTest(strategy):
                self.assertTrue(
                    _policy(_lookup(strategy)).expr.startswith(
                        "(SELECT CAST(nullif(current_setting('rls.bypass_rls'"
                    )
                )

    def test_schema_qualified_columns_and_helpers(self) -> None:
        table = sa.table("Notes", sa.column("account_id"), schema="App")
        used = _lookup(lookup.Strategy.view, schema="Helpers")
        expr = policy.Policy.from_sqla(
            expr=lambda: used.contains(table.c.account_id),
            condition_args=[],
            cmd=policy.Command.select,
        ).expr
        self.assertIn(f'FROM "Helpers".{used.helper_name}', expr)
        self.assertIn('= "App"."Notes".account_id', expr)


class PolicyIntegrationTests(unittest.TestCase):
    def test_policy_records_the_lookups_and_their_context_fields(self) -> None:
        used = _lookup()
        p = _policy(used)
        self.assertEqual(p.lookups, (used,))
        self.assertEqual(p.comparator_names, ("provider_id",))

    def test_policies_without_lookups_are_unchanged(self) -> None:
        p = policy.Policy.from_sqla(
            expr=lambda x: sa.column("owner_id") == x,
            condition_args=[PROVIDER_ID],
            cmd=policy.Command.all,
        )
        self.assertEqual(p.lookups, ())
        self.assertEqual(p.comparator_names, ("provider_id",))

    def test_a_lookup_used_twice_is_recorded_once(self) -> None:
        used = _lookup()
        p = policy.Policy.from_sqla(
            expr=lambda: sa.or_(
                used.contains(notes.c.account_id), used.contains(notes.c.account_id)
            ),
            check_expr=lambda: used.contains(notes.c.account_id),
            condition_args=[],
            cmd=policy.Command.update,
        )
        self.assertEqual(p.lookups, (used,))

    def test_prebuilt_and_negated_expressions_are_recorded(self) -> None:
        used, other = _lookup(), _lookup(lookup.Strategy.view)
        prebuilt = used.contains(notes.c.account_id)
        p = policy.Policy.from_sqla(
            expr=lambda: sa.and_(prebuilt, sa.not_(other.contains(notes.c.account_id))),
            condition_args=[],
            cmd=policy.Command.select,
        )
        self.assertEqual(p.lookups, (used, other))
        self.assertIn("AND NOT (EXISTS (SELECT 1", p.expr)

    def test_changing_the_lookup_renames_the_helper_and_policy(self) -> None:
        base = _lookup()
        variants = [
            _lookup(lookup.Strategy.view),
            _lookup(security_definer=True),
            _lookup(owner="lookup_owner"),
            _lookup(grant_to=["app"]),
            _lookup(schema="other"),
            lookup.SessionLookup.from_sqla(
                "team_patients",
                lambda p: _query(p).where(members.c.account_id > 0),
                [PROVIDER_ID],
            ),
        ]
        names = {base.helper_name} | {v.helper_name for v in variants}
        self.assertEqual(len(names), len(variants) + 1)
        policy_names = {_policy(base).name} | {_policy(v).name for v in variants}
        self.assertEqual(len(policy_names), len(variants) + 1)
        self.assertEqual(_lookup().helper_name, base.helper_name)
        self.assertEqual(_lookup(), base)

    def test_helper_names_fit_postgres_identifiers(self) -> None:
        used = lookup.SessionLookup.from_sqla("x" * 80, _query, [PROVIDER_ID])
        name = typing.cast(str, used.helper_name)
        self.assertLessEqual(len(name.encode()), 63)
        self.assertTrue(name.startswith("rls_lookup_xxx"))

    def test_context_validation_covers_lookup_fields(self) -> None:
        class Context(pydantic.BaseModel):
            account_id: int

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base, Context)
        used = _lookup()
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

    def test_session_lookups_lists_helpers_once(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        function, view = _lookup(), _lookup(lookup.Strategy.view)
        inline = _lookup(lookup.Strategy.inline)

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
            sorted(u.helper_name or "" for u in lookup.session_lookups(Base.metadata)),
            sorted([function.helper_name or "", view.helper_name or ""]),
        )


class DDLTests(unittest.TestCase):
    def test_function(self) -> None:
        ddl = typing.cast(lookup.HelperDDL, _lookup().ddl)
        create, comment, revoke, revoke_inherited, grant = ddl.statements
        self.assertTrue(
            create.startswith(
                f"CREATE FUNCTION {ddl.name}() RETURNS SETOF INTEGER LANGUAGE sql "
                "STABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp\n"
                "BEGIN ATOMIC\nSELECT members.account_id AS lookup_key"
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
            lookup.HelperDDL,
            _lookup(
                security_definer=True,
                owner="Lookup Owner",
                grant_to=["app", "PUBLIC"],
                schema="Helpers",
            ).ddl,
        )
        name = f'"Helpers".{ddl.name}'
        self.assertIn(
            "STABLE PARALLEL SAFE SECURITY DEFINER SET search_path", ddl.create[0]
        )
        self.assertEqual(
            ddl.create[1:2] + ddl.create[3:],
            (
                f"REVOKE ALL ON FUNCTION {name}() FROM PUBLIC",
                f"GRANT EXECUTE ON FUNCTION {name}() TO app, PUBLIC",
                f'ALTER FUNCTION {name}() OWNER TO "Lookup Owner"',
            ),
        )

    def test_view(self) -> None:
        ddl = typing.cast(
            lookup.HelperDDL,
            _lookup(lookup.Strategy.view, owner="owner", grant_to=["app"]).ddl,
        )
        self.assertTrue(
            ddl.create[0].startswith(
                f"CREATE VIEW {ddl.name} (lookup_key) WITH (security_barrier) AS\n"
                "SELECT members.account_id AS lookup_key"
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
        used = _lookup(lookup.Strategy.inline)
        self.assertIsNone(used.helper_name)
        self.assertIsNone(used.ddl)

    def test_comment_round_trip(self) -> None:
        for strategy in (lookup.Strategy.function, lookup.Strategy.view):
            ddl = typing.cast(lookup.HelperDDL, _lookup(strategy, schema="s").ddl)
            self.assertEqual(lookup.HelperDDL.from_comment(ddl.comment), ddl)
        for comment in (None, "", "other", f"{lookup.LOOKUP_MARKER}{{", "rls_lookup"):
            self.assertIsNone(lookup.HelperDDL.from_comment(comment))

    def test_reflected_helpers_are_bound_to_their_schema(self) -> None:
        for strategy in (lookup.Strategy.function, lookup.Strategy.view):
            ddl = typing.cast(lookup.HelperDDL, _lookup(strategy).ddl)
            bound = ddl.in_schema("Tenant")
            self.assertEqual(bound.schema, "Tenant")
            self.assertIn(f'"Tenant".{ddl.name}', bound.create[0])
            self.assertTrue(all(f'"Tenant".{ddl.name}' in st for st in bound.create))
            self.assertIn(f'"Tenant".{ddl.name}', bound.drop)
            qualified = typing.cast(lookup.HelperDDL, _lookup(strategy, schema="s").ddl)
            self.assertIs(qualified.in_schema("other"), qualified)

    def test_the_comment_is_quoted(self) -> None:
        ddl = typing.cast(lookup.HelperDDL, _lookup().ddl)
        comment = ddl.statements[1]
        literal = comment.split(" IS ", 1)[1]
        self.assertEqual(literal[1:-1].replace("''", "'"), ddl.comment)


class ValidationTests(unittest.TestCase):
    def test_invalid_declarations(self) -> None:
        cases: list[tuple[type[Exception], str, typing.Callable[[], object]]] = [
            (
                ValueError,
                "lowercase identifier",
                lambda: lookup.SessionLookup.from_sqla("Bad", _query, [PROVIDER_ID]),
            ),
            (
                ValueError,
                "no condition_args",
                lambda: lookup.SessionLookup.from_sqla(
                    "x", lambda: sa.select(members.c.account_id), []
                ),
            ),
            (
                ValueError,
                "exactly one column",
                lambda: lookup.SessionLookup.from_sqla(
                    "x",
                    lambda p: sa.select(members.c.account_id, members.c.team_id),
                    [PROVIDER_ID],
                ),
            ),
            (
                TypeError,
                "must return a sqlalchemy Select",
                lambda: lookup.SessionLookup.from_sqla(
                    "x", lambda p: members.c.account_id == p, [PROVIDER_ID]
                ),
            ),
            (
                TypeError,
                "has no type",
                lambda: lookup.SessionLookup.from_sqla(
                    "x", lambda p: sa.select(sa.column("untyped")), [PROVIDER_ID]
                ),
            ),
            (
                ValueError,
                "security_definer",
                lambda: _lookup(lookup.Strategy.view, security_definer=True),
            ),
            (ValueError, "owner", lambda: _lookup(lookup.Strategy.inline, owner="o")),
            (
                ValueError,
                "nested lookups are not supported",
                lambda: lookup.SessionLookup.from_sqla(
                    "outer",
                    lambda p: _query(p).where(_lookup().contains(members.c.account_id)),
                    [PROVIDER_ID],
                ),
            ),
            (TypeError, "grant_to", lambda: _lookup(grant_to="app")),
            (ValueError, "grant_to", lambda: _lookup(grant_to=[])),
            (
                ValueError,
                "bound to the policy's table",
                lambda: _lookup().contains(sa.column("account_id")),
            ),
            (
                ValueError,
                "bound to the policy's table",
                lambda: _lookup().contains(sa.literal_column("notes.account_id")),
            ),
        ]
        for error, message, build in cases:
            with self.subTest(message), self.assertRaisesRegex(error, message):
                build()


class AlembicRenderTests(unittest.TestCase):
    def test_render_create_and_drop(self) -> None:
        ddl = typing.cast(lookup.HelperDDL, _lookup(schema="s").ddl)
        create = alembic_ops.CreateSessionLookupOp.from_ddl(ddl)
        drop = create.reverse()
        self.assertIsInstance(drop, alembic_ops.DropSessionLookupOp)
        self.assertEqual(drop.to_ddl(), ddl)
        self.assertEqual(drop.reverse().to_ddl(), ddl)
        rendered = autogenerate.render_python_code(
            alembic_ops_module.UpgradeOps(ops=[create, drop])
        )
        self.assertIn(
            "typing.cast(alembic_ops.RLSOp, op).create_rls_session_lookup("
            f"kind='FUNCTION', name={ddl.name!r}, create={list(ddl.create)!r}, "
            f"drop={ddl.drop!r}, schemaname='s')",
            rendered,
        )
        self.assertIn(
            "typing.cast(alembic_ops.RLSOp, op).drop_rls_session_lookup(", rendered
        )


if __name__ == "__main__":
    unittest.main()
