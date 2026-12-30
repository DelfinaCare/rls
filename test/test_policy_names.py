"""Tests of policies created under plain names, without a hash of their
definition (``register.base_wrapper(Base, hash_policy_names=False)``)."""

import typing
import unittest

import sqlalchemy
import testing.postgresql
from alembic import autogenerate
from alembic import operations as alembic_operations
from alembic.operations import ops as alembic_ops_module
from alembic.runtime import migration
from sqlalchemy import exc
from sqlalchemy import orm
from sqlalchemy import sql

from rls import alembic_ops
from rls import create_policies
from rls import policy
from rls import register

_OWNER = policy.ConditionArg(comparator_name="account_id", type=sqlalchemy.Integer)


def _policy(
    name: str | None = "Items owner",
    column: str = "owner_id",
    cmd: policy.Command = policy.Command.all,
    **kw: typing.Any,
) -> policy.Policy:
    return policy.Policy.from_sqla(
        expr=lambda x: sql.column(column) == x,
        condition_args=[_OWNER],
        cmd=cmd,
        name=name,
        **kw,
    )


def _base(
    *policies: typing.Any,
    hash_policy_names: bool | None = False,
    columns: typing.Sequence[str] = ("owner_id",),
    column_type: typing.Any = sqlalchemy.Integer,
    schema: str | None = None,
) -> type[orm.DeclarativeBase]:
    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base, hash_policy_names=hash_policy_names)
    type(
        "Item",
        (Base,),
        {
            "__tablename__": "items",
            "__table_args__": {"schema": schema},
            "id": orm.mapped_column(sqlalchemy.Integer, primary_key=True),
            **{column: orm.mapped_column(column_type) for column in columns},
            "__rls_policies__": list(policies),
        },
    )
    return Base


def _names(Base: type[orm.DeclarativeBase]) -> list[str]:
    return [p.name for p in policy.resolved_policies(Base.metadata)["items"]]


class TestNames(unittest.TestCase):
    def test_given_names_are_used_as_is(self) -> None:
        self.assertEqual(_names(_base(_policy())), ["Items owner"])

    def test_generated_names_have_no_hash(self) -> None:
        by_owner = policy.Policy.from_column(
            "owner_id", condition_arg=_OWNER, cmd=policy.Command.select
        )
        self.assertEqual(
            _names(_base(by_owner, _policy(None, cmd=policy.Command.update))),
            [
                "permissive_owner_id_account_id_select",
                "permissive_account_id_update",
                "bypass_rls_insert",
                "bypass_rls_delete",
            ],
        )

    def test_long_names_are_truncated_like_postgres_does(self) -> None:
        self.assertEqual(_names(_base(_policy("é" * 40))), ["é" * 31])

    def test_hashed_by_default(self) -> None:
        for choice in (None, True):
            with self.subTest(choice):
                (name,) = _names(_base(_policy(), hash_policy_names=choice))
                self.assertRegex(name, r"^items owner_[0-9a-z]{8}$")

    def test_registering_again_keeps_the_choice(self) -> None:
        Base = _base(_policy())
        register.base_wrapper(Base)
        self.assertEqual(_names(Base), ["Items owner"])
        register.base_wrapper(Base, hash_policy_names=True)
        self.assertRegex(_names(Base)[0], r"^items owner_[0-9a-z]{8}$")

    def test_policies_without_a_plain_name_are_unchanged(self) -> None:
        written = policy.Policy(name="Written", expr="true")
        external = policy.ExternalPolicy(name="External")
        self.assertEqual(_names(_base(written, external)), ["Written", "External"])


class TestAutogenerate(unittest.TestCase):
    postgresql: testing.postgresql.Postgresql
    engine: sqlalchemy.Engine
    url: sqlalchemy.URL

    @classmethod
    def setUpClass(cls) -> None:
        cls.postgresql = testing.postgresql.Postgresql()
        cls.addClassCleanup(cls.postgresql.stop)
        cls.url = sqlalchemy.make_url(cls.postgresql.url()).set(
            drivername="postgresql+psycopg"
        )
        cls.engine = sqlalchemy.create_engine(cls.url)
        cls.addClassCleanup(cls.engine.dispose)
        with cls.engine.begin() as connection:
            for statement in (
                "CREATE ROLE a",
                "CREATE ROLE b",
                "CREATE ROLE reader LOGIN",
                "CREATE SCHEMA other",
            ):
                connection.execute(sqlalchemy.text(statement))

    def _create(self, Base: type[orm.DeclarativeBase]) -> None:
        with self.engine.begin() as connection:
            for table in ("items", "other.items"):
                connection.execute(sqlalchemy.text(f"DROP TABLE IF EXISTS {table}"))
            Base.metadata.create_all(connection)
            create_policies.create_policies_no_commit(Base, connection)

    def _execute(self, statement: str) -> None:
        with self.engine.begin() as connection:
            connection.execute(sqlalchemy.text(statement))

    def _script(
        self, Base: type[orm.DeclarativeBase], engine: sqlalchemy.Engine | None = None
    ) -> alembic_ops_module.MigrationScript:
        with (engine or self.engine).connect() as connection:
            context = migration.MigrationContext.configure(
                connection,
                opts={"target_metadata": Base.metadata, "include_schemas": True},
            )
            return autogenerate.produce_migrations(context, Base.metadata)

    def _ops(self, Base: type[orm.DeclarativeBase]) -> list[tuple[str, str]]:
        """The (operation, policy name) pairs autogenerate emits, in order."""
        upgrade_ops = self._script(Base).upgrade_ops
        assert upgrade_ops is not None
        return [
            (type(op).__name__, op.policy_name)
            for table_ops in upgrade_ops.ops
            for op in getattr(table_ops, "ops", [])
            if isinstance(op, alembic_ops.CreatePolicyOp | alembic_ops.DropPolicyOp)
        ]

    def _stored(self) -> list[tuple[typing.Any, ...]]:
        with self.engine.connect() as connection:
            rows = connection.execute(
                sqlalchemy.text(
                    "SELECT schemaname, policyname, permissive, cmd, roles::text, "
                    "qual, with_check FROM pg_policies ORDER BY 1, 2"
                )
            )
            return [tuple(row) for row in rows]

    _REPLACED: typing.ClassVar = [
        ("DropPolicyOp", "Items owner"),
        ("CreatePolicyOp", "Items owner"),
    ]

    def test_unchanged_policies(self) -> None:
        for label, Base in (
            ("all", _base(_policy())),
            ("commands", _base(_policy(cmd=policy.Command.insert))),
            ("roles", _base(_policy(roles=["b", "a"]))),
            ("schema", _base(_policy(), schema="other")),
            ("long name", _base(_policy("x" * 80))),
            (
                "check",
                _base(
                    _policy(
                        check_expr=lambda x: sql.and_(
                            sql.column("owner_id") == x, sql.column("id") > 1
                        )
                    )
                ),
            ),
        ):
            with self.subTest(label):
                self._create(Base)
                before = self._stored()
                self.assertEqual(self._ops(Base), [])
                # The comparison leaves nothing behind.
                self.assertEqual(self._stored(), before)

    def test_changed_policies_are_replaced(self) -> None:
        self._create(_base(_policy()))
        for label, changed in (
            ("expression", _policy(column="id")),
            ("command", _policy(cmd=policy.Command.select)),
            ("type", _policy(policy_type=policy.PolicyType.restrictive)),
            ("roles", _policy(roles=["a"])),
            ("check", _policy(check_expr=lambda x: sql.column("id") == x)),
            ("bypass", _policy(allow_bypass_rls=False)),
        ):
            with self.subTest(label):
                ops = [op for op in self._ops(_base(changed)) if "bypass" not in op[1]]
                self.assertEqual(ops, self._REPLACED)

    def test_changes_made_in_the_database_are_found(self) -> None:
        Base = _base(_policy())
        self._create(Base)
        self._execute('ALTER POLICY "Items owner" ON items USING (true)')
        self.assertEqual(self._ops(Base), self._REPLACED)

    def test_replacing_applies_and_reverts(self) -> None:
        self._create(_base(_policy()))
        before = self._stored()
        Base = _base(_policy(column="id"))
        script = self._script(Base)
        assert script.upgrade_ops is not None
        assert script.downgrade_ops is not None
        self._apply(script.upgrade_ops)
        self.assertNotEqual(self._stored(), before)
        self.assertEqual(self._ops(Base), [])
        self._apply(script.downgrade_ops)
        self.assertEqual(self._stored(), before)

    def _apply(self, container: alembic_ops_module.OpContainer) -> None:
        with self.engine.begin() as connection:
            operations = alembic_operations.Operations(
                migration.MigrationContext.configure(connection)
            )
            for table_ops in container.ops:
                assert isinstance(table_ops, alembic_ops_module.ModifyTableOps)
                for op in table_ops.ops:
                    operations.invoke(op)

    def test_policy_using_a_new_column(self) -> None:
        self._create(_base(_policy()))
        Base = _base(_policy(column="team_id"), columns=("owner_id", "team_id"))
        self.assertEqual(self._ops(Base), self._REPLACED)

    def test_policy_using_a_column_whose_type_changes(self) -> None:
        self._create(_base(_policy(column="id"), column_type=sqlalchemy.Text))
        self.assertEqual(self._ops(_base(_policy())), self._REPLACED)

    def test_other_errors_are_raised(self) -> None:
        # Without the privileges to compare, nothing is known to have changed.
        Base = _base(_policy())
        self._create(Base)
        self._execute("GRANT SELECT ON items TO reader")
        reader = sqlalchemy.create_engine(self.url.set(username="reader"))
        self.addCleanup(reader.dispose)
        with self.assertRaisesRegex(exc.ProgrammingError, "must be owner"):
            self._script(Base, reader)

    def test_policies_that_share_a_name(self) -> None:
        # Their hashes differ, so this is only a problem without them.
        policies = (_policy(), _policy(cmd=policy.Command.select))
        self._create(_base(*policies, hash_policy_names=True))
        with self.assertRaisesRegex(ValueError, "Duplicate RLS policy names"):
            self._script(_base(*policies))


if __name__ == "__main__":
    unittest.main()
