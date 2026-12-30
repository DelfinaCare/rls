"""Tests of the policies that let ``bypass_rls()`` sessions run the commands
that a table's declared policies leave out."""

import typing
import unittest

import pydantic
import sqlalchemy
import testing.postgresql
from alembic import autogenerate
from alembic.runtime import migration
from sqlalchemy import exc
from sqlalchemy import orm
from sqlalchemy import sql

from rls import create_policies
from rls import policy
from rls import register
from rls import session

_Command = policy.Command
_OWNER = policy.ConditionArg(comparator_name="account_id", type=sqlalchemy.Integer)


def _owner(cmd: policy.Command, **kw: typing.Any) -> policy.Policy:
    return policy.Policy.from_sqla(
        expr=lambda x: sql.column("owner_id") == x,
        condition_args=[_OWNER],
        cmd=cmd,
        **kw,
    )


def _deny(cmd: policy.Command) -> policy.Policy:
    """Denies ``cmd`` to every session, with or without bypass."""
    return policy.Policy.from_sqla(
        expr=lambda: sql.false(),
        condition_args=[],
        cmd=cmd,
        policy_type=policy.PolicyType.restrictive,
        allow_bypass_rls=False,
    )


def _base(policies: list[typing.Any]) -> type[orm.DeclarativeBase]:
    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base)

    class Item(Base):
        __tablename__ = "items"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        owner_id: orm.Mapped[int]
        __rls_policies__: typing.ClassVar[list[typing.Any]] = policies

    return Base


def _added(policies: list[typing.Any]) -> list[policy.Policy]:
    resolved = policy.resolved_policies(_base(policies).metadata)["items"]
    return typing.cast(list[policy.Policy], resolved[len(policies) :])


class TestGaps(unittest.TestCase):
    def _assert_added(
        self, policies: list[typing.Any], expected: list[policy.Command]
    ) -> list[policy.Policy]:
        added = _added(policies)
        self.assertEqual([p.cmd for p in added], expected)
        for p in added:
            self.assertRegex(p.name, rf"^bypass_rls_{p.cmd.value.lower()}_\w{{8}}$")
            self.assertIs(p.policy_type, policy.PolicyType.permissive)
            self.assertIn("rls.bypass_rls", p.expr)
            self.assertNotIn("OR", p.expr)
        return added

    def test_fills_missing_commands(self) -> None:
        self._assert_added(
            [_owner(_Command.select)],
            [_Command.insert, _Command.update, _Command.delete],
        )

    def test_nothing_missing(self) -> None:
        self._assert_added([_owner(_Command.all)], [])
        self._assert_added(
            [_owner(cmd) for cmd in _Command if cmd is not _Command.all], []
        )

    def test_restrictive_policies_cover_nothing(self) -> None:
        self._assert_added(
            [_owner(_Command.all, policy_type=policy.PolicyType.restrictive)],
            [_Command.all],
        )

    def test_policies_without_bypass(self) -> None:
        # No policy of the table can be bypassed, so the table cannot be.
        self._assert_added([_owner(_Command.select, allow_bypass_rls=False)], [])
        # The SELECT policy opted out, which is not undone.
        self._assert_added(
            [
                _owner(_Command.select, allow_bypass_rls=False),
                _owner(_Command.insert),
            ],
            [_Command.update, _Command.delete],
        )

    def test_external_policies(self) -> None:
        external = policy.ExternalPolicy(name="external")
        self._assert_added([external], [])
        self._assert_added(
            [external, _owner(_Command.select)],
            [_Command.insert, _Command.update, _Command.delete],
        )

    def test_roles(self) -> None:
        select = _owner(_Command.select, roles=["b", "a"])
        for p in _added([select]):
            self.assertEqual(p.roles, ("a", "b"))
        for p in _added([select, _owner(_Command.update)]):
            self.assertIsNone(p.roles)
        # Roles that only have policies without bypass do not get it.
        for p in _added(
            [select, _owner(_Command.update, roles=["c"], allow_bypass_rls=False)]
        ):
            self.assertEqual(p.roles, ("a", "b"))

    def test_deferred_policies(self) -> None:
        by_owner = policy.Policy.from_column(
            "owner_id", condition_arg=_OWNER, cmd=_Command.select
        )
        self._assert_added(
            [by_owner], [_Command.insert, _Command.update, _Command.delete]
        )

    def test_not_added_twice(self) -> None:
        metadata = _base([_owner(_Command.select)]).metadata
        first = policy.resolved_policies(metadata)
        self.assertEqual(policy.resolved_policies(metadata), first)
        self.assertEqual(len(first["items"]), 4)


class _Context(pydantic.BaseModel):
    account_id: int


class TestGapsOnDatabase(unittest.TestCase):
    postgresql: testing.postgresql.Postgresql
    admin_engine: sqlalchemy.Engine
    engine: sqlalchemy.Engine

    @classmethod
    def setUpClass(cls) -> None:
        cls.postgresql = testing.postgresql.Postgresql()
        cls.addClassCleanup(cls.postgresql.stop)
        url = sqlalchemy.make_url(cls.postgresql.url()).set(
            drivername="postgresql+psycopg"
        )
        cls.admin_engine = sqlalchemy.create_engine(url)
        cls.addClassCleanup(cls.admin_engine.dispose)
        with cls.admin_engine.begin() as connection:
            connection.execute(sqlalchemy.text("CREATE ROLE app LOGIN"))
        cls.engine = sqlalchemy.create_engine(url.set(username="app"))
        cls.addClassCleanup(cls.engine.dispose)

    def _create(self, policies: list[typing.Any]) -> sqlalchemy.Table:
        Base = _base(policies)
        self.metadata = Base.metadata
        with self.admin_engine.begin() as connection:
            Base.metadata.drop_all(connection)
            Base.metadata.create_all(connection)
            items = Base.metadata.tables["items"]
            connection.execute(items.insert().values(id=1, owner_id=2))
            connection.execute(sqlalchemy.text("GRANT ALL ON items TO app"))
            create_policies.create_policies_no_commit(Base, connection)
        return items

    def _session(self) -> session.RlsSession:
        return session.RlsSession(
            context=_Context(account_id=1), bind=self.engine.connect()
        )

    def test_bypass_sessions_can_write(self) -> None:
        items = self._create([_owner(_Command.select)])
        with self._session() as sess, sess.bypass_rls():
            sess.execute(items.insert().values(id=2, owner_id=2))
            sess.execute(items.update().values(owner_id=3))
            owners = sess.execute(sqlalchemy.select(items.c.owner_id)).scalars()
            self.assertEqual(owners.all(), [3, 3])
            sess.execute(items.delete())
            self.assertEqual(sess.execute(sqlalchemy.select(items)).all(), [])

    def test_other_sessions_cannot(self) -> None:
        # The session owns the row it writes, which only SELECT allows for.
        items = self._create([_owner(_Command.select)])
        with (
            self._session() as sess,
            self.assertRaisesRegex(exc.DBAPIError, "row-level security policy"),
        ):
            sess.execute(items.insert().values(id=2, owner_id=1))

    def test_restrictive_policy_without_bypass_denies_bypass_sessions(self) -> None:
        items = self._create([_owner(_Command.select), _deny(_Command.delete)])
        with self._session() as sess, sess.bypass_rls():
            sess.execute(items.delete())
            self.assertEqual(len(sess.execute(sqlalchemy.select(items)).all()), 1)

    def test_autogenerate_has_nothing_to_do(self) -> None:
        self._create([_owner(_Command.select)])
        with self.admin_engine.connect() as connection:
            context = migration.MigrationContext.configure(
                connection, opts={"target_metadata": self.metadata}
            )
            self.assertEqual(autogenerate.compare_metadata(context, self.metadata), [])


if __name__ == "__main__":
    unittest.main()
