"""Unit tests of policies declared with Policy.from_path (no database)."""

import datetime
import typing
import unittest
import warnings

import pydantic
import sqlalchemy as sa
from sqlalchemy import orm

from rls import access_set
from rls import paths
from rls import policy
from rls import register

STAFF_ID = policy.ConditionArg(comparator_name="staff_id", type=sa.Integer)
MEMBER_ID = policy.ConditionArg(comparator_name="member_id", type=sa.Integer)
SETTING = "(SELECT CAST(nullif(current_setting('rls.{}', true), '') AS INTEGER))"


def _models(
    team_staff_policies: typing.Callable[[], list[typing.Any]] | None = None,
    doc_policies: typing.Callable[[], list[typing.Any]] | None = None,
) -> type[orm.DeclarativeBase]:
    """Staff work on teams (team_staff), members belong to a team, documents
    belong to a member; a member has one mentor (a staff member)."""

    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base)

    class Staff(Base):
        __tablename__ = "staff"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        mentees: orm.Mapped[list[Member]] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = [
            policy.Policy.from_primary_key(STAFF_ID, name="own")
        ]

    class Team(Base):
        __tablename__ = "team"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        staff: orm.Mapped[list[Staff]] = orm.relationship(
            secondary="team_staff", viewonly=True
        )

    class TeamStaff(Base):
        __tablename__ = "team_staff"
        team_id: orm.Mapped[int] = orm.mapped_column(
            sa.ForeignKey("team.id"), primary_key=True
        )
        staff_id: orm.Mapped[int] = orm.mapped_column(
            sa.ForeignKey("staff.id"), primary_key=True
        )
        staff: orm.Mapped[Staff] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = (
            team_staff_policies()
            if team_staff_policies
            else [policy.Policy.from_path("staff", condition_arg=STAFF_ID, name="own")]
        )

    class Member(Base):
        __tablename__ = "member"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        team_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("team.id"))
        mentor_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("staff.id"))
        team: orm.Mapped[Team] = orm.relationship(viewonly=True)
        mentor: orm.Mapped[Staff] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = [
            policy.Policy.from_primary_key(MEMBER_ID, name="own"),
            policy.Policy.from_path(
                "team", "staff", condition_arg=STAFF_ID, name="team_staff"
            ),
        ]

    class Doc(Base):
        __tablename__ = "doc"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        member_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("member.id"))
        member: orm.Mapped[Member] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = (
            doc_policies()
            if doc_policies
            else [
                policy.Policy.from_path("member", condition_arg=MEMBER_ID, name="m"),
                policy.Policy.from_path(
                    "member", "team", "staff", condition_arg=STAFF_ID, name="staff"
                ),
            ]
        )

    return Base


def _resolved(base: type[orm.DeclarativeBase], table: str) -> dict[str, policy.Policy]:
    return {
        p.name.rsplit("_", 1)[0]: typing.cast(policy.Policy, p)
        for p in policy.resolved_policies(base.metadata)[table]
    }


def _strategies(p: policy.Policy) -> list[access_set.Strategy]:
    return [used.strategy for used in p.access_sets]


class StrategyTests(unittest.TestCase):
    def setUp(self) -> None:
        catcher = warnings.catch_warnings()
        catcher.__enter__()
        self.addCleanup(catcher.__exit__, None, None, None)
        warnings.simplefilter("error", paths.PathPolicyWarning)

    def test_primary_key_and_foreign_key_paths_compare_the_row(self) -> None:
        base = _models()
        member = _resolved(base, "member")["own"]
        self.assertTrue(
            member.expr.endswith(f"OR member.id = {SETTING.format('member_id')}")
        )
        self.assertEqual(member.access_sets, ())
        # doc -> member: the member table only passes its key through.  The
        # subquery over it would need SELECT on its key, and so does this.
        doc = _resolved(base, "doc")["m"]
        self.assertTrue(
            doc.expr.endswith(
                "OR (SELECT pg_catalog.has_column_privilege(CAST('member' AS "
                "regclass), 'id', 'SELECT') AS has_column_privilege_1) AND "
                f"doc.member_id = {SETTING.format('member_id')}"
            )
        )
        self.assertEqual(doc.comparator_names, ("member_id",))

    def test_a_path_with_at_most_one_key_uses_a_function(self) -> None:
        """staff -> mentees: a member has one mentor, so a member session
        has one key.  (Members' own policy reads another table, so inline
        would plan it in every staff policy.)"""

        def staff_policies() -> list[typing.Any]:
            return [policy.Policy.from_path("mentees", condition_arg=MEMBER_ID)]

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Staff(Base):
            __tablename__ = "staff"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            mentees: orm.Mapped[list[Member]] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = staff_policies()

        class Member(Base):
            __tablename__ = "member"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            mentor_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("staff.id"))
            __rls_policies__: typing.ClassVar = [
                # Proves the path: a member sees their own row.
                policy.Policy.from_primary_key(MEMBER_ID, name="own"),
                policy.Policy.from_sqla(
                    expr=lambda: sa.column("id").in_(
                        sa.select(sa.column("member_id")).select_from(
                            sa.table("enrollment")
                        )
                    ),
                    condition_args=[],
                    cmd=policy.Command.select,
                ),
            ]

        (p,) = policy.resolved_policies(Base.metadata)["staff"]
        assert isinstance(p, policy.Policy)
        self.assertEqual(_strategies(p), [access_set.Strategy.function])
        self.assertIn("SELECT member.mentor_id AS set_key", p.access_sets[0].query_sql)
        self.assertIn("WHERE member.id = ", p.access_sets[0].query_sql)
        # Chosen on the proof, which the database check verifies again.
        assumptions = paths.path_assumptions(Base.metadata)
        self.assertIn(("member", True), assumptions.tables)
        self.assertEqual(
            [
                (table, name.rsplit("_", 1)[0])
                for table, name, _ in assumptions.policies
            ],
            [("member", "own")],
        )

    def test_a_path_with_many_keys_uses_a_view_when_provably_exact(self) -> None:
        base = _models()
        staff = _resolved(base, "doc")["staff"]
        self.assertEqual(_strategies(staff), [access_set.Strategy.view])
        query = staff.access_sets[0].query_sql
        # member and staff only pass keys through and are not read.
        self.assertIn(
            "SELECT member.id AS set_key \nFROM member JOIN team_staff ON "
            "member.team_id = team_staff.team_id \nWHERE team_staff.staff_id = ",
            query,
        )

    def test_one_table_with_comparison_policies_is_read_inline(self) -> None:
        """member -> team -> staff reads only team_staff, whose policy compares
        its own column: inline adds one comparison to the plan, which is
        cheaper than a view or a function."""
        member = _resolved(_models(), "member")["team_staff"]
        self.assertEqual(_strategies(member), [access_set.Strategy.inline])
        self.assertIn("EXISTS (SELECT 1 \nFROM team_staff", member.expr)

    def test_one_table_with_external_policies_is_not_read_inline(self) -> None:
        """A policy managed elsewhere could read other tables."""
        # Unprovable one-key paths are read inline, with a warning.
        warnings.simplefilter("ignore", paths.PathPolicyWarning)

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Staff(Base):
            __tablename__ = "staff"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            mentees: orm.Mapped[list[Member]] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("mentees", condition_arg=MEMBER_ID)
            ]

        class Member(Base):
            __tablename__ = "member"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            mentor_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("staff.id"))
            __rls_policies__: typing.ClassVar = [policy.ExternalPolicy(name="x")]

        (p,) = policy.resolved_policies(Base.metadata)["staff"]
        assert isinstance(p, policy.Policy)
        self.assertEqual(_strategies(p), [access_set.Strategy.inline])

    def test_one_table_with_other_policies_is_not_read_inline(self) -> None:
        def team_staff_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path("staff", condition_arg=STAFF_ID),
                # Reads another table.
                policy.Policy.from_sqla(
                    expr=lambda: sa.column("team_id").in_(
                        sa.select(sa.column("id")).select_from(sa.table("team"))
                    ),
                    condition_args=[],
                    cmd=policy.Command.select,
                ),
            ]

        member = _resolved(_models(team_staff_policies), "member")["team_staff"]
        self.assertEqual(_strategies(member), [access_set.Strategy.view])

    def test_unprovable_paths_fall_back_to_inline_with_a_warning(self) -> None:
        cases: dict[str, typing.Callable[[], list[typing.Any]]] = {
            "no path policy": lambda: [
                policy.Policy.from_sqla(
                    expr=lambda s: sa.column("staff_id") == s,
                    condition_args=[STAFF_ID],
                    cmd=policy.Command.all,
                )
            ],
            "restrictive": lambda: [
                policy.Policy.from_path("staff", condition_arg=STAFF_ID),
                policy.Policy.from_sqla(
                    expr=lambda: sa.false(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    policy_type=policy.PolicyType.restrictive,
                ),
            ],
            "role scoped": lambda: [
                policy.Policy.from_path(
                    "staff", condition_arg=STAFF_ID, roles=["app_user"]
                )
            ],
        }
        for name, team_staff_policies in cases.items():
            with self.subTest(name):
                base = _models(team_staff_policies)
                with self.assertWarns(paths.PathPolicyWarning):
                    p = _resolved(base, "member")["team_staff"]
                self.assertEqual(_strategies(p), [access_set.Strategy.inline])
                self.assertIn("EXISTS (SELECT 1 \nFROM team_staff", p.expr)

    def test_policies_added_after_mapping_count(self) -> None:
        """The declarations are read as they are when the path resolves, so
        a restrictive policy appended after mapping is seen."""
        base = _models()
        team_staff = next(
            m.class_
            for m in base.registry.mappers
            if typing.cast(sa.Table, m.local_table).name == "team_staff"
        )
        team_staff.__rls_policies__.append(
            policy.Policy.from_sqla(
                expr=lambda: sa.false(),
                condition_args=[],
                cmd=policy.Command.select,
                policy_type=policy.PolicyType.restrictive,
                name="late",
            )
        )
        with self.assertWarnsRegex(paths.PathPolicyWarning, "restrictive"):
            p = _resolved(base, "member")["team_staff"]
        self.assertEqual(_strategies(p), [access_set.Strategy.inline])

    def test_generated_link_policies_count(self) -> None:
        """An association table declared without policies still has the ones
        a relationship generates for it (link_policies=True)."""

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Staff(Base):
            __tablename__ = "staff"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(STAFF_ID, name="own")
            ]

        class Team(Base):
            __tablename__ = "team"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            staff: orm.Mapped[list[Staff]] = orm.relationship(
                secondary="team_staff", viewonly=True
            )
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_relationship("staff", link_policies=True),
                policy.Policy.from_path("staff", condition_arg=STAFF_ID),
            ]

        class TeamStaff(Base):
            __tablename__ = "team_staff"
            team_id: orm.Mapped[int] = orm.mapped_column(
                sa.ForeignKey("team.id"), primary_key=True
            )
            staff_id: orm.Mapped[int] = orm.mapped_column(
                sa.ForeignKey("staff.id"), primary_key=True
            )
            __rls_policies__: typing.ClassVar[list[typing.Any]] = []

        class Member(Base):
            __tablename__ = "member"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            team_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("team.id"))
            team: orm.Mapped[Team] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("team", "staff", condition_arg=STAFF_ID)
            ]

        with self.assertWarnsRegex(paths.PathPolicyWarning, "link_policies"):
            (p,) = policy.resolved_policies(Base.metadata)["member"]
        self.assertEqual(
            _strategies(typing.cast(policy.Policy, p)), [access_set.Strategy.inline]
        )

    def test_role_scoped_policies_prove_policies_for_the_same_roles(self) -> None:
        def team_staff_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path(
                    "staff", condition_arg=STAFF_ID, roles=["app_user", "other"]
                )
            ]

        def doc_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path(
                    "member",
                    "team",
                    "staff",
                    condition_arg=STAFF_ID,
                    roles=["app_user"],
                )
            ]

        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        base = _models(team_staff_policies, doc_policies)
        (doc,) = _resolved(base, "doc").values()
        self.assertEqual(_strategies(doc), [access_set.Strategy.view])

    def test_policies_for_the_current_user_prove_nothing(self) -> None:
        """TO CURRENT_USER names the role that created each policy, which
        may differ between them, so it covers no other policy's roles."""

        def team_staff_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path(
                    "staff", condition_arg=STAFF_ID, roles=["CURRENT_USER"]
                )
            ]

        def doc_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path(
                    "member",
                    "team",
                    "staff",
                    condition_arg=STAFF_ID,
                    roles=["CURRENT_USER"],
                )
            ]

        base = _models(team_staff_policies, doc_policies)
        with self.assertWarnsRegex(paths.PathPolicyWarning, "team_staff"):
            (doc,) = _resolved(base, "doc").values()
        self.assertEqual(_strategies(doc), [access_set.Strategy.inline])

    def test_condition_args_are_immutable(self) -> None:
        """Policies and proofs compile the setting a context value names."""
        with self.assertRaises(pydantic.ValidationError):
            STAFF_ID.comparator_name = "member_id"  # type: ignore[misc]

    def test_replacing_resolved_policies_forgets_the_resolution(self) -> None:
        base = _models()
        _resolved(base, "doc")
        snapshots = base.metadata.info[policy.RESOLVED_DECLARATIONS_KEY]
        self.assertIn("doc", snapshots)
        doc = next(
            m.class_
            for m in base.registry.mappers
            if typing.cast(sa.Table, m.local_table).name == "doc"
        )
        doc.__rls_policies__ = [
            policy.Policy.from_sqla(
                expr=sa.true, condition_args=[], cmd=policy.Command.select
            )
        ]
        register.base_wrapper(base)
        self.assertNotIn("doc", snapshots)

    def test_more_unprovable_paths(self) -> None:
        """Policies managed elsewhere could be restrictive, and the same
        setting read with another type is another filter."""
        cases: dict[str, typing.Callable[[], list[typing.Any]]] = {
            "external": lambda: [
                policy.Policy.from_path("staff", condition_arg=STAFF_ID),
                policy.ExternalPolicy(name="managed_elsewhere"),
            ],
            "other type": lambda: [
                policy.Policy.from_path(
                    "staff",
                    condition_arg=policy.ConditionArg(
                        comparator_name="staff_id", type=sa.BigInteger
                    ),
                )
            ],
        }
        for name, team_staff_policies in cases.items():
            with self.subTest(name):
                base = _models(team_staff_policies)
                with self.assertWarns(paths.PathPolicyWarning):
                    p = _resolved(base, "member")["team_staff"]
                self.assertEqual(_strategies(p), [access_set.Strategy.inline])

    def test_helpers_are_granted_to_the_policy_roles(self) -> None:
        def team_staff_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path(
                    "staff", condition_arg=STAFF_ID, roles=["app_user", "other"]
                )
            ]

        def doc_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path(
                    "member",
                    "team",
                    "staff",
                    condition_arg=STAFF_ID,
                    roles=["app_user"],
                )
            ]

        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        base = _models(team_staff_policies, doc_policies)
        (doc,) = _resolved(base, "doc").values()
        self.assertEqual(doc.access_sets[0].grant_to, ("app_user",))
        unscoped = _resolved(_models(), "doc")["staff"]
        self.assertEqual(unscoped.access_sets[0].grant_to, ("PUBLIC",))

    def test_partial_unique_indexes_are_not_unique(self) -> None:
        metadata = sa.MetaData()
        table = sa.Table(
            "t",
            metadata,
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("a", sa.Integer),
            sa.Column("b", sa.Integer),
            sa.Column("active", sa.Boolean),
        )
        sa.Index("t_a", table.c.a, unique=True)
        sa.Index("t_b", table.c.b, unique=True, postgresql_where=table.c.active)
        sa.Index("t_active", sa.func.nullif(table.c.active, False), unique=True)
        self.assertTrue(paths._is_unique(table.c.id))
        self.assertTrue(paths._is_unique(table.c.a))
        self.assertFalse(paths._is_unique(table.c.b))
        # An expression index that uses the column does not make it unique.
        self.assertFalse(paths._is_unique(table.c.active))

    def test_tables_are_left_out_only_if_the_session_sees_their_rows(self) -> None:
        """note -> account enters and leaves account by its primary key.
        Leaving it out (note.account_id = <value>) would ignore account's
        policies, so it is only left out when they provably show the row."""
        # Unprovable one-key paths are read inline, with a warning.
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        account_arg = policy.ConditionArg(comparator_name="account_id", type=sa.Integer)

        def note_policy(account_policies: list[typing.Any]) -> policy.Policy:
            class Base(orm.DeclarativeBase):
                pass

            register.base_wrapper(Base)

            class Account(Base):
                __tablename__ = "account"
                id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
                __rls_policies__: typing.ClassVar = account_policies

            class Note(Base):
                __tablename__ = "note"
                id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
                account_id: orm.Mapped[int] = orm.mapped_column(
                    sa.ForeignKey("account.id")
                )
                account: orm.Mapped[Account] = orm.relationship(viewonly=True)
                __rls_policies__: typing.ClassVar = [
                    policy.Policy.from_path("account", condition_arg=account_arg)
                ]

            (p,) = policy.resolved_policies(Base.metadata)["note"]
            return typing.cast(policy.Policy, p)

        def restrictive() -> policy.Policy:
            return policy.Policy.from_sqla(
                expr=lambda: sa.column("archived").is_(False),
                condition_args=[],
                cmd=policy.Command.select,
                policy_type=policy.PolicyType.restrictive,
                name="live",
            )

        def other_rule() -> policy.Policy:
            return policy.Policy.from_sqla(
                expr=lambda: sa.column("public", sa.Boolean),
                condition_args=[],
                cmd=policy.Command.select,
                name="public",
            )

        own = policy.Policy.from_primary_key(account_arg, name="own")
        everyone = policy.Policy.from_sqla(
            expr=sa.true, condition_args=[], cmd=policy.Command.select, name="all"
        )
        compared = "note.account_id = (SELECT CAST"
        for name, account_policies, left_out in (
            ("no policies", [], True),
            ("own row", [own], True),
            ("every row", [everyone], True),
            ("restricted", [own, restrictive()], False),
            ("other rule", [other_rule()], False),
            ("external", [own, policy.ExternalPolicy(name="x")], False),
        ):
            with self.subTest(name):
                p = note_policy(account_policies)
                if left_out:
                    self.assertIn(compared, p.expr)
                    self.assertEqual(p.access_sets, ())
                else:
                    self.assertNotIn(compared, p.expr)
                    self.assertTrue(p.access_sets)
                    self.assertIn(
                        "FROM account", p.access_sets[0].query_sql.replace("\n", " ")
                    )

    def test_assumptions_follow_the_current_resolution(self) -> None:
        """What a path assumed when it left a table out no longer counts once
        it resolves again and keeps the table."""
        # Unprovable one-key paths are read inline, with a warning.
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        account_arg = policy.ConditionArg(comparator_name="account_id", type=sa.Integer)

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Account(Base):
            __tablename__ = "account"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(account_arg, name="own")
            ]

        class Note(Base):
            __tablename__ = "note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            account_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("account.id"))
            account: orm.Mapped[Account] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("account", condition_arg=account_arg)
            ]

        before = paths.path_assumptions(Base.metadata)
        self.assertEqual(before.tables, (("account", True),))
        self.assertEqual(before.keys, (("note", "account_id", "account", "id"),))
        typing.cast(list[typing.Any], Account.__rls_policies__).append(
            policy.Policy.from_sqla(
                expr=lambda: sa.column("archived", sa.Boolean).is_(False),
                condition_args=[],
                cmd=policy.Command.select,
                policy_type=policy.PolicyType.restrictive,
                name="live",
            )
        )
        register.base_wrapper(Base)
        after = paths.path_assumptions(Base.metadata)
        self.assertEqual(after, paths.PathAssumptions())

    def test_declarations_changed_after_resolving_are_rejected(self) -> None:
        """What a path left out, or read through a view, must still be proven
        by the declarations as they are when the database is checked:
        resolving happens once."""
        # team has no policies, so member's and doc's paths leave it out.
        some = policy.Policy.from_sqla(
            expr=lambda: sa.literal_column("team.id") != 10,
            condition_args=[],
            cmd=policy.Command.select,
            name="some",
        )
        every = policy.Policy.from_sqla(
            expr=sa.true,
            condition_args=[],
            cmd=policy.Command.select,
            allow_bypass_rls=False,
            name="all",
        )
        for late, proven in ((some, False), (every, True)):
            with self.subTest(late.name):
                base = _models()
                self.assertEqual(
                    _strategies(_resolved(base, "doc")["staff"]),
                    [access_set.Strategy.view],
                )
                register.table_policies(base.metadata.tables["team"], [late])
                if proven:
                    paths.path_assumptions(base.metadata)
                else:
                    with self.assertRaisesRegex(
                        paths.PathAssumptionError, "'team' has no"
                    ):
                        paths.path_assumptions(base.metadata)
        # Removing the policy that proved doc's view exact.
        base = _models()
        _resolved(base, "doc")
        team_staff = next(
            m.class_
            for m in base.registry.mappers
            if typing.cast(sa.Table, m.local_table).name == "team_staff"
        )
        team_staff.__rls_policies__.clear()
        with self.assertRaisesRegex(paths.PathAssumptionError, "'team_staff'"):
            paths.path_assumptions(base.metadata)

    def test_policies_appended_after_resolving_prove_nothing(self) -> None:
        """A policy appended to a table whose policies were already resolved
        is not installed, so a path resolved later must not rely on it."""
        # Unprovable one-key paths are read inline, with a warning.
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        a = policy.ConditionArg(comparator_name="a", type=sa.Integer)
        b = policy.ConditionArg(comparator_name="b", type=sa.Integer)

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Account(Base):
            __tablename__ = "account"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(a, name="by_a")
            ]

        policy.resolved_policies(Base.metadata)
        typing.cast(list[typing.Any], Account.__rls_policies__).append(
            policy.Policy.from_primary_key(b, name="by_b")
        )

        class Note(Base):
            __tablename__ = "note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            account_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("account.id"))
            account: orm.Mapped[Account] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("account", condition_arg=b)
            ]

        (p,) = policy.resolved_policies(Base.metadata)["note"]
        # account is read (inline), not left out.
        self.assertEqual(
            _strategies(typing.cast(policy.Policy, p)), [access_set.Strategy.inline]
        )

    def test_installed_policies_keep_their_assumptions(self) -> None:
        """Clearing a table's declarations after resolving does not uninstall
        its policies, so what they assumed is still checked."""
        account_arg = policy.ConditionArg(comparator_name="account_id", type=sa.Integer)

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Account(Base):
            __tablename__ = "account"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)

        class Note(Base):
            __tablename__ = "note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            account_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("account.id"))
            account: orm.Mapped[Account] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("account", condition_arg=account_arg)
            ]

        # account has no policies: note's path leaves it out.
        self.assertEqual(
            paths.path_assumptions(Base.metadata).tables, (("account", False),)
        )
        typing.cast(list[typing.Any], Note.__rls_policies__).clear()
        register.table_policies(
            typing.cast(sa.Table, Account.__table__),
            [
                policy.Policy.from_sqla(
                    expr=lambda: sa.false(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    policy_type=policy.PolicyType.restrictive,
                    name="none",
                )
            ],
        )
        with self.assertRaisesRegex(paths.PathAssumptionError, "'account'"):
            paths.path_assumptions(Base.metadata)

    def test_tables_declared_by_several_registries_are_unprovable(self) -> None:
        """Two bases sharing a MetaData: a table whose policies both declare
        could be proven through the relationships of the wrong one."""
        # Unprovable one-key paths are read inline, with a warning.
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        account_arg = policy.ConditionArg(comparator_name="account_id", type=sa.Integer)
        metadata = sa.MetaData()

        class First(orm.DeclarativeBase):
            pass

        class Second(orm.DeclarativeBase):
            pass

        First.metadata = Second.metadata = metadata
        First.registry.metadata = Second.registry.metadata = metadata
        register.base_wrapper(First)
        register.base_wrapper(Second)

        class Account(First):
            __tablename__ = "account"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(account_arg, name="own")
            ]

        class OtherAccount(Second):
            __table__ = Account.__table__
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(account_arg, name="own")
            ]

        class Note(First):
            __tablename__ = "note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            account_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("account.id"))
            account: orm.Mapped[Account] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("account", condition_arg=account_arg)
            ]

        self.assertIsNotNone(OtherAccount)
        note = policy.resolved_policies(metadata)["note"][0]
        self.assertEqual(
            _strategies(typing.cast(policy.Policy, note)),
            [access_set.Strategy.inline],
        )

    def test_context_values_changed_in_place_prove_nothing(self) -> None:
        """A SQLAlchemy type can be changed in place after the policies it
        casts to were resolved; those still use the old cast."""
        # Unprovable one-key paths are read inline, with a warning.
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        when = policy.ConditionArg(comparator_name="when", type=sa.DateTime())

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Account(Base):
            __tablename__ = "account"
            id: orm.Mapped[datetime.datetime] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(when, name="own")
            ]

        policy.resolved_policies(Base.metadata)
        typing.cast(sa.DateTime, when.type).timezone = True

        class Note(Base):
            __tablename__ = "note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            account_id: orm.Mapped[datetime.datetime] = orm.mapped_column(
                sa.ForeignKey("account.id")
            )
            account: orm.Mapped[Account] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("account", condition_arg=when)
            ]

        (p,) = policy.resolved_policies(Base.metadata)["note"]
        self.assertEqual(
            _strategies(typing.cast(policy.Policy, p)), [access_set.Strategy.inline]
        )

    def test_resolved_policies_changed_in_place_prove_nothing(self) -> None:
        base = _models()
        self.assertEqual(
            _strategies(_resolved(base, "doc")["staff"]), [access_set.Strategy.view]
        )
        (own,) = policy.resolved_policies(base.metadata)["team_staff"]
        typing.cast(policy.Policy, own).expr = "false"
        with self.assertRaisesRegex(paths.PathAssumptionError, "team_staff"):
            paths.path_assumptions(base.metadata)

    def test_concrete_policies_named_as_is_still_prove(self) -> None:
        """A concrete policy declared next to path policies is installed as
        declared, under its own name; unchanged, it proves; edited, not."""

        def team_staff_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_sqla(
                    expr=sa.true,
                    condition_args=[],
                    cmd=policy.Command.select,
                    allow_bypass_rls=False,
                ).model_copy(update={"name": "everyone"}),
                policy.Policy.from_path("staff", condition_arg=STAFF_ID, name="own"),
            ]

        base = _models(team_staff_policies)
        self.assertEqual(
            _strategies(_resolved(base, "doc")["staff"]), [access_set.Strategy.view]
        )
        names = {name for _, name, _ in paths.path_assumptions(base.metadata).policies}
        self.assertIn("everyone", names)
        everyone = policy.resolved_policies(base.metadata)["team_staff"][0]
        typing.cast(policy.Policy, everyone).expr = "false"
        with self.assertRaisesRegex(paths.PathAssumptionError, "team_staff"):
            paths.path_assumptions(base.metadata)

    def test_resolved_policies_replaced_prove_nothing(self) -> None:
        base = _models()
        _resolved(base, "doc")
        policy.resolved_policies(base.metadata)["team_staff"][0] = (
            policy.Policy.from_sqla(
                expr=sa.false, condition_args=[], cmd=policy.Command.select
            )
        )
        with self.assertRaisesRegex(paths.PathAssumptionError, "team_staff"):
            paths.path_assumptions(base.metadata)

    def test_path_policies_changed_in_place_are_refused(self) -> None:
        """A path policy's own context value changed in place after
        resolving: the installed policy still uses the old cast."""
        when = policy.ConditionArg(comparator_name="when", type=sa.DateTime())

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Account(Base):
            __tablename__ = "account"
            id: orm.Mapped[datetime.datetime] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(when, name="own")
            ]

        class Note(Base):
            __tablename__ = "note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            account_id: orm.Mapped[datetime.datetime] = orm.mapped_column(
                sa.ForeignKey("account.id")
            )
            account: orm.Mapped[Account] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("account", condition_arg=when)
            ]

        paths.path_assumptions(Base.metadata)
        typing.cast(sa.DateTime, when.type).timezone = True
        with self.assertRaisesRegex(paths.PathAssumptionError, "changed after"):
            paths.path_assumptions(Base.metadata)

    def test_proof_check_names_never_collide(self) -> None:
        for name in ("own_a960kqm1", "rls_path_proof_check"):
            self.assertNotEqual(paths.proof_check_name(name), name)
        check = paths.proof_check_name("own")
        self.assertNotEqual(paths.proof_check_name(check), check)

    def test_tables_mapped_by_several_classes_are_unprovable(self) -> None:
        """Their relationships could differ from the ones their policies were
        declared with, so they are not left out (nor read by a view)."""
        # Unprovable one-key paths are read inline, with a warning.
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        account_arg = policy.ConditionArg(comparator_name="account_id", type=sa.Integer)

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Account(Base):
            __tablename__ = "account"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(account_arg, name="own")
            ]

        class AccountAgain(Base):
            __table__ = Account.__table__

        class Note(Base):
            __tablename__ = "note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            account_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("account.id"))
            account: orm.Mapped[Account] = orm.relationship(viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("account", condition_arg=account_arg)
            ]

        self.assertIsNotNone(AccountAgain)
        (p,) = policy.resolved_policies(Base.metadata)["note"]
        self.assertEqual(
            _strategies(typing.cast(policy.Policy, p)), [access_set.Strategy.inline]
        )
        self.assertEqual(paths.path_assumptions(Base.metadata), paths.PathAssumptions())

    def test_only_immediate_single_column_foreign_keys_skip_tables(self) -> None:
        metadata = sa.MetaData()
        target = sa.Table(
            "target",
            metadata,
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("k", sa.Integer),
        )
        source = sa.Table(
            "source",
            metadata,
            sa.Column("plain", sa.ForeignKey("target.id")),
            sa.Column("deferred", sa.Integer),
            sa.Column("a", sa.Integer),
            sa.Column("b", sa.Integer),
            sa.ForeignKeyConstraint(
                ["deferred"], ["target.id"], deferrable=True, initially="DEFERRED"
            ),
            sa.ForeignKeyConstraint(["a", "b"], ["target.id", "target.k"]),
            sa.Column("unchecked", sa.Integer),
            sa.ForeignKeyConstraint(
                ["unchecked"], ["target.id"], postgresql_not_valid=True
            ),
        )
        self.assertTrue(paths._references(source.c.plain, target.c.id))
        # NOT VALID leaves the rows already in the table unchecked.
        self.assertFalse(paths._references(source.c.unchecked, target.c.id))
        # INITIALLY DEFERRED makes it deferrable in Postgres.
        later = sa.Table(
            "later",
            metadata,
            sa.Column("t", sa.Integer),
            sa.ForeignKeyConstraint(["t"], ["target.id"], initially="DEFERRED"),
        )
        self.assertFalse(paths._references(later.c.t, target.c.id))
        self.assertFalse(paths._references(source.c.deferred, target.c.id))
        self.assertFalse(paths._references(source.c.a, target.c.id))

    def test_models_mapped_after_resolving_still_prove_views(self) -> None:
        base = _models()
        policy.resolved_policies(base.metadata)

        class Note(base):  # type: ignore[misc,valid-type]
            __tablename__ = "note"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            member_id: orm.Mapped[int] = orm.mapped_column(sa.ForeignKey("member.id"))
            member: orm.Mapped[typing.Any] = orm.relationship("Member", viewonly=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path(
                    "member", "team", "staff", condition_arg=STAFF_ID, name="staff"
                )
            ]

        (note,) = _resolved(base, Note.__tablename__).values()
        self.assertEqual(_strategies(note), [access_set.Strategy.view])

    def test_aliased_targets_are_rejected(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Owner(Base):
            __tablename__ = "owner"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)

        owner_alias = orm.aliased(Owner)

        class Item(Base):
            __tablename__ = "item"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            owner_id: orm.Mapped[int] = orm.mapped_column()
            owner: orm.Mapped[Owner] = orm.relationship(
                owner_alias,
                primaryjoin=lambda: sa.orm.foreign(Item.owner_id) == owner_alias.id,
                viewonly=True,
            )
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("owner", condition_arg=STAFF_ID, column="id")
            ]

        with self.assertRaisesRegex(ValueError, "alias"):
            policy.resolved_policies(Base.metadata)

    def test_joins_on_other_tables_columns_are_rejected(self) -> None:
        """A relationship whose join uses a column of a third table would
        read that table without checking its policies."""

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Secret(Base):
            __tablename__ = "secret"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)

        class Owner(Base):
            __tablename__ = "owner"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)

        class Item(Base):
            __tablename__ = "item"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            secret_id: orm.Mapped[int] = orm.mapped_column()
            owner: orm.Mapped[Owner] = orm.relationship(
                Owner,
                primaryjoin=lambda: (
                    sa.orm.foreign(Item.secret_id) == sa.orm.remote(Secret.id)
                ),
                viewonly=True,
            )
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("owner", condition_arg=STAFF_ID)
            ]

        with self.assertRaisesRegex(ValueError, "must join on a column of 'owner'"):
            policy.resolved_policies(Base.metadata)

    def test_unprotected_association_tables_are_rejected(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        links = sa.Table(
            "links",
            Base.metadata,
            sa.Column("item_id", sa.ForeignKey("item.id"), primary_key=True),
            sa.Column("owner_id", sa.ForeignKey("owner.id"), primary_key=True),
        )

        class Owner(Base):
            __tablename__ = "owner"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)

        class Item(Base):
            __tablename__ = "item"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            owners: orm.Mapped[list[Owner]] = orm.relationship(
                secondary=links, viewonly=True
            )
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("owners", condition_arg=STAFF_ID)
            ]

        with self.assertRaisesRegex(ValueError, "association table 'links'"):
            policy.resolved_policies(Base.metadata)

    def test_tables_of_another_metadata_are_unprovable(self) -> None:
        class Other(orm.DeclarativeBase):
            pass

        register.base_wrapper(Other)

        class TeamStaff(Other):
            __tablename__ = "team_staff"
            team_id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            staff_id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_sqla(
                    expr=lambda: sa.false(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    policy_type=policy.PolicyType.restrictive,
                )
            ]

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Member(Base):
            __tablename__ = "member"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            team_id: orm.Mapped[int] = orm.mapped_column()
            staff: orm.Mapped[list[TeamStaff]] = orm.relationship(
                TeamStaff,
                primaryjoin=lambda: sa.orm.foreign(TeamStaff.team_id) == Member.team_id,
                viewonly=True,
            )
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path(
                    "staff", condition_arg=STAFF_ID, column="staff_id"
                )
            ]

        with self.assertWarnsRegex(paths.PathPolicyWarning, "another metadata"):
            (p,) = policy.resolved_policies(Base.metadata)["member"]
        assert isinstance(p, policy.Policy)
        self.assertEqual(_strategies(p), [access_set.Strategy.inline])

    def test_strategy_can_be_chosen(self) -> None:
        def doc_policies() -> list[typing.Any]:
            return [
                policy.Policy.from_path(
                    "member",
                    "team",
                    "staff",
                    condition_arg=STAFF_ID,
                    strategy=access_set.Strategy.function,
                )
            ]

        (doc,) = _resolved(_models(doc_policies=doc_policies), "doc").values()
        self.assertEqual(_strategies(doc), [access_set.Strategy.function])

    def test_the_access_set_owner_is_used_for_views(self) -> None:
        base = _models()
        base.metadata.info[paths.ACCESS_SET_OWNER_KEY] = "access_set_owner"
        staff = _resolved(base, "doc")["staff"]
        self.assertEqual(staff.access_sets[0].owner, "access_set_owner")

    def test_access_set_owner_is_registered(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base, access_set_owner="access_set_owner")
        self.assertEqual(
            Base.metadata.info[paths.ACCESS_SET_OWNER_KEY], "access_set_owner"
        )

    def test_unknown_relationships_are_rejected(self) -> None:
        def doc_policies() -> list[typing.Any]:
            return [policy.Policy.from_path("nope", condition_arg=STAFF_ID)]

        base = _models(doc_policies=doc_policies)
        with self.assertRaisesRegex(ValueError, "has no relationship 'nope'"):
            policy.resolved_policies(base.metadata)

    def test_paths_reading_a_table_twice_are_rejected(self) -> None:
        def doc_policies() -> list[typing.Any]:
            # member -> mentor (staff) -> mentees (member): member twice.
            return [
                policy.Policy.from_path(
                    "member", "mentor", "mentees", "team", condition_arg=STAFF_ID
                )
            ]

        base = _models(doc_policies=doc_policies)
        with self.assertRaisesRegex(ValueError, "more than once"):
            policy.resolved_policies(base.metadata)

    def test_composite_primary_keys_cannot_end_a_path(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Pair(Base):
            __tablename__ = "pair"
            a: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            b: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_primary_key(STAFF_ID)
            ]

        with self.assertRaisesRegex(ValueError, "single-column primary key"):
            policy.resolved_policies(Base.metadata)

    def test_paths_back_to_the_policy_table_are_rejected(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Node(Base):
            __tablename__ = "node"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            owner_id: orm.Mapped[int] = orm.mapped_column()
            children: orm.Mapped[list[Node]] = orm.relationship(
                primaryjoin="Node.id == foreign(Node.owner_id)", viewonly=True
            )
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("children", condition_arg=STAFF_ID)
            ]

        with self.assertRaisesRegex(ValueError, "policy's own table"):
            policy.resolved_policies(Base.metadata)

    def test_paths_are_part_of_the_recursion_check(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class A(Base):
            __tablename__ = "a"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            b_id: orm.Mapped[int] = orm.mapped_column()
            bs: orm.Mapped[list[B]] = orm.relationship(
                primaryjoin="A.id == foreign(B.a_id)", viewonly=True
            )
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("bs", condition_arg=STAFF_ID)
            ]

        class B(Base):
            __tablename__ = "b"
            id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
            a_id: orm.Mapped[int] = orm.mapped_column()
            as_: orm.Mapped[list[A]] = orm.relationship(
                primaryjoin="B.id == foreign(A.b_id)", viewonly=True
            )
            __rls_policies__: typing.ClassVar = [
                policy.Policy.from_path("as_", condition_arg=STAFF_ID)
            ]

        with self.assertRaisesRegex(ValueError, "cycle"):
            policy.resolved_policies(Base.metadata)


if __name__ == "__main__":
    unittest.main()
