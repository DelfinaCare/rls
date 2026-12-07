"""A schema with nested cross-table policies, for access sets.

Shared by the access set load test (``loadtest/access_sets.py``) and
the equivalence tests (``test/test_access_set_db.py``).  The shapes
follow a care platform.  Its nouns are its tables' names: an *account*
belongs to practices; a *provider* works at practices,
and is either an ``admin`` or a ``clinician`` (its ``provider_type``); a
*linked account* (e.g. a partner) acts for one account through
``account_linkage``, with per-resource permissions; and accounts can be
grouped in *account chains* (e.g. a family)::

    practice
    provider_practice (provider_id, practice_id)     the practices of a provider
    account_practice  (account_id, practice_id)      the practices of an account
    provider          (id)                           providers
    account           (id, guide_id -> provider)     accounts, with a guide
    account_linkage   (id, account_id)               linked accounts
    linked_account_permissions (account_linkage_id, account_id, resource, can_write)
    account_chain     (id, account_ids int[])        GIN-indexed groups
    note              (id, account_id)               data of an account

Context values: ``account_id`` (an account), ``provider_id`` and
``provider_type`` (a provider; an ``admin`` reads everything),
``account_linkage_id`` (a linked account) and ``bypass_rls``.

Every table has the policies such a platform has, OR'd together: an owner
policy, ``admin`` read, and, for an account's data, the providers at the
account's practices, linked account read and write, and account chain read.
``provider`` also has ``assigned_guide``: an account reads its guide.
These read ``account_practice``, ``provider_practice``, ``account_linkage``,
``linked_account_permissions``, ``account_chain`` and ``account``, whose
own policies read further tables, so Postgres plans a tree of subqueries
for every statement.

``build(variant)`` declares the models with one way of writing the
cross-table policies:

``baseline``
    Hand-written correlated ``EXISTS`` subqueries, without the access set API.
``inline``
    Access sets with ``Strategy.inline`` (no database objects).
``function`` / ``definer_function``
    Access sets with ``Strategy.function``, ``SECURITY INVOKER`` /
    ``SECURITY DEFINER``.
``view``
    Access sets with ``Strategy.view``, owned by the role that creates
    them (here a superuser, which is not subject to RLS).
``mixed``
    ``Strategy.view`` for the large set (``provider_accounts``),
    ``Strategy.function`` for the others.
``auto``
    The relationship rules declared with ``Policy.from_path`` /
    ``Policy.from_primary_key``, which choose the strategy themselves; the
    rules that are not paths (linked account write permissions, account
    chains) are function access sets, as in ``mixed``.
``auto_inline``
    The same declarations with ``strategy=Strategy.inline`` for the paths.

(A view owned by a role that is subject to the policies of the tables it
reads, ``ACCESS_SET_RLS_OWNER`` here, raises ``rls.access_set.AccessSetOwnerError``.)
"""

import dataclasses
import functools
import hashlib
import typing

import pydantic
import sqlalchemy as sa
from sqlalchemy import orm
from sqlalchemy.dialects import postgresql

from rls import access_set
from rls import create_policies
from rls import policy
from rls import register

VARIANTS = (
    "baseline",
    "inline",
    "function",
    "definer_function",
    "view",
    "mixed",
    "auto",
    "auto_inline",
)
APP_ROLE = "access_set_app"
ACCESS_SET_RLS_OWNER = "access_set_rls_owner"

ACCOUNT_ID = policy.ConditionArg(comparator_name="account_id", type=sa.Integer)
PROVIDER_ID = policy.ConditionArg(comparator_name="provider_id", type=sa.Integer)
PROVIDER_TYPE = policy.ConditionArg(comparator_name="provider_type", type=sa.String)
LINKAGE_ID = policy.ConditionArg(comparator_name="account_linkage_id", type=sa.Integer)


class Context(pydantic.BaseModel):
    account_id: int | None = None
    provider_id: int | None = None
    provider_type: str | None = None
    account_linkage_id: int | None = None


# Lightweight tables for the policy expressions: a policy's subquery must
# name the tables it reads, and the access sets must be built before the models.
def _t(name: str, *columns: str, array: str | None = None) -> sa.TableClause:
    cols: list[sa.ColumnClause[typing.Any]] = [
        sa.column(c, sa.Integer) for c in columns
    ]
    if array is not None:
        cols.append(sa.column(array, postgresql.ARRAY(sa.Integer)))
    return sa.table(name, *cols)


T_PROVIDER = _t("provider", "id")
T_ACCOUNT = _t("account", "id", "guide_id")
T_PROVIDER_PRACTICE = _t("provider_practice", "provider_id", "practice_id")
T_ACCOUNT_PRACTICE = _t("account_practice", "account_id", "practice_id")
T_LINKAGE = _t("account_linkage", "id", "account_id")
T_PERMISSIONS = sa.table(
    "linked_account_permissions",
    sa.column("account_linkage_id", sa.Integer),
    sa.column("account_id", sa.Integer),
    sa.column("resource", sa.String),
    sa.column("can_write", sa.Boolean),
)
T_CHAIN = _t("account_chain", "id", array="account_ids")
T_NOTE = _t("note", "id", "account_id")


@dataclasses.dataclass
class Rules:
    """The cross-table rules, as access sets or as hand-written expressions.

    Each is a function of the policy table's column returning the policy's
    boolean expression.
    """

    current_provider_practices: typing.Callable[[sa.ColumnElement], sa.ColumnElement]
    provider_accounts: typing.Callable[[sa.ColumnElement], sa.ColumnElement]
    linked_accounts: typing.Callable[[sa.ColumnElement], sa.ColumnElement]
    linked_writable: typing.Callable[[str, sa.ColumnElement], sa.ColumnElement]
    assigned_guides: typing.Callable[[sa.ColumnElement], sa.ColumnElement]
    chain_accounts: typing.Callable[[sa.ColumnElement], sa.ColumnElement]


def _setting(arg: policy.ConditionArg) -> sa.ColumnElement:
    return policy._wrap_rls_value_setting(arg.comparator_name, arg.type)


def _outer(col: sa.ColumnElement) -> sa.ColumnElement:
    """The policy table's column, qualified, without adding the table to the
    FROM clause of the subquery it is used in."""
    return sa.literal_column(f"{col.table.name}.{col.name}", type_=col.type)


def _baseline_rules() -> Rules:
    """The rules written as gaia wrote them, as correlated EXISTS."""
    up, pp = T_ACCOUNT_PRACTICE, T_PROVIDER_PRACTICE

    def current_provider_practices(col: sa.ColumnElement) -> sa.ColumnElement:
        col = _outer(col)
        return sa.exists().where(
            pp.c.practice_id == col, pp.c.provider_id == _setting(PROVIDER_ID)
        )

    def provider_accounts(col: sa.ColumnElement) -> sa.ColumnElement:
        col = _outer(col)
        return (
            sa.select(sa.literal_column("1"))
            .select_from(up.join(pp, pp.c.practice_id == up.c.practice_id))
            .where(up.c.account_id == col, pp.c.provider_id == _setting(PROVIDER_ID))
            .exists()
        )

    def linked_accounts(col: sa.ColumnElement) -> sa.ColumnElement:
        col = _outer(col)
        return sa.exists().where(
            T_LINKAGE.c.account_id == col, T_LINKAGE.c.id == _setting(LINKAGE_ID)
        )

    def linked_writable(resource: str, col: sa.ColumnElement) -> sa.ColumnElement:
        p = T_PERMISSIONS
        col = _outer(col)
        return sa.exists().where(
            p.c.account_id == col,
            p.c.account_linkage_id == _setting(LINKAGE_ID),
            p.c.resource == resource,
            p.c.can_write,
        )

    def assigned_guides(col: sa.ColumnElement) -> sa.ColumnElement:
        col = _outer(col)
        return sa.exists().where(
            T_ACCOUNT.c.id == _setting(ACCOUNT_ID), T_ACCOUNT.c.guide_id == col
        )

    def chain_accounts(col: sa.ColumnElement) -> sa.ColumnElement:
        c = T_CHAIN.c.account_ids
        col = _outer(col)
        return sa.exists().where(
            c.contains(postgresql.array([_setting(ACCOUNT_ID)])),
            c.contains(postgresql.array([col])),
        )

    return Rules(
        current_provider_practices,
        provider_accounts,
        linked_accounts,
        linked_writable,
        assigned_guides,
        chain_accounts,
    )


def _access_set_rules(variant: str) -> Rules:
    def options(name: str) -> dict[str, typing.Any]:
        match variant:
            case "inline":
                return {"strategy": access_set.Strategy.inline}
            case "function":
                return {"strategy": access_set.Strategy.function}
            case "definer_function":
                return {
                    "strategy": access_set.Strategy.function,
                    "security_definer": True,
                }
            case "view":
                return {"strategy": access_set.Strategy.view}
            case "mixed":
                large = name == "provider_accounts"
                return {
                    "strategy": access_set.Strategy.view
                    if large
                    else access_set.Strategy.function
                }
        raise ValueError(f"Unknown variant {variant!r}")

    up, pp = T_ACCOUNT_PRACTICE, T_PROVIDER_PRACTICE
    current_provider_practices = access_set.AccessSet.from_sqla(
        "current_provider_practices",
        lambda provider: sa.select(pp.c.practice_id).where(
            pp.c.provider_id == provider
        ),
        [PROVIDER_ID],
        **options("current_provider_practices"),
    )
    provider_accounts = access_set.AccessSet.from_sqla(
        "provider_accounts",
        lambda provider: (
            sa.select(up.c.account_id)
            .select_from(up.join(pp, pp.c.practice_id == up.c.practice_id))
            .where(pp.c.provider_id == provider)
        ),
        [PROVIDER_ID],
        **options("provider_accounts"),
    )
    linked_accounts = access_set.AccessSet.from_sqla(
        "linked_accounts",
        lambda linkage: sa.select(T_LINKAGE.c.account_id).where(
            T_LINKAGE.c.id == linkage
        ),
        [LINKAGE_ID],
        **options("linked_accounts"),
    )
    writable = {
        resource: access_set.AccessSet.from_sqla(
            f"linked_writable_{resource}",
            lambda linkage, resource=resource: sa.select(
                T_PERMISSIONS.c.account_id
            ).where(
                T_PERMISSIONS.c.account_linkage_id == linkage,
                T_PERMISSIONS.c.resource == resource,
                T_PERMISSIONS.c.can_write,
            ),
            [LINKAGE_ID],
            **options("linked_writable"),
        )
        for resource in ("account", "note")
    }
    assigned_guides = access_set.AccessSet.from_sqla(
        "assigned_guides",
        lambda account: sa.select(T_ACCOUNT.c.guide_id).where(
            T_ACCOUNT.c.id == account
        ),
        [ACCOUNT_ID],
        **options("assigned_guides"),
    )
    chain_accounts = access_set.AccessSet.from_sqla(
        "chain_accounts",
        lambda account: sa.select(
            sa.func.unnest(T_CHAIN.c.account_ids, type_=sa.Integer)
        ).where(T_CHAIN.c.account_ids.contains(postgresql.array([account]))),
        [ACCOUNT_ID],
        **options("chain_accounts"),
    )
    return Rules(
        current_provider_practices.contains,
        provider_accounts.contains,
        linked_accounts.contains,
        lambda resource, col: writable[resource].contains(col),
        assigned_guides.contains,
        chain_accounts.contains,
    )


def _p(
    name: str,
    expr: typing.Callable[..., sa.ColumnElement],
    args: list[policy.ConditionArg],
    cmd: policy.Command = policy.Command.all,
) -> policy.Policy:
    return policy.Policy.from_sqla(expr=expr, condition_args=args, cmd=cmd, name=name)


def _admin_read() -> policy.Policy:
    return _p(
        "admin_read", lambda t: t == "admin", [PROVIDER_TYPE], policy.Command.select
    )


def _account_data_policies(
    table: sa.TableClause, account_col: str, resource: str, rules: Rules
) -> list[policy.Policy]:
    """Owner, admin, provider, linked account and account chain policies."""
    col = table.c[account_col]
    return [
        _p("owner", lambda a: col == a, [ACCOUNT_ID]),
        _admin_read(),
        _p("provider", lambda: rules.provider_accounts(col), []),
        _p(
            "linked_read",
            lambda: rules.linked_accounts(col),
            [],
            policy.Command.select,
        ),
        _p(
            "linked_write",
            lambda: rules.linked_writable(resource, col),
            [],
            policy.Command.update,
        ),
        _p(
            "chain_read",
            lambda: rules.chain_accounts(col),
            [],
            policy.Command.select,
        ),
    ]


def _path_policies(
    to_account: tuple[str, ...],
    table: sa.TableClause,
    account_col: str,
    resource: str,
    rules: Rules,
    strategy: access_set.Strategy | None,
) -> list[typing.Any]:
    """The policies of _account_data_policies, with the relationship rules
    declared as paths (``to_account`` leads from the table to its account)."""
    col = table.c[account_col]
    path = functools.partial(policy.Policy.from_path, strategy=strategy)
    return [
        path(*to_account, condition_arg=ACCOUNT_ID, name="owner")
        if to_account
        else policy.Policy.from_primary_key(ACCOUNT_ID, name="owner"),
        _admin_read(),
        path(
            *to_account,
            "practices",
            "providers",
            condition_arg=PROVIDER_ID,
            name="provider",
        ),
        path(
            *to_account,
            "linkages",
            condition_arg=LINKAGE_ID,
            cmd=policy.Command.select,
            name="linked_read",
        ),
        _p(
            "linked_write",
            lambda: rules.linked_writable(resource, col),
            [],
            policy.Command.update,
        ),
        _p("chain_read", lambda: rules.chain_accounts(col), [], policy.Command.select),
    ]


def build(variant: str) -> type[orm.DeclarativeBase]:
    """Declare the scenario's models with the given variant's policies."""
    auto = variant in ("auto", "auto_inline")
    strategy = access_set.Strategy.inline if variant == "auto_inline" else None
    if variant == "baseline":
        rules = _baseline_rules()
    else:
        rules = _access_set_rules("function" if auto else variant)
    path = functools.partial(policy.Policy.from_path, strategy=strategy)

    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base, Context)
    integer = sa.Integer

    def fk(target: str, **kw: typing.Any) -> typing.Any:
        return orm.mapped_column(sa.ForeignKey(target), **kw)

    class Practice(Base):
        __tablename__ = "practice"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        providers: orm.Mapped[list[Provider]] = orm.relationship(
            secondary="provider_practice", viewonly=True
        )
        __rls_policies__: typing.ClassVar = [
            _p("everyone", sa.true, [], policy.Command.select)
        ]

    class Provider(Base):
        __tablename__ = "provider"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        name: orm.Mapped[str]
        guided_accounts: orm.Mapped[list[Account]] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = (
            [
                policy.Policy.from_primary_key(PROVIDER_ID, name="own"),
                _admin_read(),
                path(
                    "guided_accounts",
                    condition_arg=ACCOUNT_ID,
                    cmd=policy.Command.select,
                    name="assigned_guide",
                ),
            ]
            if auto
            else [
                _p("own", lambda p: T_PROVIDER.c.id == p, [PROVIDER_ID]),
                _admin_read(),
                _p(
                    "assigned_guide",
                    lambda: rules.assigned_guides(T_PROVIDER.c.id),
                    [],
                    policy.Command.select,
                ),
            ]
        )

    class ProviderPractice(Base):
        __tablename__ = "provider_practice"
        provider_id: orm.Mapped[int] = fk("provider.id", primary_key=True)
        practice_id: orm.Mapped[int] = fk("practice.id", primary_key=True, index=True)
        provider: orm.Mapped[Provider] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = [
            path("provider", condition_arg=PROVIDER_ID, name="own")
            if auto
            else _p(
                "own", lambda p: T_PROVIDER_PRACTICE.c.provider_id == p, [PROVIDER_ID]
            ),
            _admin_read(),
        ]

    class UserPractice(Base):
        __tablename__ = "account_practice"
        account_id: orm.Mapped[int] = fk("account.id", primary_key=True)
        practice_id: orm.Mapped[int] = fk("practice.id", primary_key=True, index=True)
        account: orm.Mapped[Account] = orm.relationship(viewonly=True)
        practice: orm.Mapped[Practice] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = (
            [
                path("account", condition_arg=ACCOUNT_ID, name="owner"),
                _admin_read(),
                path(
                    "practice", "providers", condition_arg=PROVIDER_ID, name="provider"
                ),
            ]
            if auto
            else [
                _p(
                    "owner",
                    lambda a: T_ACCOUNT_PRACTICE.c.account_id == a,
                    [ACCOUNT_ID],
                ),
                _admin_read(),
                _p(
                    "provider",
                    lambda: rules.current_provider_practices(
                        T_ACCOUNT_PRACTICE.c.practice_id
                    ),
                    [],
                ),
            ]
        )

    class Account(Base):
        __tablename__ = "account"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        guide_id: orm.Mapped[int | None] = fk("provider.id", index=True)
        practices: orm.Mapped[list[Practice]] = orm.relationship(
            secondary="account_practice", viewonly=True
        )
        linkages: orm.Mapped[list[AccountLinkage]] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = (
            _path_policies((), T_ACCOUNT, "id", "account", rules, strategy)
            if auto
            else _account_data_policies(T_ACCOUNT, "id", "account", rules)
        )

    class AccountLinkage(Base):
        __tablename__ = "account_linkage"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        account_id: orm.Mapped[int] = fk("account.id", index=True)
        account: orm.Mapped[Account] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = (
            [
                path("account", condition_arg=ACCOUNT_ID, name="owner"),
                policy.Policy.from_primary_key(LINKAGE_ID, name="self"),
                _admin_read(),
                path(
                    "account",
                    "practices",
                    "providers",
                    condition_arg=PROVIDER_ID,
                    name="provider",
                ),
            ]
            if auto
            else [
                _p("owner", lambda a: T_LINKAGE.c.account_id == a, [ACCOUNT_ID]),
                _p("self", lambda link: T_LINKAGE.c.id == link, [LINKAGE_ID]),
                _admin_read(),
                _p(
                    "provider",
                    lambda: rules.provider_accounts(T_LINKAGE.c.account_id),
                    [],
                ),
            ]
        )

    class LinkedAccountPermission(Base):
        __tablename__ = "linked_account_permissions"
        account_linkage_id: orm.Mapped[int] = fk("account_linkage.id", primary_key=True)
        account_id: orm.Mapped[int] = fk("account.id", primary_key=True, index=True)
        resource: orm.Mapped[str] = orm.mapped_column(primary_key=True)
        can_write: orm.Mapped[bool]
        account: orm.Mapped[Account] = orm.relationship(viewonly=True)
        linkage: orm.Mapped[AccountLinkage] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = (
            [
                path("account", condition_arg=ACCOUNT_ID, name="owner"),
                path("linkage", condition_arg=LINKAGE_ID, name="self"),
                _admin_read(),
                path(
                    "account",
                    "practices",
                    "providers",
                    condition_arg=PROVIDER_ID,
                    name="provider",
                ),
            ]
            if auto
            else [
                _p("owner", lambda a: T_PERMISSIONS.c.account_id == a, [ACCOUNT_ID]),
                _p(
                    "self",
                    lambda link: T_PERMISSIONS.c.account_linkage_id == link,
                    [LINKAGE_ID],
                ),
                _admin_read(),
                _p(
                    "provider",
                    lambda: rules.provider_accounts(T_PERMISSIONS.c.account_id),
                    [],
                ),
            ]
        )

    class AccountChain(Base):
        __tablename__ = "account_chain"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        account_ids: orm.Mapped[list[int]] = orm.mapped_column(
            postgresql.ARRAY(integer)
        )
        __table_args__ = (
            sa.Index(
                "account_chain_account_ids", "account_ids", postgresql_using="gin"
            ),
        )
        __rls_policies__: typing.ClassVar = [
            _p(
                "member",
                lambda a: T_CHAIN.c.account_ids.contains(postgresql.array([a])),
                [ACCOUNT_ID],
            ),
            _admin_read(),
        ]

    class Note(Base):
        __tablename__ = "note"
        id: orm.Mapped[int] = orm.mapped_column(primary_key=True)
        account_id: orm.Mapped[int] = fk("account.id", index=True)
        body: orm.Mapped[str]
        account: orm.Mapped[Account] = orm.relationship(viewonly=True)
        __rls_policies__: typing.ClassVar = (
            _path_policies(("account",), T_NOTE, "account_id", "note", rules, strategy)
            if auto
            else _account_data_policies(T_NOTE, "account_id", "note", rules)
        )

    models = (
        Practice,
        Provider,
        ProviderPractice,
        UserPractice,
        Account,
        AccountLinkage,
        LinkedAccountPermission,
        AccountChain,
        Note,
    )
    # visibility() fingerprints every table.
    assert {m.__tablename__ for m in models} == set(TABLE_KEYS)
    return Base


TABLE_KEYS = {
    "practice": ("id",),
    "provider": ("id",),
    "provider_practice": ("provider_id", "practice_id"),
    "account_practice": ("account_id", "practice_id"),
    "account": ("id",),
    "account_linkage": ("id",),
    "linked_account_permissions": ("account_linkage_id", "account_id", "resource"),
    "account_chain": ("id",),
    "note": ("id",),
}


@dataclasses.dataclass(frozen=True)
class Sizes:
    accounts: int
    practices: int
    providers: int
    linkages: int
    chains: int
    notes_per_account: int = 3

    @classmethod
    def for_accounts(cls, accounts: int) -> Sizes:
        return cls(
            accounts=accounts,
            practices=max(10, accounts // 500),
            providers=max(20, accounts // 100),
            linkages=max(10, accounts // 10),
            chains=max(10, accounts // 20),
        )


# Provider 1 works at every practice (a large set); provider 5 at one or two.
BIG_PROVIDER = 1
PROVIDER = 5
ADMIN = 3
ACCOUNT = 81  # in the chain (80, 81, 82)
LINKAGE = 7  # links to account 67


def sessions() -> dict[str, dict[str, str]]:
    """The session types tested, as their ``rls.*`` settings."""
    return {
        "unset": {},
        "bypass": {"bypass_rls": "true"},
        "admin": {"provider_id": str(ADMIN), "provider_type": "admin"},
        "provider": {"provider_id": str(PROVIDER), "provider_type": "clinician"},
        "big_provider": {
            "provider_id": str(BIG_PROVIDER),
            "provider_type": "clinician",
        },
        "account": {"account_id": str(ACCOUNT)},
        "linked": {"account_linkage_id": str(LINKAGE)},
        "account_linked": {
            "account_id": str(ACCOUNT),
            "account_linkage_id": str(LINKAGE),
        },
    }


def seed(connection: sa.Connection, sizes: Sizes) -> None:
    """Insert deterministic synthetic data."""
    n, p = sizes.accounts, sizes.practices
    statements = [
        f"INSERT INTO practice SELECT g FROM generate_series(1, {p}) g",
        (
            f"INSERT INTO provider SELECT g, 'provider ' || g "
            f"FROM generate_series(1, {sizes.providers}) g"
        ),
        # Every provider at one practice, every third at a second one, and
        # the big provider at all of them.
        (
            f"INSERT INTO provider_practice SELECT g, 1 + g % {p} "
            f"FROM generate_series(2, {sizes.providers}) g"
        ),
        (
            f"INSERT INTO provider_practice SELECT g, 1 + (g + 1) % {p} "
            f"FROM generate_series(3, {sizes.providers}, 3) g"
        ),
        (
            f"INSERT INTO provider_practice SELECT {BIG_PROVIDER}, g "
            f"FROM generate_series(1, {p}) g"
        ),
        # A tenth of the accounts have no guide.
        (
            f"INSERT INTO account SELECT g, CASE WHEN g % 10 = 0 THEN NULL "
            f"ELSE 2 + g % {sizes.providers - 1} END FROM generate_series(1, {n}) g"
        ),
        f"INSERT INTO account_practice SELECT g, 1 + g % {p} FROM generate_series(1, {n}) g",
        (
            f"INSERT INTO account_practice SELECT g, 1 + (g + 3) % {p} "
            f"FROM generate_series(7, {n}, 7) g"
        ),
        (
            f"INSERT INTO account_linkage SELECT g, g * 10 - 3 "
            f"FROM generate_series(1, {sizes.linkages}) g WHERE g * 10 - 3 <= {n}"
        ),
        (
            "INSERT INTO linked_account_permissions SELECT id, account_id, r, "
            "(id + length(r)) % 2 = 0 FROM account_linkage, "
            "unnest(ARRAY['account', 'note']) r"
        ),
        (
            f"INSERT INTO account_chain SELECT g, ARRAY[g * 20, g * 20 + 1, g * 20 + 2] "
            f"FROM generate_series(1, {sizes.chains}) g WHERE g * 20 + 2 <= {n}"
        ),
        (
            f"INSERT INTO note SELECT g, 1 + g % {n}, 'note ' || g "
            f"FROM generate_series(1, {n * sizes.notes_per_account}) g"
        ),
    ]
    for statement in statements:
        connection.execute(sa.text(statement))


def create_schema(admin: sa.Connection, sizes: Sizes) -> None:
    """Create the tables, roles and data (as a superuser), without policies."""
    build("baseline").metadata.create_all(admin)
    seed(admin, sizes)
    for role in (APP_ROLE, ACCESS_SET_RLS_OWNER):
        admin.execute(
            sa.text(
                f"DO $$ BEGIN CREATE ROLE {role}; "
                "EXCEPTION WHEN duplicate_object THEN NULL; END $$"
            )
        )
        admin.execute(sa.text(f"GRANT USAGE ON SCHEMA public TO {role}"))
    admin.execute(
        sa.text(
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public "
            f"TO {APP_ROLE}"
        )
    )
    admin.execute(
        sa.text(
            f"GRANT SELECT ON ALL TABLES IN SCHEMA public TO {ACCESS_SET_RLS_OWNER}"
        )
    )
    # Tests make this role own views, which the superuser can only do while
    # it may create objects in the schema.
    admin.execute(sa.text(f"GRANT CREATE ON SCHEMA public TO {ACCESS_SET_RLS_OWNER}"))
    admin.execute(sa.text("ANALYZE"))


def drop_policies(admin: sa.Connection) -> None:
    """Drop every policy and access set helper of the public schema."""
    for table, name in admin.execute(
        sa.text(
            "SELECT tablename, policyname FROM pg_policies WHERE schemaname = 'public'"
        )
    ):
        admin.execute(sa.text(f'DROP POLICY "{name}" ON "{table}"'))
    helpers = admin.execute(
        sa.text(
            "SELECT obj_description(p.oid, 'pg_proc') FROM pg_proc p "
            "WHERE p.pronamespace = 'public'::regnamespace "
            "UNION ALL SELECT obj_description(c.oid, 'pg_class') FROM pg_class c "
            "WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'v'"
        )
    ).scalars()
    for comment in helpers:
        ddl = access_set.AccessSetDDL.from_comment(comment)
        if ddl is not None:
            admin.execute(sa.text(ddl.drop))


def apply_variant(admin: sa.Connection, variant: str) -> type[orm.DeclarativeBase]:
    """Replace the policies with the given variant's."""
    drop_policies(admin)
    base = build(variant)
    create_policies.create_policies_no_commit(base, admin)
    return base


def set_session(connection: sa.Connection, settings: dict[str, str]) -> None:
    """Become the application role with the given ``rls.*`` settings, for
    the current transaction."""
    connection.execute(sa.text(f"SET LOCAL ROLE {APP_ROLE}"))
    for key, value in settings.items():
        connection.execute(
            sa.text("SELECT set_config(:key, :value, true)"),
            {"key": f"rls.{key}", "value": value},
        )


def visibility(
    connection: sa.Connection, settings: dict[str, str], insert_accounts: list[int]
) -> dict[str, typing.Any]:
    """What a session can read, update and insert, as counts and hashes.

    Reads hash the ctids of the visible rows; updates hash the keys of the
    rows ``UPDATE t SET k = k`` reaches (their ctids change).  Inserts try a
    note for each of ``insert_accounts``.  Everything is rolled back.
    """
    result: dict[str, typing.Any] = {}
    transaction = connection.begin()
    try:
        set_session(connection, settings)
        for table, keys in TABLE_KEYS.items():
            row = connection.execute(
                sa.text(
                    f"SELECT count(*), md5(coalesce(string_agg(ctid::text, ',' "
                    f"ORDER BY ctid), '')) FROM {table}"
                )
            ).one()
            result[f"{table}.select"] = tuple(row)
            savepoint = connection.begin_nested()
            try:
                updated = connection.execute(
                    sa.text(
                        f"UPDATE {table} SET {keys[0]} = {keys[0]} "
                        f"RETURNING {', '.join(keys)}"
                    )
                ).all()
                keys_text = sorted(",".join(map(str, r)) for r in updated)
                result[f"{table}.update"] = (
                    len(updated),
                    hashlib.md5("\n".join(keys_text).encode()).hexdigest(),
                )
            except sa.exc.DBAPIError as error:
                result[f"{table}.update"] = f"error: {type(error.orig).__name__}"
            savepoint.rollback()
        allowed = []
        for account in insert_accounts:
            savepoint = connection.begin_nested()
            try:
                connection.execute(
                    sa.text(
                        "INSERT INTO note (id, account_id, body) VALUES (-1, :a, 'x')"
                    ),
                    {"a": account},
                )
                allowed.append(account)
            except sa.exc.DBAPIError:
                # The policies reject the row: the session may not insert
                # for this account, which is what is being recorded.
                pass
            savepoint.rollback()
        result["note.insert"] = tuple(allowed)
    finally:
        transaction.rollback()
    return result
