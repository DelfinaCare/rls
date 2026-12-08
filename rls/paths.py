"""Policies that follow a path of relationships to a context value.

``Policy.from_path`` declares a policy by what it means: a row is accessible
when a chain of relationships leads from it to the row identified by a
context value.  Its reference meaning is the ``EXISTS`` subquery over every
table of the path, each read under its own policies (``Strategy.inline``).

With ``Strategy.auto`` the library writes something cheaper that grants the
same rows, under the assumptions listed in the README.  Both optimizations
rest on one fact about a table of the path, checked from the declarations:

    The table is **proven** when its declared policies include a permissive
    ``from_path`` (or ``from_primary_key``) policy for ``SELECT`` (or
    ``ALL``) that applies to every role and follows the same rest of the
    path (the same columns) to the same context value, and it has no
    restrictive ``SELECT`` or ``ALL`` policy and no ``ExternalPolicy``.

Then every row of the table that is on a chain to the context value is
visible to every session: by induction from the end of the path, the rest of
its chain is visible, so its own path policy grants it, and no restrictive
policy takes it away.  Reading the table under its policies or not makes no
difference, so the library may:

- **leave it out**, if the path enters and leaves it by its primary key and
  an immediate, valid, single-column foreign key from a neighbouring table
  guarantees its row exists.  ``note.account_id -> account.id`` is then just
  ``note.account_id``;
- **read it through a view**, which skips its policies when the view's owner
  bypasses row level security on it.  ``auto`` uses a ``security_barrier``
  view when every table it still reads is proven, so the statement's plan
  holds one index probe instead of the tables' nested policies.

What is left after leaving tables out is written as:

- a comparison on the row, if no table is left;
- the view, if every table left is proven;
- the inline subquery otherwise, with a ``PathPolicyWarning`` naming the
  tables that are not proven.
"""

import dataclasses
import enum
import hashlib
import json
import re
import typing
import warnings

import sqlalchemy
from sqlalchemy import orm
from sqlalchemy import sql
from sqlalchemy.sql import elements
from sqlalchemy.sql import sqltypes

from rls import policy

VIEW_PREFIX = "rls_path_"


class Strategy(str, enum.Enum):
    """How a path policy is written (see the module docstring)."""

    auto = "auto"
    inline = "inline"


class PathPolicyWarning(UserWarning):
    """A path policy with ``Strategy.auto`` fell back to the inline subquery
    because a table it reads is not proven (see ``rls.paths``)."""


@dataclasses.dataclass(frozen=True, eq=False)
class _Step:
    """A table the path reads, joined from the previous one on ``in_col``
    and toward the context value on ``out_col``."""

    table: sqlalchemy.Table
    in_col: sqlalchemy.Column
    out_col: sqlalchemy.Column


@dataclasses.dataclass(frozen=True, eq=False)
class _Chain:
    """``start`` equals ``steps[0].in_col``, each step's ``out_col`` equals
    the next one's ``in_col``, and the last ``out_col`` (or ``start``,
    without steps) equals the context value."""

    start: sqlalchemy.Column
    steps: tuple[_Step, ...]

    def same_as(self, other: _Chain) -> bool:
        # Compared by identity: == on columns builds SQL.
        return (
            self.start is other.start
            and len(self.steps) == len(other.steps)
            and all(
                a.table is b.table and a.in_col is b.in_col and a.out_col is b.out_col
                for a, b in zip(self.steps, other.steps, strict=True)
            )
        )


@dataclasses.dataclass(frozen=True)
class PathView:
    """A ``security_barrier`` view of the keys a path leads to from the
    context value, read by path policies with ``Strategy.auto``.

    ``definition`` is its query.  The name ends with a hash of the query and
    schema, so a view is never altered: a changed path gets a new view.
    """

    name: str
    schemaname: str | None
    definition: str

    @property
    def qualified_name(self) -> str:
        return policy.quote_table(self.name, self.schemaname)

    @property
    def create_sql(self) -> list[str]:
        """The statements that create the view and let every role read it.

        Postgres checks the privileges on the view of the role running the
        statement, so every role that queries a table with a policy reading
        it needs ``SELECT`` on it.  It only returns the keys of the current
        session's context values, which any role can set (see the threat
        model in the README), and only to roles with a privilege on the
        table whose policy reads it (see ``_may_access``).
        """
        return [
            (
                f"CREATE VIEW {self.qualified_name} WITH (security_barrier) AS "
                f"{self.definition}"
            ),
            f"GRANT SELECT ON {self.qualified_name} TO PUBLIC",
        ]

    @property
    def drop_sql(self) -> str:
        return f"DROP VIEW {self.qualified_name}"


def _may_access(table: sqlalchemy.Table) -> elements.ColumnElement:
    """Whether the current role has a privilege on ``table`` that its
    policies apply to (on the table or on any of its columns).

    A view reads its tables with its owner's privileges and is granted to
    every role, so it returns nothing to a role that may not access the
    table whose policy reads it: such a role cannot read the path's links
    through it.  It reads the role's privileges when queried, so later
    grants and revocations apply.  ``current_user`` is the role running the
    query, not the view's owner, and the check reads no column, so Postgres
    evaluates it once per query.
    """
    name = policy.quote_table(table.name, table.schema).replace("'", "''")
    regclass: elements.ColumnElement = sql.literal_column(f"'{name}'::regclass")
    return sqlalchemy.or_(
        sqlalchemy.func.has_any_column_privilege(
            regclass, sql.literal_column("'SELECT, INSERT, UPDATE'")
        ),
        sqlalchemy.func.has_table_privilege(regclass, sql.literal_column("'DELETE'")),
    )


def path_views(metadata: sqlalchemy.MetaData) -> list[PathView]:
    """The views read by the path policies registered on ``metadata``."""
    policy.resolved_policies(metadata)
    views: dict[str, PathView] = {}
    for by_name in metadata.info.get(policy.PATH_VIEWS_KEY, {}).values():
        views.update(by_name)
    return list(views.values())


def _single_pk(table: sqlalchemy.Table) -> sqlalchemy.Column | None:
    pk = list(table.primary_key.columns)
    return pk[0] if len(pk) == 1 else None


def _references(column: sqlalchemy.Column, target: sqlalchemy.Column) -> bool:
    """Whether a foreign key guarantees that a non-NULL ``column`` value has
    a ``target`` row.

    Deferrable constraints may be violated until the transaction commits, a
    composite key is not checked while one of its columns is NULL, and a
    ``NOT VALID`` key does not check the rows already in the table, so only
    immediate, valid, single-column keys count.
    """
    return any(
        fk.column is target
        and fk.constraint is not None
        and not fk.constraint.deferrable
        # INITIALLY DEFERRED makes the constraint deferrable in Postgres.
        and (fk.constraint.initially or "").upper() != "DEFERRED"
        and len(fk.constraint.elements) == 1
        and not fk.constraint.dialect_options["postgresql"]["not_valid"]
        for fk in column.foreign_keys
    )


def _type_sql(type_: typing.Any) -> str:
    return str(
        sqlalchemy.types.to_instance(type_).compile(dialect=policy._POSTGRES_DIALECT)
    )


def _equality_type(type_: typing.Any) -> str:
    """A type as Postgres compares its values: the length or precision of
    ``VARCHAR(255)`` or ``NUMERIC(10, 2)`` does not change its ``=``, its
    collation does."""
    return re.sub(r"\(\s*\d+(\s*,\s*\d+)?\s*\)", "", _type_sql(type_))


def _same_value(a: policy.ConditionArg, b: policy.ConditionArg) -> bool:
    """Whether two condition args read the same setting with the same cast."""
    return a.comparator_name == b.comparator_name and _type_sql(a.type) == _type_sql(
        b.type
    )


def _applies_to_everyone(roles: tuple[str, ...] | None) -> bool:
    return roles is None or any(role.upper() == "PUBLIC" for role in roles)


def _reads_rows(p: typing.Any) -> bool:
    return p.cmd in (policy.Command.select, policy.Command.all)


def _unproven_reason(
    table: sqlalchemy.Table,
    rest: _Chain,
    condition_arg: policy.ConditionArg,
    metadata: sqlalchemy.MetaData,
) -> str | None:
    """Why ``table`` is not proven for the rest of a path (see the module
    docstring), or None if it is."""
    declarations = metadata.info.get(policy.DECLARATIONS_KEY, {})
    if table.metadata is not metadata or table.fullname not in declarations:
        return "has no declared policies"
    mapper, declared = declarations[table.fullname]
    proven = False
    for p in declared:
        if isinstance(p, policy.ExternalPolicy):
            return "has an ExternalPolicy"
        if not _reads_rows(p):
            continue
        if p.policy_type is policy.PolicyType.restrictive:
            return "has a restrictive SELECT policy"
        proven = proven or (
            isinstance(p, PathPolicy)
            and mapper is not None
            and _applies_to_everyone(p.roles)
            and _same_value(p.condition_arg, condition_arg)
            and p._raw_chain(mapper).same_as(rest)
        )
    if proven:
        return None
    return (
        "has no permissive from_path SELECT policy for every role following "
        "the rest of the path to the same context value"
    )


@dataclasses.dataclass(frozen=True)
class _Plan:
    """How a path policy is written: ``chain`` is the path without the
    tables left out; ``view`` is set if the tables are read through it."""

    chain: _Chain
    view: PathView | None
    unproven: dict[str, str]


class PathPolicy(policy.DeferredPolicy):
    """A policy declared with ``Policy.from_path`` or
    ``Policy.from_primary_key``, resolved once the mappers are configured."""

    path: tuple[str, ...] = ()
    condition_arg: policy.ConditionArg
    column: str | None = None
    strategy: Strategy = Strategy.auto

    @property
    def label(self) -> str:
        return f"for path {list(self.path)!r}"

    def _error(self, mapper: orm.Mapper, message: str) -> ValueError:
        return ValueError(
            f"Cannot build an RLS policy from path {list(self.path)} of "
            f"{mapper.class_.__name__}: {message}"
        )

    def _end(self, mapper: orm.Mapper, table: sqlalchemy.Table) -> sqlalchemy.Column:
        """The column of the path's last table compared with the value."""
        if self.column is not None:
            if self.column not in table.c:
                raise self._error(
                    mapper, f"{table.fullname!r} has no column {self.column!r}"
                )
            return table.c[self.column]
        pk = _single_pk(table)
        if pk is None:
            raise self._error(
                mapper,
                f"{table.fullname!r} does not have a single-column primary key; "
                "pass column=",
            )
        return pk

    def _raw_chain(self, mapper: orm.Mapper) -> _Chain:
        """The path as equalities, every table included."""
        table = typing.cast(sqlalchemy.Table, mapper.local_table)
        if not self.path:
            return _Chain(self._end(mapper, table), ())
        current_mapper, current_table = mapper, table
        start: sqlalchemy.Column | None = None
        steps: list[list[typing.Any]] = []

        def leave(column: typing.Any) -> None:
            nonlocal start
            if column.table is not current_table:
                raise self._error(
                    mapper,
                    f"the join column {column} is not on {current_table.fullname!r}",
                )
            if steps:
                steps[-1][2] = column
            else:
                start = column

        for name in self.path:
            prop = current_mapper.relationships.get(name)
            if prop is None:
                raise self._error(
                    mapper,
                    f"{current_mapper.class_.__name__} has no relationship {name!r}",
                )
            target = prop.mapper
            if target.inherits is not None:
                raise self._error(
                    mapper,
                    f"{target.class_.__name__} inherits from another class; "
                    "use from_sqla",
                )
            target_table = typing.cast(sqlalchemy.Table, target.local_table)
            if prop.target is not target_table or (
                prop.secondary is not None
                and not isinstance(prop.secondary, sqlalchemy.Table)
            ):
                raise self._error(
                    mapper,
                    f"{name!r} targets an alias or a selectable, not a table; "
                    "use from_sqla",
                )
            if prop.secondary is None:
                pairs = prop.local_remote_pairs or []
                if len(pairs) != 1 or not policy._is_column_equality(
                    prop.primaryjoin, pairs[0][0], pairs[0][1]
                ):
                    raise self._error(
                        mapper, f"{name!r} must join on a single column equality"
                    )
                local, remote = pairs[0]
                if remote.table is not target_table:
                    raise self._error(
                        mapper,
                        f"{name!r} must join on a column of {target_table.fullname!r}",
                    )
                leave(local)
                steps.append([target_table, remote, None])
            else:
                secondary = prop.secondary
                # Whoever can write links decides who reaches the rows, as for
                # from_relationship.
                if not secondary.metadata.info.get("rls_policies", {}).get(
                    secondary.fullname
                ):
                    raise self._error(
                        mapper,
                        f"the association table {secondary.fullname!r} of "
                        f"{name!r} has no RLS policies, so anyone who can write "
                        "to it could link rows to gain access to them",
                    )
                pairs = prop.synchronize_pairs or []
                secondary_pairs = prop.secondary_synchronize_pairs or []
                if (
                    len(pairs) != 1
                    or len(secondary_pairs) != 1
                    or prop.secondaryjoin is None
                    or not policy._is_column_equality(
                        prop.primaryjoin, pairs[0][0], pairs[0][1]
                    )
                    or not policy._is_column_equality(
                        prop.secondaryjoin, secondary_pairs[0][0], secondary_pairs[0][1]
                    )
                    or pairs[0][1].table is not secondary
                    or secondary_pairs[0][1].table is not secondary
                    or secondary_pairs[0][0].table is not target_table
                ):
                    raise self._error(
                        mapper,
                        f"{name!r} must join each side to its association table "
                        "on a single column equality",
                    )
                leave(pairs[0][0])
                steps.append([secondary, pairs[0][1], secondary_pairs[0][1]])
                steps.append([target_table, secondary_pairs[0][0], None])
            current_mapper, current_table = target, target_table
        steps[-1][2] = self._end(mapper, current_table)
        assert start is not None
        read = [step[0] for step in steps]
        if table in read:
            raise self._error(
                mapper,
                "the path reads the policy's own table, which Postgres rejects "
                "as infinite recursion; use from_sqla",
            )
        repeated = sorted({t.fullname for t in read if read.count(t) > 1})
        if repeated:
            raise self._error(
                mapper, f"the path reads {repeated} more than once; use from_sqla"
            )
        return _Chain(start, tuple(_Step(*step) for step in steps))

    def _plan(self, mapper: orm.Mapper) -> _Plan:
        raw = self._raw_chain(mapper)
        if self.strategy is Strategy.inline:
            return _Plan(raw, None, {})
        metadata = typing.cast(sqlalchemy.Table, mapper.local_table).metadata
        unproven: dict[int, str] = {}
        for i, step in enumerate(raw.steps):
            reason = _unproven_reason(
                step.table,
                _Chain(step.out_col, raw.steps[i + 1 :]),
                self.condition_arg,
                metadata,
            )
            if reason is not None:
                unproven[i] = reason
        kept = [
            i
            for i in range(len(raw.steps))
            if i not in self._left_out(raw, unproven, self.condition_arg.type)
        ]
        chain = _Chain(raw.start, tuple(raw.steps[i] for i in kept))
        reasons = {
            raw.steps[i].table.fullname: unproven[i] for i in kept if i in unproven
        }
        view = (
            self._view(chain, typing.cast(sqlalchemy.Table, mapper.local_table))
            if chain.steps and not reasons
            else None
        )
        return _Plan(chain, view, reasons)

    @staticmethod
    def _left_out(
        raw: _Chain, unproven: dict[int, str], value_type: typing.Any
    ) -> set[int]:
        """The proven steps of ``raw`` entered and left by their primary key,
        whose row a foreign key from the neighbouring kept column
        guarantees, so that the neighbours can be compared directly.

        Comparing the neighbours directly is only the same as comparing each
        with the key if they compare values the way the key does, so the
        neighbouring columns (or, after the last step, the context value)
        must have the key's type and collation. The foreign key compares
        with the key's equality: a ``citext`` column referencing a ``citext``
        key matches it case-insensitively, while the key compared with a
        ``VARCHAR`` context value matches case-sensitively."""
        left_out: set[int] = set()
        changed = True
        while changed:
            changed = False
            kept = [i for i in range(len(raw.steps)) if i not in left_out]
            for position, index in enumerate(kept):
                step = raw.steps[index]
                pk = _single_pk(step.table)
                if (
                    index in unproven
                    or pk is None
                    or step.in_col is not pk
                    or step.out_col is not pk
                ):
                    continue
                previous = (
                    raw.start
                    if position == 0
                    else raw.steps[kept[position - 1]].out_col
                )
                following = (
                    raw.steps[kept[position + 1]].in_col
                    if position + 1 < len(kept)
                    else None
                )
                compared = following.type if following is not None else value_type
                if any(
                    _equality_type(type_) != _equality_type(pk.type)
                    for type_ in (previous.type, compared)
                ):
                    continue
                if _references(previous, pk) or (
                    following is not None and _references(following, pk)
                ):
                    left_out.add(index)
                    changed = True
                    break
        return left_out

    @staticmethod
    def _join(chain: _Chain) -> sql.FromClause:
        from_: sql.FromClause = chain.steps[0].table
        for before, step in zip(chain.steps, chain.steps[1:]):
            from_ = from_.join(step.table, before.out_col == step.in_col)
        return from_

    def _value(self) -> elements.ColumnElement:
        return policy._wrap_rls_value_setting(
            self.condition_arg.comparator_name, self.condition_arg.type
        )

    def _view(self, chain: _Chain, table: sqlalchemy.Table) -> PathView:
        # The key is projected as stored: a type's column_expression (e.g. a
        # TypeDecorator that lowercases it) would change which rows match.
        key = sqlalchemy.type_coerce(chain.steps[0].in_col, sqltypes.NullType())
        query = (
            sqlalchemy.select(key.label("path_key"))
            .select_from(self._join(chain))
            .where(chain.steps[-1].out_col == self._value(), _may_access(table))
        )
        definition = str(
            query.compile(
                dialect=policy._POSTGRES_DIALECT,
                compile_kwargs={"literal_binds": True},
            )
        )
        schemaname = chain.steps[0].table.schema
        digest = hashlib.sha256(
            json.dumps([schemaname, definition]).encode()
        ).hexdigest()[:12]
        prefix = f"{VIEW_PREFIX}{chain.steps[0].table.name}".lower()
        keep = policy._MAX_IDENTIFIER_BYTES - len(digest) - 1
        prefix = prefix.encode()[:keep].decode(errors="ignore")
        return PathView(f"{prefix}_{digest}", schemaname, definition)

    def _expression(
        self, plan: _Plan
    ) -> typing.Callable[[elements.ColumnElement], elements.ColumnElement]:
        start = policy._policy_table_column(plan.chain.start)
        steps = plan.chain.steps
        if not steps:
            return lambda value: start == value
        if plan.view is not None:
            view = sql.table(
                plan.view.name, sql.column("path_key"), schema=plan.view.schemaname
            )
            return lambda _: (
                sqlalchemy.select(sql.literal_column("1"))
                .select_from(view)
                .where(view.c.path_key == start)
                .exists()
            )
        return lambda value: (
            sqlalchemy.select(sql.literal_column("1"))
            .select_from(self._join(plan.chain))
            .where(steps[0].in_col == start, steps[-1].out_col == value)
            .exists()
        )

    def resolve_with_views(
        self, mapper: orm.Mapper
    ) -> tuple[policy.Policy, tuple[PathView, ...]]:
        plan = self._plan(mapper)
        if plan.unproven:
            details = "; ".join(
                f"{table!r} {reason}" for table, reason in plan.unproven.items()
            )
            warnings.warn(
                f"RLS policy {self.label} of {mapper.class_.__name__} reads "
                f"tables under their own policies, since they are not proven: "
                f"{details}. See rls.paths.",
                PathPolicyWarning,
                stacklevel=2,
            )
        name = self.base_name
        if name is None:
            name = "_".join(
                [
                    self.policy_type.value,
                    *self.path,
                    self.condition_arg.comparator_name,
                    self.cmd.value,
                ]
            )
        resolved = policy.Policy.from_sqla(
            expr=self._expression(plan),
            condition_args=[self.condition_arg],
            cmd=self.cmd,
            name=name,
            allow_bypass_rls=self.allow_bypass_rls,
            policy_type=self.policy_type,
            roles=self.roles,
        )
        return resolved, (plan.view,) if plan.view is not None else ()

    def resolve(self, mapper: orm.Mapper) -> policy.Policy:
        return self.resolve_with_views(mapper)[0]

    def referenced_tables(self, mapper: orm.Mapper) -> frozenset[str]:
        # A view only reads tables under their policies if its owner does
        # not bypass them, and then Postgres rejects a cycle when the tables
        # are queried, so only inline subqueries count.
        plan = self._plan(mapper)
        if plan.view is not None:
            return frozenset()
        return frozenset(step.table.fullname for step in plan.chain.steps)
