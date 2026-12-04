"""Policies that follow a path of relationships to a context value.

``Policy.from_path`` (and ``Policy.from_primary_key``) declare *what* a
policy means in terms of the model's relationships, which lets the library
choose *how* to write it. A path is turned into a chain of equalities from
the policy's row to the context value, and tables that only pass a key
through (entered and left by their primary key, which a foreign key on one
side guarantees exists) are left out. Then:

- **no table left**: the policy compares a column of the row itself
  (``account_id = <context value>``);
- **at most one key per session** (every table left is joined toward the
  context value on a unique column, e.g. a patient's guide, a linked
  account's patient): a ``SECURITY INVOKER`` function (``Strategy.function``),
  which removes the planning cost and sees rows exactly as the inline
  subquery would;
- **possibly many keys** (e.g. the patients of a provider's practices): a
  ``security_barrier`` view (``Strategy.view``), whose cost does not grow
  with the set, if it provably returns nothing the session's own policies
  would hide (see ``_provably_exact``); otherwise the inline subquery and a
  ``PathPolicyWarning``.

Views read the tables with their owner's privileges, which this package
assumes bypass row level security (migrations run as an administrator;
creating a view whose owner does not raises ``rls.access_set.AccessSetOwnerError``).
"""

import dataclasses
import itertools
import re
import typing
import warnings

import sqlalchemy
from sqlalchemy import orm

from rls import access_set
from rls import policy

ACCESS_SET_OWNER_KEY = "rls_access_set_owner"
# ``MetaData.info`` key: the policies declared on mapped tables, as declared.
DECLARED_POLICIES_KEY = "rls_declared_policies"
# ``MetaData.info`` key: the qualified names of the views path policies chose.
CHOSEN_VIEWS_KEY = "rls_path_chosen_views"


class PathPolicyWarning(UserWarning):
    """A path policy fell back to the inline subquery."""


@dataclasses.dataclass(frozen=True, eq=False)
class _Step:
    """A table the path reads, joined from the previous one on ``in_col``
    and toward the context value on ``out_col``."""

    table: sqlalchemy.Table
    in_col: sqlalchemy.Column
    out_col: sqlalchemy.Column


@dataclasses.dataclass(frozen=True, eq=False)
class _Chain:
    """``start`` (a column of the policy's table) equals ``steps[0].in_col``,
    each step's ``out_col`` equals the next one's ``in_col``, and the last
    ``out_col`` (or ``start``, without steps) equals the context value."""

    start: sqlalchemy.Column
    steps: tuple[_Step, ...]

    def same_as(self, other: _Chain) -> bool:
        # Identity: == on columns builds SQL.
        return (
            self.start is other.start
            and len(self.steps) == len(other.steps)
            and all(
                a.table is b.table and a.in_col is b.in_col and a.out_col is b.out_col
                for a, b in zip(self.steps, other.steps, strict=True)
            )
        )


def _single_pk(table: sqlalchemy.Table) -> sqlalchemy.Column | None:
    pk = list(table.primary_key.columns)
    return pk[0] if len(pk) == 1 else None


def _references(column: sqlalchemy.Column, target: sqlalchemy.Column) -> bool:
    """Whether a foreign key guarantees that a non-NULL ``column`` value has
    a ``target`` row.  Deferrable constraints may be violated until the
    transaction commits, and a composite MATCH SIMPLE key is not checked
    while another of its columns is NULL, so only immediate single-column
    keys count.  A key added ``NOT VALID`` does not check the rows already
    in the table."""
    return any(
        fk.column is target
        and fk.constraint is not None
        and not fk.constraint.deferrable
        and len(fk.constraint.elements) == 1
        and not fk.constraint.dialect_options["postgresql"]["not_valid"]
        for fk in column.foreign_keys
    )


def _is_unique(column: sqlalchemy.Column) -> bool:
    table = typing.cast(sqlalchemy.Table, column.table)
    if _single_pk(table) is column or column.unique:
        return True
    for constraint in table.constraints:
        if isinstance(constraint, sqlalchemy.UniqueConstraint) and list(
            constraint.columns
        ) == [column]:
            return True
    # A partial unique index (WHERE ...) does not make the column unique.
    return any(
        index.unique
        # The indexed expression must be the column itself, not an
        # expression that uses it (nullif(column, 0)).
        and len(index.expressions) == 1
        and index.expressions[0] is column
        and not any(
            value is not None
            for key, value in index.dialect_kwargs.items()
            if key.endswith("_where")
        )
        for index in table.indexes
    )


def _mappers(mapper: orm.Mapper) -> dict[typing.Any, orm.Mapper]:
    """The mappers of ``mapper``'s registry, by table."""
    return {
        m.local_table: m for m in mapper.registry.mappers if m.local_table is not None
    }


def _declared(
    table: sqlalchemy.Table,
) -> list[policy.Policy | policy.ExternalPolicy | policy.RelationshipPolicy] | None:
    """The policies declared on ``table``, as declared; None if policies were
    generated for it (for the association table of a relationship with
    ``link_policies=True``), which are not declarations."""
    info = table.metadata.info
    current = info.get("rls_policies", {}).get(table.fullname, [])
    # Resolving the policies replaces those of mapped tables, one resolved
    # policy for each declared one; the declarations are kept apart.
    declarations = info.get(DECLARED_POLICIES_KEY, {})
    if table.fullname not in declarations:
        return list(current)
    declared = declarations[table.fullname]
    if len(current) > len(declared):
        return None
    return list(declared)


def _compares_only(mapper: orm.Mapper, table: sqlalchemy.Table) -> bool:
    """Whether every policy that applies when ``table`` is read is a
    comparison of its own columns with a context value, so that reading it
    inline plans no further tables."""
    if table.metadata is not typing.cast(sqlalchemy.Table, mapper.local_table).metadata:
        return False
    declared = _declared(table)
    if declared is None:
        return False
    own = _mappers(mapper).get(table)
    for p in declared:
        if isinstance(p, policy.ExternalPolicy):
            # Managed elsewhere: it could read anything.
            return False
        if getattr(p, "cmd", None) not in (policy.Command.select, policy.Command.all):
            continue
        if not isinstance(p, PathPolicy) or own is None or p._chain(own).steps:
            return False
    return True


class PathPolicy(policy.RelationshipPolicy):
    """A policy declared with ``Policy.from_path``; resolved, like
    ``Policy.from_relationship``, once the mappers are configured."""

    path: tuple[str, ...] = ()
    strategy: access_set.Strategy | None = None
    column: str | None = None

    def _error(self, mapper: orm.Mapper, message: str) -> ValueError:
        return ValueError(
            f"Cannot build an RLS policy from path {list(self.path)} of "
            f"{mapper.class_.__name__}: {message}"
        )

    def _chain(self, mapper: orm.Mapper) -> _Chain:
        """The path as equalities, without pass-through tables."""
        table = typing.cast(sqlalchemy.Table, mapper.local_table)
        if self.condition_arg is None:
            raise self._error(mapper, "condition_arg is required")
        if not self.path:
            return _Chain(self._end(mapper, table), ())
        current_mapper, current_table = mapper, table
        start: sqlalchemy.Column | None = None
        steps: list[list[typing.Any]] = []

        def leave(column: sqlalchemy.Column) -> None:
            nonlocal start
            if column.table is not current_table:
                raise self._error(
                    mapper,
                    f"relationship join column {column} is not on "
                    f"{current_table.fullname!r}",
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
                    mapper, f"{target.class_.__name__} uses inheritance; use from_sqla"
                )
            target_table = typing.cast(sqlalchemy.Table, target.local_table)
            # The access set reads the tables themselves: an aliased target or
            # association table would mix the alias's columns with them.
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
                        mapper, f"{name!r} must join on one column equality"
                    )
                local, remote = pairs[0]
                leave(typing.cast(sqlalchemy.Column, local))
                steps.append([target_table, remote, None])
            else:
                secondary = typing.cast(sqlalchemy.Table, prop.secondary)
                # Whoever can write links decides who reaches the rows, so the
                # links must be protected, as for from_relationship.
                links = secondary.metadata.info.get("rls_policies", {})
                if not links.get(secondary.fullname):
                    raise self._error(
                        mapper,
                        f"the association table {secondary.fullname!r} of {name!r} "
                        "has no RLS policies, so anyone who can write to it could "
                        "link rows to gain access to them. Declare its policies "
                        "(e.g. with rls.register.table_policies).",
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
                ):
                    raise self._error(
                        mapper, f"{name!r} must join on one column equality per side"
                    )
                leave(typing.cast(sqlalchemy.Column, pairs[0][0]))
                steps.append([secondary, pairs[0][1], secondary_pairs[0][1]])
                steps.append([target_table, secondary_pairs[0][0], None])
            current_mapper, current_table = target, target_table
        steps[-1][2] = self._end(mapper, current_table)
        assert start is not None
        chain = _Chain(
            start,
            tuple(_Step(*step) for step in steps),  # type: ignore[arg-type]
        )
        chain = _simplify(chain)
        if any(step.table is table for step in chain.steps):
            raise self._error(
                mapper,
                "the path reads the policy's own table, which Postgres rejects as "
                "infinite recursion; use from_sqla",
            )
        read = [step.table for step in chain.steps]
        repeated = {t.fullname for t in read if read.count(t) > 1}
        if repeated:
            raise self._error(
                mapper,
                f"the path reads {sorted(repeated)} more than once; use from_sqla",
            )
        return chain

    def _end(self, mapper: orm.Mapper, table: sqlalchemy.Table) -> sqlalchemy.Column:
        """The column of the last table compared with the context value."""
        if self.column is not None:
            if self.column not in table.c:
                raise self._error(
                    mapper, f"{table.fullname!r} has no column {self.column!r}"
                )
            return table.c[self.column]
        end = _single_pk(table)
        if end is None:
            raise self._error(
                mapper,
                f"{table.fullname!r} needs a single-column primary key to compare "
                "with the context value (or pass column)",
            )
        return end

    def referenced_tables(self, mapper: orm.Mapper) -> frozenset[str]:
        return frozenset(step.table.fullname for step in self._chain(mapper).steps)

    def resolve(self, mapper: orm.Mapper) -> policy.Policy:
        chain = self._chain(mapper)
        arg = typing.cast(policy.ConditionArg, self.condition_arg)
        name = self.base_name or "_".join(
            [
                self.policy_type.value,
                *(self.path or (self.column or "pk",)),
                arg.comparator_name,
                self.cmd.value,
            ]
        )
        common: dict[str, typing.Any] = {
            "cmd": self.cmd,
            "name": name,
            "allow_bypass_rls": self.allow_bypass_rls,
            "policy_type": self.policy_type,
            "roles": self.roles,
        }
        if not chain.steps:
            column = policy._policy_table_column(chain.start)
            return policy.Policy.from_sqla(
                expr=lambda value: column == value, condition_args=[arg], **common
            )
        strategy = self.strategy
        owner = typing.cast(sqlalchemy.Table, mapper.local_table).metadata.info.get(
            ACCESS_SET_OWNER_KEY
        )
        if strategy is None:
            strategy = self._auto_strategy(mapper, chain)
        set_name = re.sub(
            r"[^a-z0-9_]",
            "_",
            "_".join(
                ["path", *(step.table.name.lower() for step in chain.steps)]
                + [arg.comparator_name.lower()]
            ),
        )
        steps = chain.steps

        def query(value: typing.Any) -> sqlalchemy.Select:
            joined: sqlalchemy.FromClause = steps[0].table
            for previous, step in itertools.pairwise(steps):
                joined = joined.join(step.table, previous.out_col == step.in_col)
            return (
                sqlalchemy.select(steps[0].in_col)
                .select_from(joined)
                .where(steps[-1].out_col == value)
            )

        used = access_set.AccessSet.from_sqla(
            set_name,
            query,
            [arg],
            strategy,
            owner=owner if strategy is access_set.Strategy.view else None,
            # Only the roles the policy applies to need the helper (a view
            # is only proven exact for them).
            grant_to=self.roles if self.roles is not None else ("PUBLIC",),
        )
        if self.strategy is None and strategy is access_set.Strategy.view:
            # Checked against the database's policies once they are created.
            ddl = typing.cast(access_set.AccessSetDDL, used.ddl)
            metadata = typing.cast(sqlalchemy.Table, mapper.local_table).metadata
            metadata.info.setdefault(CHOSEN_VIEWS_KEY, set()).add(ddl.qualified_name)
        start = chain.start
        return policy.Policy.from_sqla(
            expr=lambda: used.contains(start), condition_args=[], **common
        )

    def _auto_strategy(self, mapper: orm.Mapper, chain: _Chain) -> access_set.Strategy:
        if len(chain.steps) == 1 and _compares_only(mapper, chain.steps[0].table):
            # Inline, the one table's policies add a comparison each to the
            # plan, which is cheaper than calling a function or planning a
            # view (0.16 against 0.23 ms in the load test).
            return access_set.Strategy.inline
        if all(_is_unique(step.out_col) for step in chain.steps):
            return access_set.Strategy.function
        reason = self._unprovable(mapper, chain)
        if reason is None:
            return access_set.Strategy.view
        warnings.warn(
            f"RLS path policy {list(self.path)} on "
            f"{mapper.local_table.description!r} is written inline (no planning "
            f"benefit): a view could return rows the session may not see, "
            f"because {reason}. Declare the policies of the tables it reads with "
            "Policy.from_path, or pass strategy explicitly.",
            PathPolicyWarning,
            stacklevel=2,
        )
        return access_set.Strategy.inline

    def _unprovable(self, mapper: orm.Mapper, chain: _Chain) -> str | None:
        """Why a view, which ignores the policies of the tables it reads,
        could return rows those policies hide from the session; None if it
        cannot.

        A view reads only rows on the path. For each table it reads, the
        session sees all of those rows if the table has a permissive policy
        following the same rest of the path to the same context value
        (applying to every role this policy applies to), and no restrictive
        policy hides any of them.
        """
        metadata = typing.cast(sqlalchemy.Table, mapper.local_table).metadata
        mappers = _mappers(mapper)
        arg = typing.cast(policy.ConditionArg, self.condition_arg)
        for index, step in enumerate(chain.steps):
            if step.table.metadata is not metadata:
                # Its policies are declared on another base, out of sight.
                return f"{step.table.fullname!r} belongs to another metadata"
            name = step.table.fullname
            table_policies = _declared(step.table)
            if table_policies is None:
                return (
                    f"{name!r} has policies generated for a relationship "
                    "(link_policies=True)"
                )
            if not table_policies:
                continue
            applies = (policy.Command.select, policy.Command.all)
            if any(isinstance(p, policy.ExternalPolicy) for p in table_policies):
                return (
                    f"{step.table.fullname!r} has policies managed elsewhere "
                    "(ExternalPolicy), which could be restrictive"
                )
            if any(
                getattr(p, "policy_type", None) is policy.PolicyType.restrictive
                and getattr(p, "cmd", None) in applies
                for p in table_policies
            ):
                return f"{step.table.fullname!r} has restrictive policies"
            own = mappers.get(step.table)
            suffix = _Chain(step.out_col, chain.steps[index + 1 :])
            matched = False
            for other in table_policies:
                if (
                    not isinstance(other, PathPolicy)
                    or other.cmd not in applies
                    or other.policy_type is not policy.PolicyType.permissive
                    or other.condition_arg is None
                    or not _same_context_value(other.condition_arg, arg)
                    or own is None
                ):
                    continue
                if other.roles is not None and (
                    self.roles is None or not set(self.roles) <= set(other.roles)
                ):
                    continue
                if other._chain(own).same_as(suffix):
                    matched = True
                    break
            if not matched:
                return (
                    f"{step.table.fullname!r} has no Policy.from_path policy "
                    "granting the same rest of the path"
                )
        return None


def _same_context_value(a: policy.ConditionArg, b: policy.ConditionArg) -> bool:
    """Whether two condition arguments read the same setting with the same
    cast (a DATE and a TIMESTAMP of the same setting filter differently)."""

    def render(arg: policy.ConditionArg) -> str:
        value = policy._wrap_rls_value_setting(arg.comparator_name, arg.type)
        return str(value.compile(dialect=policy._POSTGRES_DIALECT))

    return render(a) == render(b)


def _simplify(chain: _Chain) -> _Chain:
    """Leave out tables entered and left by their primary key, whose row a
    foreign key guarantees exists."""
    start, steps = chain.start, list(chain.steps)
    changed = True
    while changed:
        changed = False
        for index, step in enumerate(steps):
            pk = _single_pk(step.table)
            if pk is None or step.in_col is not pk or step.out_col is not pk:
                continue
            previous = start if index == 0 else steps[index - 1].out_col
            following = steps[index + 1].in_col if index + 1 < len(steps) else None
            if _references(previous, pk) or (
                following is not None and _references(following, pk)
            ):
                del steps[index]
                changed = True
                break
    return _Chain(start, tuple(steps))
