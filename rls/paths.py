"""Policies that follow a path of relationships, written by one engine.

Two declarations say what a policy means:

- ``Policy.from_column(*relationships, column, condition_arg=...)``: a row
  is accessible when the relationships lead from it to a row whose
  ``column`` equals a context value (an **identity** path).  Without
  relationships it compares a column of the row itself.
- ``Policy.delegated_access(*relationships, via=None)``: a row is
  accessible when the relationships lead from it to a row the session can
  see (a **delegation** path).  With ``via``, one of that model's own
  ``from_column`` or ``delegated_access`` policies, only that policy's path
  counts: the paths are joined into one.

Either is reduced to **terms**: identity or delegation paths from the
model.  ``via`` joins its paths onto the declared one, and full delegation
is expanded into one term per permissive ``SELECT`` policy of the related
table when those are all paths too.  A term's meaning is the ``EXISTS``
subquery over every table of its path, each read under its own policies
(``Strategy.inline``).

With ``Strategy.auto`` the library writes something cheaper that grants the
same rows, under the assumptions listed in the README.  The optimizations
rest on two facts about a table of the path, checked from the
declarations:

    The table is **proven** when one of its permissive ``SELECT`` (or
    ``ALL``) policies for every role has the rest of the path as one of its
    terms, and it has no restrictive ``SELECT`` or ``ALL`` policy and no
    ``ExternalPolicy``.  Every row of it on a path to the context value (or
    to a visible row) is then visible to every session.

    The table **grants exactly the rest of the path** when every permissive
    ``SELECT`` or ``ALL`` policy of it, for whichever roles, has the rest of
    the path as its only term (and no bypass clause the policy being
    written lacks), and it has no ``ExternalPolicy``.  Restrictive policies
    are allowed.  A row of it is then visible exactly when the rest of the
    path holds and its restrictive policies allow it, which is what the
    inline subquery checks.

The planner writes each term as the first of these that applies:

1. **Comparison.**  Proven tables entered and left by their primary key,
   whose row an immediate, valid foreign key from the neighbouring column
   guarantees, are **left out**.  If no table is left, the term is a
   comparison on the row.
2. **View.**  If every table left of an identity term is proven, they are
   read through a shared ``security_barrier`` view, which skips their
   policies when the view's owner bypasses them.
3. **One-step EXISTS.**  An ``EXISTS`` over the tables left up to the first
   one that grants exactly the rest of the path, which is read under its
   own policies in place of the rest.  A delegation term always stops at
   the table it delegates to.  The plan then grows linearly with the path,
   where the inline subquery grows exponentially.
4. **Inline** otherwise, with a ``PathPolicyWarning`` naming the tables
   that are read under their policies without being proven.

The tables a policy no longer reads itself are not checked for the
privileges of the role running the statement, so the policy (and the view)
calls a function that raises the error the inline subquery would (see
``PrivilegeCheck``).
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
CHECK_PREFIX = "rls_require_select_"

# The body of the function that raises Postgres's own error when the role
# running the statement may not read the columns a path reads without
# Postgres checking them.  No "%" or ":", which the statements' execution
# would interpret; every name is from pg_catalog.
_CHECK_BODY = """
DECLARE
    relation ALIAS FOR $1;
    columns ALIAS FOR $2;
    column_name text;
BEGIN
    FOREACH column_name IN ARRAY columns LOOP
        IF NOT pg_catalog.has_column_privilege(relation, column_name, 'SELECT') THEN
            RAISE EXCEPTION USING
                ERRCODE = '42501',
                MESSAGE = 'permission denied for table ' OPERATOR(pg_catalog.||) (
                    SELECT c.relname FROM pg_catalog.pg_class c
                    WHERE c.oid OPERATOR(pg_catalog.=) relation
                );
        END IF;
    END LOOP;
    RETURN true;
END
"""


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
    # None for the last table of a delegation term, which is read under its
    # own policies rather than compared with a context value.
    out_col: sqlalchemy.Column | None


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
class PrivilegeCheck:
    """The function that path policies with ``Strategy.auto``, and their
    views, call to check the privileges the inline subquery needs.

    ``Strategy.inline`` reads every table of the path with the privileges of
    the role running the statement, so a role that may not ``SELECT`` a
    column it reads gets ``permission denied for table ...``.  A table left
    out of the path is not read, and a view reads its tables with its
    owner's privileges, so they call this function instead, with each such
    table and the columns the inline subquery reads from it: it raises the
    same error (SQLSTATE 42501).  It runs with the caller's privileges
    (``SECURITY INVOKER``; in a view too, where ``current_user`` is the role
    running the statement), reads them when it runs, so later grants and
    revocations apply, and its arguments are constants, so Postgres calls it
    once per statement.

    ``body`` is its PL/pgSQL body; the name ends with a hash of it, so the
    function is never replaced by a different one.  One lives in each
    schema of the views and tables whose policies call it.
    """

    name: str
    schemaname: str | None
    body: str

    @classmethod
    def in_schema(cls, schemaname: str | None) -> PrivilegeCheck:
        digest = hashlib.sha256(_CHECK_BODY.encode()).hexdigest()[:12]
        return cls(f"{CHECK_PREFIX}{digest}", schemaname, _CHECK_BODY)

    @property
    def qualified_name(self) -> str:
        return policy.quote_table(self.name, self.schemaname)

    @property
    def signature(self) -> str:
        return f"{self.qualified_name}(regclass, text[])"

    @property
    def create_sql(self) -> list[str]:
        """The statement that creates (or replaces) the function, in
        ``current_schema()`` if it has no schema.  Its ``search_path`` is
        fixed, so that the caller's cannot change what it calls."""
        return [
            (
                f"CREATE OR REPLACE FUNCTION {self.signature} RETURNS boolean "
                "LANGUAGE plpgsql STABLE PARALLEL SAFE "
                f"SET search_path = pg_catalog, pg_temp AS $rls${self.body}$rls$"
            )
        ]

    @property
    def drop_sql(self) -> str:
        return f"DROP FUNCTION {self.signature}"

    def call(
        self, table: sqlalchemy.Table, columns: typing.Iterable[str]
    ) -> elements.ColumnElement:
        """The call that checks the privileges on ``columns`` of ``table``."""

        def literal(text: str) -> str:
            return "'" + text.replace("'", "''") + "'"

        relation = literal(policy.quote_table(table.name, table.schema))
        names = ", ".join(literal(column) for column in columns)
        # A scalar subquery, like the context values': Postgres runs it once
        # per statement (an InitPlan), not once per row, even inside the
        # OR of a table's permissive policies or in a WITH CHECK.
        return sql.literal_column(
            f"(SELECT {self.qualified_name}({relation}::regclass, "
            f"ARRAY[{names}]::text[]))",
            sqlalchemy.Boolean,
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
        model in the README), and raises ``permission denied`` to a role that
        may not read the columns of its tables (see ``PrivilegeCheck``).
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


def path_views(metadata: sqlalchemy.MetaData) -> list[PathView]:
    """The views read by the path policies registered on ``metadata``."""
    policy.resolved_policies(metadata)
    views: dict[str, PathView] = {}
    for by_name in metadata.info.get(policy.PATH_VIEWS_KEY, {}).values():
        views.update(
            (name, item) for name, item in by_name.items() if isinstance(item, PathView)
        )
    return list(views.values())


def path_privilege_checks(metadata: sqlalchemy.MetaData) -> list[PrivilegeCheck]:
    """The privilege check functions that the path policies registered on
    ``metadata``, and their views, call."""
    policy.resolved_policies(metadata)
    checks: dict[str, PrivilegeCheck] = {}
    for by_name in metadata.info.get(policy.PATH_VIEWS_KEY, {}).values():
        checks.update(
            (name, item)
            for name, item in by_name.items()
            if isinstance(item, PrivilegeCheck)
        )
    return list(checks.values())


def _read_columns(
    steps: typing.Sequence[_Step],
) -> list[tuple[sqlalchemy.Table, list[str]]]:
    """The columns the inline subquery reads from each table of ``steps``,
    from the end of the path."""
    read: dict[sqlalchemy.Table, list[str]] = {}
    for step in reversed(steps):
        columns = read.setdefault(step.table, [])
        for column in (step.in_col, step.out_col):
            if column is not None and column.name not in columns:
                columns.append(column.name)
    return list(read.items())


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


def _value(condition_arg: policy.ConditionArg) -> elements.ColumnElement:
    return policy._wrap_rls_value_setting(
        condition_arg.comparator_name, condition_arg.type
    )


# --- Terms -----------------------------------------------------------------
#
# Both declarations are turned into terms, which the planner writes one at a
# time; a policy grants the rows any of its terms grants.


# Full delegation is expanded into the terms of the delegated-to table's
# policies only up to this many terms; beyond it, it is written as one
# EXISTS over the path.
_MAX_TERMS = 16


@dataclasses.dataclass(frozen=True, eq=False)
class _Term:
    """One way a policy grants a row.

    ``path`` names relationships from the model the policy is declared on.
    An **identity** term (``condition_arg`` set) grants the row when the path
    leads to a row whose ``column`` equals the context value; a
    **delegation** term (``column`` and ``condition_arg`` None) grants it
    when the path leads to a row the session can see.  Either way, every
    table on the path is read under its own policies: that is what the term
    means, and what ``Strategy.inline`` writes.
    """

    path: tuple[str, ...]
    column: str | None = None
    condition_arg: policy.ConditionArg | None = None

    @property
    def delegated(self) -> bool:
        return self.condition_arg is None

    def prefixed(self, path: tuple[str, ...]) -> _Term:
        return _Term((*path, *self.path), self.column, self.condition_arg)


@dataclasses.dataclass(frozen=True, eq=False)
class _Goal:
    """A term as columns: ``chain`` and what its end must satisfy (equal
    ``condition_arg``, or be visible when it is None)."""

    chain: _Chain
    condition_arg: policy.ConditionArg | None

    def same_as(self, other: _Goal) -> bool:
        if self.condition_arg is None or other.condition_arg is None:
            if self.condition_arg is not other.condition_arg:
                return False
        elif not _same_value(self.condition_arg, other.condition_arg):
            return False
        return self.chain.same_as(other.chain)

    def rest(self, index: int) -> _Goal:
        """The goal of the table at step ``index``: the rest of the path."""
        step = self.chain.steps[index]
        assert step.out_col is not None
        return _Goal(
            _Chain(step.out_col, self.chain.steps[index + 1 :]), self.condition_arg
        )


def _declared(
    table: sqlalchemy.Table, metadata: sqlalchemy.MetaData
) -> tuple[orm.Mapper | None, typing.Sequence[typing.Any]] | None:
    """The mapper that declared ``table``'s policies (None for
    ``register.table_policies``) and the policies as declared."""
    if table.metadata is not metadata:
        return None
    return metadata.info.get(policy.DECLARATIONS_KEY, {}).get(table.fullname)


def _rls_forced(table: sqlalchemy.Table) -> bool:
    """Whether the table's policies apply to its owner too.  Without
    ``FORCE``, the owner sees every row, so reading the table under its
    policies does not mean that its policies hold."""
    modes = table.metadata.info.get("rls_modes", {})
    return modes.get(table.fullname) is policy.RlsMode.enable_and_force


def _gets_link_policies(table: sqlalchemy.Table, metadata: sqlalchemy.MetaData) -> bool:
    """Whether ``delegated_access(..., link_policies=True)`` generates
    policies for ``table``, which its declared policies do not include."""
    if any(
        table.fullname in by_table
        for by_table in metadata.info.get(
            policy._GENERATED_LINK_POLICIES_KEY, {}
        ).values()
    ):
        return True
    for mapper, policies in metadata.info.get(policy.DECLARATIONS_KEY, {}).values():
        if mapper is None:
            continue
        for p in policies:
            if not getattr(p, "link_policies", False) or len(p.path) != 1:
                continue
            prop = mapper.relationships.get(p.path[0])
            if prop is not None and prop.secondary is table:
                return True
    return False


class _Cycle(Exception):
    """Expanding a policy's terms reached the policy again."""


_IN_PROGRESS = object()
_Memo = dict[tuple[str, int, int], tuple[typing.Any, orm.Mapper, typing.Any]]


def _memo(mapper: orm.Mapper) -> _Memo:
    """The memo of terms and goals: the one of the ``resolved_policies``
    pass, which reads the terms of every table on every path, or a new
    one."""
    metadata = typing.cast(sqlalchemy.Table, mapper.local_table).metadata
    memo = metadata.info.get(policy.TERMS_CACHE_KEY)
    return {} if memo is None else memo


def _cached(
    memo: _Memo,
    mapper: orm.Mapper,
    kind: str,
    p: typing.Any,
    compute: typing.Callable[[], typing.Any],
) -> typing.Any:
    """Memoizes ``compute``, raising ``_Cycle`` if it is already running.

    Expanding full delegation falls back to the one EXISTS that means the
    same rows on a cycle, so a memoized result is exact whichever policy
    the expansion started from."""
    key = (kind, id(p), id(mapper))
    entry = memo.get(key)
    if entry is not None:
        if entry[2] is _IN_PROGRESS:
            raise _Cycle
        return entry[2]
    # The objects are kept so that their ids stay unique.
    memo[key] = (p, mapper, _IN_PROGRESS)
    try:
        result = compute()
    except BaseException:
        del memo[key]
        raise
    memo[key] = (p, mapper, result)
    return result


def _policy_terms(
    p: typing.Any,
    mapper: orm.Mapper,
    memo: _Memo | None = None,
    allow_bypass_rls: bool = True,
) -> list[_Term] | None:
    """The terms of a declared policy, or None if it is not a path.

    ``allow_bypass_rls=False`` gives the terms for a policy without a
    bypass clause that uses them (through ``via=`` or expansion): a related
    table whose policies allow ``bypass_rls`` is then not expanded, since
    its rows are visible in ``bypass_rls`` sessions whatever its paths."""
    if isinstance(p, ColumnPolicy):
        return [_Term(p.path, p._column(mapper), p.condition_arg)]
    if isinstance(p, DelegatedPolicy):
        memo = _memo(mapper) if memo is None else memo
        bypass = allow_bypass_rls and p.allow_bypass_rls
        return _cached(
            memo,
            mapper,
            "terms" if bypass else "terms without bypass",
            p,
            lambda: p._terms(mapper, memo, bypass),
        )
    return None


def _policy_goals(p: typing.Any, mapper: orm.Mapper) -> list[_Goal] | None:
    """The terms of a declared policy as goals, for proofs: None if it is
    not a path, or is invalid (resolving it raises the error)."""

    def compute() -> list[_Goal] | None:
        try:
            terms = _policy_terms(p, mapper)
            if terms is None:
                return None
            return [
                _Goal(_chain(mapper, term, p._error), term.condition_arg)
                for term in terms
            ]
        except ValueError:
            return None

    try:
        return _cached(_memo(mapper), mapper, "goals", p, compute)
    except _Cycle:
        return None


def _chain(
    mapper: orm.Mapper,
    term: _Term,
    error: typing.Callable[[orm.Mapper, str], ValueError],
) -> _Chain:
    """``term``'s path as equalities, every table included."""
    table = typing.cast(sqlalchemy.Table, mapper.local_table)

    def end(
        target: orm.Mapper, end_table: sqlalchemy.Table
    ) -> sqlalchemy.Column | None:
        if term.column is None:
            return None
        if term.column not in end_table.c:
            raise error(
                mapper,
                f"{end_table.fullname!r} has no column {term.column!r} (the "
                "last argument of from_column is a column of the model the "
                "relationships lead to)",
            )
        return end_table.c[term.column]

    if not term.path:
        column = end(mapper, table)
        assert column is not None
        return _Chain(column, ())
    current_mapper, current_table = mapper, table
    start: sqlalchemy.Column | None = None
    steps: list[list[typing.Any]] = []

    def leave(column: typing.Any) -> None:
        nonlocal start
        if column.table is not current_table:
            raise error(
                mapper,
                f"the join column {column} is not on {current_table.fullname!r}",
            )
        if steps:
            steps[-1][2] = column
        else:
            start = column

    for name in term.path:
        prop = current_mapper.relationships.get(name)
        if prop is None:
            raise error(
                mapper,
                f"{current_mapper.class_.__name__} has no relationship {name!r}",
            )
        target = prop.mapper
        if target.inherits is not None:
            raise error(
                mapper,
                f"{target.class_.__name__} inherits from another class; use from_sqla",
            )
        target_table = typing.cast(sqlalchemy.Table, target.local_table)
        if prop.target is not target_table or (
            prop.secondary is not None
            and not isinstance(prop.secondary, sqlalchemy.Table)
        ):
            raise error(
                mapper,
                f"{name!r} targets an alias or a selectable, not a table; "
                "use from_sqla",
            )
        if prop.secondary is None:
            pairs = prop.local_remote_pairs or []
            if len(pairs) != 1 or not policy._is_column_equality(
                prop.primaryjoin, pairs[0][0], pairs[0][1]
            ):
                raise error(mapper, f"{name!r} must join on a single column equality")
            local, remote = pairs[0]
            if remote.table is not target_table:
                raise error(
                    mapper,
                    f"{name!r} must join on a column of {target_table.fullname!r}",
                )
            leave(local)
            steps.append([target_table, remote, None])
        else:
            secondary = prop.secondary
            # Whoever can write links decides who reaches the rows.
            if not secondary.metadata.info.get("rls_policies", {}).get(
                secondary.fullname
            ):
                raise error(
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
                raise error(
                    mapper,
                    f"{name!r} must join each side to its association table "
                    "on a single column equality",
                )
            leave(pairs[0][0])
            steps.append([secondary, pairs[0][1], secondary_pairs[0][1]])
            steps.append([target_table, secondary_pairs[0][0], None])
        current_mapper, current_table = target, target_table
    steps[-1][2] = end(current_mapper, current_table)
    assert start is not None
    read = [step[0] for step in steps]
    if table in read:
        raise error(
            mapper,
            "the path reads the policy's own table, which Postgres rejects "
            "as infinite recursion; use from_sqla",
        )
    repeated = sorted({t.fullname for t in read if read.count(t) > 1})
    if repeated:
        raise error(mapper, f"the path reads {repeated} more than once; use from_sqla")
    return _Chain(start, tuple(_Step(*step) for step in steps))


# --- Proofs ----------------------------------------------------------------


def _unproven_reason(
    table: sqlalchemy.Table, goal: _Goal, metadata: sqlalchemy.MetaData
) -> str | None:
    """Why ``table`` is not proven for ``goal``, the rest of a path (see
    the module docstring), or None if it is."""
    declared = _declared(table, metadata)
    if declared is None:
        return "has no declared policies"
    mapper, policies = declared
    proven = False
    for p in policies:
        if isinstance(p, policy.ExternalPolicy):
            return "has an ExternalPolicy"
        if not _reads_rows(p):
            continue
        if p.policy_type is policy.PolicyType.restrictive:
            return "has a restrictive SELECT policy"
        if proven or mapper is None or not _applies_to_everyone(p.roles):
            continue
        goals = _policy_goals(p, mapper)
        proven = goals is not None and any(g.same_as(goal) for g in goals)
    if proven:
        return None
    return (
        "has no permissive from_column or delegated_access SELECT policy for "
        "every role following the rest of the path"
        + (" to the same context value" if goal.condition_arg is not None else "")
    )


def _ineligible_reason(
    table: sqlalchemy.Table,
    goal: _Goal,
    allow_bypass_rls: bool,
    metadata: sqlalchemy.MetaData,
) -> str | None:
    """Why the session seeing a row of ``table`` does not mean exactly that
    the rest of the path, ``goal``, holds for it (and the table's
    restrictive policies), or None if it does.

    It does when every permissive ``SELECT`` policy of the table, for
    whichever roles, grants just ``goal``: the row is then visible exactly
    when the rest of the path holds and the restrictive policies allow it,
    which is what reading the whole rest of the path under its policies
    checks.  Their bypass clauses grant more, which is only the same when
    the policy being written has one too.
    """
    declared = _declared(table, metadata)
    if declared is None or declared[0] is None:
        return "has no declared policies"
    if not _rls_forced(table):
        return "does not force RLS, so its owner bypasses its policies"
    if _gets_link_policies(table, metadata):
        return "gets the policies of link_policies=True"
    declared_mapper, policies = declared
    assert declared_mapper is not None
    found = False
    for p in policies:
        if isinstance(p, policy.ExternalPolicy):
            return "has an ExternalPolicy"
        if not _reads_rows(p) or p.policy_type is policy.PolicyType.restrictive:
            continue
        goals = _policy_goals(p, declared_mapper)
        if goals is None or not all(g.same_as(goal) for g in goals):
            return "has another permissive SELECT policy"
        if p.allow_bypass_rls and not allow_bypass_rls:
            return "allows bypass_rls, and the policy does not"
        found = True
    return None if found else "has no permissive SELECT policy"


# --- Plans -----------------------------------------------------------------


class _Kind(enum.Enum):
    # The row's own column compared with the context value.
    compare = "compare"
    # EXISTS over the view of the path.
    view = "view"
    # EXISTS over the tables of the chain, joined to the row; the last one
    # (a table that grants exactly the rest of the path, or the table a
    # delegation term delegates to) is read under its own policies.
    exists = "exists"
    # EXISTS over the tables of the chain, with the end compared with the
    # context value.
    inline = "inline"
    # A one-relationship delegation: EXISTS over the related table, joined
    # on the relationship's own join condition.
    relationship = "relationship"


@dataclasses.dataclass(frozen=True)
class _Plan:
    """How one term is written: ``chain`` holds the tables it reads itself
    (those left out are not in it)."""

    term: _Term
    kind: _Kind
    chain: _Chain | None = None
    view: PathView | None = None
    # The tables read under their own policies that are not proven, and why.
    unproven: dict[str, str] = dataclasses.field(default_factory=dict)
    # The steps the inline subquery reads that this plan does not read
    # itself, in the path's order.
    unread: tuple[_Step, ...] = ()
    # A one-step EXISTS that ends at the term's column also compares it with
    # the value. The end table's policies already grant only those rows, so
    # this changes no result, but it lets Postgres estimate the rows from the
    # column (and use its index) instead of from the policies' ``OR``.
    compares_end: bool = False

    @property
    def read_under_policies(self) -> frozenset[str]:
        """The tables the policy reads under their own policies."""
        if self.kind in (_Kind.compare, _Kind.view) or self.chain is None:
            return frozenset()
        return frozenset(step.table.fullname for step in self.chain.steps)


def _left_out(
    raw: _Chain, unproven: dict[int, str], value_type: typing.Any
) -> set[int]:
    """The proven steps of ``raw`` entered and left by their primary key,
    whose row a foreign key from the neighbouring kept column guarantees,
    so that the neighbours can be compared directly.

    Comparing the neighbours directly is only the same as comparing each
    with the key if they compare values the way the key does, so the
    neighbouring columns (or, after the last step, the context value) must
    have the key's type and collation. The foreign key compares with the
    key's equality: a ``citext`` column referencing a ``citext`` key matches
    it case-insensitively, while the key compared with a ``VARCHAR`` context
    value matches case-sensitively."""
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
                raw.start if position == 0 else raw.steps[kept[position - 1]].out_col
            )
            assert previous is not None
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


def _view(
    chain: _Chain, rest: tuple[_Step, ...], value: elements.ColumnElement
) -> PathView:
    # The key is projected as stored: a type's column_expression (e.g. a
    # TypeDecorator that lowercases it) would change which rows match.
    key = sqlalchemy.type_coerce(chain.steps[0].in_col, sqltypes.NullType())
    check = PrivilegeCheck.in_schema(chain.steps[0].table.schema)
    last = chain.steps[-1].out_col
    assert last is not None
    query = (
        sqlalchemy.select(key.label("path_key"))
        .select_from(_join(chain))
        .where(
            last == value,
            *(check.call(table, columns) for table, columns in _read_columns(rest)),
        )
    )
    definition = str(
        query.compile(
            dialect=policy._POSTGRES_DIALECT,
            compile_kwargs={"literal_binds": True},
        )
    )
    schemaname = chain.steps[0].table.schema
    digest = hashlib.sha256(json.dumps([schemaname, definition]).encode()).hexdigest()[
        :12
    ]
    prefix = f"{VIEW_PREFIX}{chain.steps[0].table.name}".lower()
    keep = policy._MAX_IDENTIFIER_BYTES - len(digest) - 1
    prefix = prefix.encode()[:keep].decode(errors="ignore")
    return PathView(f"{prefix}_{digest}", schemaname, definition)


def _join(chain: _Chain) -> sql.FromClause:
    from_: sql.FromClause = chain.steps[0].table
    for before, step in zip(chain.steps, chain.steps[1:]):
        from_ = from_.join(
            step.table, typing.cast(sqlalchemy.Column, before.out_col) == step.in_col
        )
    return from_


def _plan(
    mapper: orm.Mapper,
    term: _Term,
    goal: _Goal | None,
    strategy: Strategy,
    allow_bypass_rls: bool,
) -> _Plan:
    """Choose how to write ``term``: the cheapest of a comparison, the view,
    an ``EXISTS`` that stops at the first table granting exactly the rest of
    the path, and the inline subquery that applies."""
    if goal is None:
        return _Plan(term, _Kind.relationship)
    raw = goal.chain
    delegated = goal.condition_arg is None
    if not raw.steps:
        return _Plan(term, _Kind.compare, raw)
    if strategy is Strategy.inline:
        return _Plan(term, _Kind.exists if delegated else _Kind.inline, raw)
    metadata = typing.cast(sqlalchemy.Table, mapper.local_table).metadata
    last = len(raw.steps) - 1
    unproven: dict[int, str] = {}
    for i, step in enumerate(raw.steps):
        if delegated and i == last:
            # Reading it under its policies is what the term means.
            unproven[i] = "is the table the policy delegates to"
            continue
        reason = _unproven_reason(step.table, goal.rest(i), metadata)
        if reason is not None:
            unproven[i] = reason
    value_type = goal.condition_arg.type if goal.condition_arg is not None else None
    left_out = _left_out(raw, unproven, value_type)
    kept = [i for i in range(len(raw.steps)) if i not in left_out]

    if not kept:
        return _Plan(term, _Kind.compare, _Chain(raw.start, ()), unread=raw.steps)

    chain = _Chain(raw.start, tuple(raw.steps[i] for i in kept))
    if not delegated and not any(i in unproven for i in kept):
        assert goal.condition_arg is not None
        view = _view(chain, raw.steps[kept[0] :], _value(goal.condition_arg))
        return _Plan(term, _Kind.view, chain, view, unread=raw.steps)

    # Stop at the first kept table that grants exactly the rest of the path:
    # reading it under its policies checks the rest of the path.
    for position, index in enumerate(kept):
        if delegated and index == last:
            break
        if (
            _ineligible_reason(
                raw.steps[index].table, goal.rest(index), allow_bypass_rls, metadata
            )
            is None
        ):
            return _exists_plan(term, raw, kept, position, unproven, left_out)
    if delegated:
        return _exists_plan(term, raw, kept, len(kept) - 1, unproven, left_out)
    return _Plan(
        term,
        _Kind.inline,
        chain,
        unproven={
            raw.steps[i].table.fullname: unproven[i] for i in kept if i in unproven
        },
        unread=tuple(raw.steps[i] for i in sorted(left_out)),
    )


def _exists_plan(
    term: _Term,
    raw: _Chain,
    kept: list[int],
    position: int,
    unproven: dict[int, str],
    left_out: set[int],
) -> _Plan:
    """An ``EXISTS`` over the kept tables up to ``kept[position]``, which is
    read under its own policies in place of the rest of the path."""
    read = kept[: position + 1]
    end = kept[position]
    # The tables before the end are read under their policies too.
    reasons = {
        raw.steps[i].table.fullname: unproven[i] for i in read[:-1] if i in unproven
    }
    at_end = end == len(raw.steps) - 1
    delegated_end = term.delegated and at_end
    unread = tuple(
        step
        for i, step in enumerate(raw.steps)
        if i in left_out or (i > end) or (i == end and not delegated_end)
    )
    return _Plan(
        term,
        _Kind.exists,
        _Chain(raw.start, tuple(raw.steps[i] for i in read)),
        unproven=reasons,
        unread=unread,
        compares_end=at_end and not term.delegated,
    )


def _expression(
    plan: _Plan, mapper: orm.Mapper, check: PrivilegeCheck
) -> elements.ColumnElement:
    """The SQL of a plan, after the privilege checks of the tables it does
    not read itself, in the path's order, as Postgres checks those of the
    inline subquery's tables."""
    if plan.kind is _Kind.relationship:
        clause = policy._RelationshipClause(relationship=plan.term.path[0])
        return clause._clause(mapper)[0]()
    assert plan.chain is not None
    start = policy._policy_table_column(plan.chain.start)
    steps = plan.chain.steps
    condition_arg = plan.term.condition_arg
    expression: elements.ColumnElement
    if plan.kind is _Kind.compare:
        assert condition_arg is not None
        expression = start == _value(condition_arg)
    elif plan.kind is _Kind.view:
        assert plan.view is not None
        view = sql.table(
            plan.view.name, sql.column("path_key"), schema=plan.view.schemaname
        )
        expression = (
            sqlalchemy.select(sql.literal_column("1"))
            .select_from(view)
            .where(view.c.path_key == start)
            .exists()
        )
    elif plan.kind is _Kind.exists:
        conditions = [steps[0].in_col == start]
        if plan.compares_end:
            assert condition_arg is not None
            conditions.append(
                typing.cast(sqlalchemy.Column, steps[-1].out_col)
                == _value(condition_arg)
            )
        expression = (
            sqlalchemy.select(sql.literal_column("1"))
            .select_from(_join(plan.chain))
            .where(*conditions)
            .exists()
        )
    else:
        assert condition_arg is not None
        expression = (
            sqlalchemy.select(sql.literal_column("1"))
            .select_from(_join(plan.chain))
            .where(
                steps[0].in_col == start,
                typing.cast(sqlalchemy.Column, steps[-1].out_col)
                == _value(condition_arg),
            )
            .exists()
        )
    checks = [
        check.call(table, columns) for table, columns in _read_columns(plan.unread)
    ]
    if not checks:
        return expression
    return sqlalchemy.and_(*checks, expression)


# --- Declarations ----------------------------------------------------------


class _PathPolicy(policy.DeferredPolicy):
    """What ``ColumnPolicy`` and ``DelegatedPolicy`` share: they are turned
    into terms, and each term is planned and written by the same engine."""

    path: tuple[str, ...] = ()
    strategy: Strategy = Strategy.auto

    def _error(self, mapper: orm.Mapper, message: str) -> ValueError:
        return ValueError(
            f"Cannot build an RLS policy {self.label} of "
            f"{mapper.class_.__name__}: {message}"
        )

    def _terms(
        self, mapper: orm.Mapper, memo: _Memo, allow_bypass_rls: bool = True
    ) -> list[_Term]:
        raise NotImplementedError

    def _default_name(self, mapper: orm.Mapper) -> list[str]:
        raise NotImplementedError

    def _validate(self, mapper: orm.Mapper) -> None:
        """Raise ``ValueError`` for declarations that cannot be resolved."""

    def _plans(self, mapper: orm.Mapper) -> list[_Plan]:
        self._validate(mapper)
        terms = _policy_terms(self, mapper)
        assert terms is not None
        plans = []
        for term in terms:
            goal = (
                None
                if term.delegated and len(term.path) == 1
                else _Goal(_chain(mapper, term, self._error), term.condition_arg)
            )
            plans.append(
                _plan(mapper, term, goal, self.strategy, self.allow_bypass_rls)
            )
        return plans

    def resolve_with_views(
        self, mapper: orm.Mapper
    ) -> tuple[policy.Policy, tuple[PathView | PrivilegeCheck, ...]]:
        plans = self._plans(mapper)
        check = PrivilegeCheck.in_schema(
            typing.cast(sqlalchemy.Table, mapper.local_table).schema
        )
        unproven = {
            table: reason for plan in plans for table, reason in plan.unproven.items()
        }
        if unproven:
            details = "; ".join(
                f"{table!r} {reason}" for table, reason in unproven.items()
            )
            warnings.warn(
                f"RLS policy {self.label} of {mapper.class_.__name__} reads "
                f"tables under their own policies, since they are not proven: "
                f"{details}. See rls.paths.",
                PathPolicyWarning,
                stacklevel=2,
            )
        name = self.base_name or "_".join(
            [self.policy_type.value, *self._default_name(mapper), self.cmd.value]
        )
        resolved = policy.Policy.from_sqla(
            expr=lambda: sqlalchemy.or_(
                *(_expression(plan, mapper, check) for plan in plans)
            ),
            condition_args=[],
            cmd=self.cmd,
            name=name,
            allow_bypass_rls=self.allow_bypass_rls,
            policy_type=self.policy_type,
            roles=self.roles,
        )
        comparator_names = tuple(
            dict.fromkeys(
                plan.term.condition_arg.comparator_name
                for plan in plans
                if plan.term.condition_arg is not None
            )
        )
        resolved = resolved.model_copy(update={"comparator_names": comparator_names})
        needed: dict[str, PathView | PrivilegeCheck] = {}
        for plan in plans:
            if plan.unread:
                needed[check.qualified_name] = check
            if plan.view is not None:
                view_check = PrivilegeCheck.in_schema(plan.view.schemaname)
                needed[view_check.qualified_name] = view_check
                needed[plan.view.qualified_name] = plan.view
        return resolved, tuple(needed.values())

    def resolve(self, mapper: orm.Mapper) -> policy.Policy:
        return self.resolve_with_views(mapper)[0]

    def referenced_tables(self, mapper: orm.Mapper) -> frozenset[str]:
        # A view only reads tables under their policies if its owner does
        # not bypass them, and then Postgres rejects a cycle when the tables
        # are queried, so only the tables read directly count.
        tables: set[str] = set()
        for plan in self._plans(mapper):
            if plan.kind is _Kind.relationship:
                clause = policy._RelationshipClause(relationship=plan.term.path[0])
                tables |= clause.referenced_tables(mapper)
            else:
                tables |= plan.read_under_policies
        return frozenset(tables)


class ColumnPolicy(_PathPolicy):
    """A policy declared with ``Policy.from_column`` (or
    ``Policy.from_primary_key``, whose ``column`` is None: the primary key
    of the model, known once it is mapped)."""

    column: str | None
    condition_arg: policy.ConditionArg

    @property
    def label(self) -> str:
        if self.column is None:
            return "for the primary key"
        return f"for column {[*self.path, self.column]!r}"

    def _column(self, mapper: orm.Mapper) -> str:
        if self.column is not None:
            return self.column
        table = typing.cast(sqlalchemy.Table, mapper.local_table)
        keys = list(table.primary_key.columns)
        if len(keys) != 1:
            raise self._error(
                mapper,
                f"{table.fullname!r} has no single-column primary key; name "
                "the column with from_column",
            )
        return keys[0].name

    def _terms(
        self, mapper: orm.Mapper, memo: _Memo, allow_bypass_rls: bool = True
    ) -> list[_Term]:
        return [_Term(self.path, self._column(mapper), self.condition_arg)]

    def _default_name(self, mapper: orm.Mapper) -> list[str]:
        return [*self.path, self._column(mapper), self.condition_arg.comparator_name]


class DelegatedPolicy(_PathPolicy):
    """A policy declared with ``Policy.delegated_access``."""

    via: _PathPolicy | None = None
    link_policies: bool = False

    @property
    def label(self) -> str:
        return f"delegating to {list(self.path)!r}"

    @property
    def comparator_names(self) -> tuple[str, ...]:
        return self.via.comparator_names if self.via is not None else ()

    def _default_name(self, mapper: orm.Mapper) -> list[str]:
        if self.via is None:
            return [*self.path]
        return [
            *self.path,
            "via",
            *self.via._default_name(self._end_mapper(mapper)),
        ]

    def _plans(self, mapper: orm.Mapper) -> list[_Plan]:
        # Full delegation is expanded only when that pays: if a term would
        # read a table that is not proven under its policies, one EXISTS
        # over the path, reading the related table under its own policies,
        # grows linearly instead.  Inline writes that EXISTS too, which is
        # what the policy means.
        if self.via is not None:
            return super()._plans(mapper)
        opaque = _Term(self.path)
        if self.strategy is Strategy.auto:
            plans = super()._plans(mapper)
            expanded = not (
                len(plans) == 1
                and plans[0].term.delegated
                and plans[0].term.path == self.path
            )
            if not expanded or not any(plan.unproven for plan in plans):
                return plans
        else:
            self._validate(mapper)
        goal = (
            None
            if len(self.path) == 1
            else _Goal(_chain(mapper, opaque, self._error), None)
        )
        return [_plan(mapper, opaque, goal, self.strategy, self.allow_bypass_rls)]

    def _end_mapper(self, mapper: orm.Mapper) -> orm.Mapper:
        current = mapper
        for name in self.path:
            prop = current.relationships.get(name)
            if prop is None:
                raise self._error(
                    mapper,
                    f"{current.class_.__name__} has no relationship {name!r} "
                    f"(relationships: {sorted(current.relationships.keys())})",
                )
            current = prop.mapper
        return current

    def _validate(self, mapper: orm.Mapper) -> None:
        if self.via is not None:
            return
        if len(self.path) == 1:
            policy._RelationshipClause(relationship=self.path[0]).check(mapper)
            return
        end = typing.cast(sqlalchemy.Table, self._end_mapper(mapper).local_table)
        metadata = typing.cast(sqlalchemy.Table, mapper.local_table).metadata
        if not metadata.info.get(policy._POLICIES_KEY, {}).get(end.fullname):
            raise self._error(
                mapper,
                f"{end.fullname!r} has no RLS policies, so every row the path "
                "leads to would be accessible. Declare __rls_policies__ on it.",
            )

    def _terms(
        self, mapper: orm.Mapper, memo: _Memo, allow_bypass_rls: bool = True
    ) -> list[_Term]:
        end_mapper = self._end_mapper(mapper)
        end_table = typing.cast(sqlalchemy.Table, end_mapper.local_table)
        declared = _declared(
            end_table, typing.cast(sqlalchemy.Table, mapper.local_table).metadata
        )
        if self.via is not None:
            if declared is None or not any(p is self.via for p in declared[1]):
                raise self._error(
                    mapper,
                    f"via= must be one of the policies declared on "
                    f"{end_mapper.class_.__name__}",
                )
            via = self.via
            if via.policy_type is not policy.PolicyType.permissive or not _reads_rows(
                via
            ):
                raise self._error(
                    mapper, "via= must be a permissive SELECT or ALL policy"
                )
            if not _applies_to_everyone(via.roles) and (
                self.roles is None or not set(self.roles) <= set(via.roles or ())
            ):
                raise self._error(
                    mapper,
                    "via= applies to fewer roles than this policy; give it the "
                    "same roles or fewer",
                )
            via_mapper = declared[0] if declared[0] is not None else end_mapper
            try:
                sub = _policy_terms(via, via_mapper, memo, allow_bypass_rls)
            except _Cycle:
                raise self._error(
                    mapper, "its via= policies delegate to each other in a cycle"
                ) from None
            assert sub is not None
            return [term.prefixed(self.path) for term in sub]

        # Full delegation: the row is visible when the related row is, which
        # is when one of the related table's permissive SELECT policies
        # grants it.  If they are all paths, each becomes a path from here,
        # read with the related table's restrictive policies like the rest
        # of the path; otherwise one EXISTS reads the related table.
        opaque = [_Term(self.path)]
        if (
            declared is None
            or not _rls_forced(end_table)
            or _gets_link_policies(end_table, end_table.metadata)
        ):
            return opaque
        end_declared_mapper, policies = declared
        if end_declared_mapper is None:
            return opaque
        terms: list[_Term] = []
        for p in policies:
            if isinstance(p, policy.ExternalPolicy):
                return opaque
            if not _reads_rows(p) or p.policy_type is not policy.PolicyType.permissive:
                continue
            if not isinstance(p, _PathPolicy):
                return opaque
            if p.allow_bypass_rls and not allow_bypass_rls:
                return opaque
            try:
                sub = _policy_terms(p, end_declared_mapper, memo, allow_bypass_rls)
            except ValueError, _Cycle:
                return opaque
            assert sub is not None
            terms.extend(term.prefixed(self.path) for term in sub)
            if len(terms) > _MAX_TERMS:
                return opaque
        if not terms:
            return opaque
        try:
            for term in terms:
                _chain(mapper, term, self._error)
        except ValueError:
            return opaque
        return terms

    def link_table_policies(
        self, mapper: orm.Mapper
    ) -> tuple[str, list[policy.Policy], frozenset[str], policy.RowVisibleFunction]:
        if len(self.path) != 1:
            raise self._error(
                mapper,
                "link_policies is only supported for a single many-to-many "
                "relationship",
            )
        return policy._RelationshipClause(
            relationship=self.path[0],
            allow_bypass_rls=self.allow_bypass_rls,
            roles=self.roles,
        ).link_table_policies(mapper)
