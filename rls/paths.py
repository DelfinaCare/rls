"""Policies that follow a path of relationships, written by one engine.

Three declarations say what a policy means:

- ``Policy.from_column(*relationships, column, condition_arg=...)``: a row
  is accessible when the relationships lead from it to a row whose
  ``column`` equals a context value (an **identity** path).  Without
  relationships it compares a column of the row itself.
- ``Policy.from_row(*relationships, where=..., condition_args=...)``: a row is
  accessible when the relationships lead from it to a row for which
  ``where`` holds (a **row** path).
- ``Policy.delegated_access(*relationships, via=None)``: a row is
  accessible when the relationships lead from it to a row the session can
  see (a **delegation** path).  With ``via``, one of that model's own
  ``from_column`` or ``delegated_access`` policies, only that policy's path
  counts: the paths are joined into one.

``with_check`` gives any of them a different ``WITH CHECK`` expression:
the paths of other declarations, planned the same way, all of which must
hold on the new row.  Only what Postgres evaluates counts: a table that a
path reads applies its policies' ``USING``, never their ``WITH CHECK``, so
proofs, delegation and ``via=`` ignore checks; and a session-only policy
of the policy's own table counts by the expression being written, its
``USING`` for a ``USING`` and its ``WITH CHECK`` for a ``WITH CHECK``
(see ``_writer``).

``Step`` adds a condition on a position of any of their paths.  Each
condition is split at its top-level ``AND`` into conjuncts: those that read
no column depend only on the session and are written outside the path,
those on the policy's own row are written on the row, and the others are
written where their table is read.  A row path whose last row has a
conjunct ``column == arg`` (``arg`` one of the ``condition_args``) is the identity path to that column.

Each is reduced to **terms**: identity or delegation paths from the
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
    terms, with conditions that the path's conditions imply, and it has no
    restrictive ``SELECT`` or ``ALL`` policy and no ``ExternalPolicy``.  Every row of it on a path to the context value (or
    to a visible row) is then visible to every session.

    The table **grants exactly the rest of the path** when every permissive
    ``SELECT`` or ``ALL`` policy of it, for whichever roles, has the rest of
    the path as its only term (and no bypass clause the policy being
    written lacks), or is a session-only ``from_row`` policy that the
    table being written shares (see ``_Writer``), and it has no
    ``ExternalPolicy``.  Restrictive policies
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

A path may read a table more than once, or the policy's own table (a
**peer** path).  Each occurrence that could be confused with another, or
with the row being checked, is aliased (see ``_reads``).  Postgres rejects
a policy that reads its own table under its policies as infinite
recursion, so a plan that would is rejected (see
``_PathPolicy._checked_plans``): the policy's own table can only be read
through a view, left out, or not reached.

The tables a policy no longer reads itself are not checked for the
privileges of the role running the statement, so the policy (and the view)
calls a function that raises the error the inline subquery would (see
``PrivilegeCheck``).
"""

import contextvars
import dataclasses
import datetime
import decimal
import enum
import hashlib
import itertools
import json
import re
import typing
import uuid
import warnings

import sqlalchemy
from sqlalchemy import orm
from sqlalchemy import sql
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import elements
from sqlalchemy.sql import operators
from sqlalchemy.sql import sqltypes
from sqlalchemy.sql import util as sql_util
from sqlalchemy.sql import visitors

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
    # own policies rather than compared with a context value, and of a term
    # that ends with conditions on its last row.
    out_col: sqlalchemy.Column | None
    # The conditions on the row, which read its columns.
    conjuncts: tuple[_Conjunct, ...] = ()


@dataclasses.dataclass(frozen=True, eq=False)
class _Chain:
    """``start`` equals ``steps[0].in_col``, each step's ``out_col`` equals
    the next one's ``in_col``, and the last ``out_col`` (or ``start``,
    without steps) equals the context value.  ``start`` is None for a term
    on the conditions of a row alone, without a path.

    ``same_as`` compares the joins, not the steps' conditions."""

    start: sqlalchemy.Column | None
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
    policy._resolve_policies(metadata)
    views: dict[str, PathView] = {}
    for by_name in metadata.info.get(policy.PATH_VIEWS_KEY, {}).values():
        views.update(
            (name, item) for name, item in by_name.items() if isinstance(item, PathView)
        )
    return list(views.values())


def path_privilege_checks(metadata: sqlalchemy.MetaData) -> list[PrivilegeCheck]:
    """The privilege check functions that the path policies registered on
    ``metadata``, and their views, call."""
    policy._resolve_policies(metadata)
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
        names = [c.name for c in (step.in_col, step.out_col) if c is not None]
        names += [name for conjunct in step.conjuncts for name in conjunct.columns]
        for name in names:
            if name not in columns:
                columns.append(name)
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
        condition_arg.comparator_name, condition_arg.type, condition_arg.subquery
    )


# --- Conditions ------------------------------------------------------------
#
# A ``where`` (of a ``Step`` or ``from_row``) is compiled against the table
# of the row it is on, and split into conjuncts at its top-level ``AND``.  A
# conjunct that reads no column depends only on the session: it is written
# outside the plan (``<conjunct> AND <plan>``), so views stay shared.  The
# others are written where their table is read, or on the policy's own row.

# What a ``where`` may contain (see ``_Where``): anything else raises, and
# the policy can be written with ``from_sqla``.
#
# SQL functions a where may call, by name (as ``func.<name>``): built in,
# reading only their arguments (and, for the current date and time, the
# transaction), and never raising on a row's values.
_FUNCTIONS = frozenset(
    {
        "btrim",
        "char_length",
        "coalesce",
        "concat",
        "current_date",
        "current_time",
        "current_timestamp",
        "length",
        "localtime",
        "localtimestamp",
        "lower",
        "ltrim",
        "now",
        "rtrim",
        "trim",
        "upper",
    }
)
# The classes ``func.<name>`` builds for them: SQLAlchemy's own, so that a
# GenericFunction registered under one of these names is rejected.
_FUNCTION_CLASSES = frozenset(
    {
        sql.functions.Function,
        sql.functions.char_length,
        sql.functions.coalesce,
        sql.functions.concat,
        sql.functions.current_date,
        sql.functions.current_time,
        sql.functions.current_timestamp,
        sql.functions.localtime,
        sql.functions.localtimestamp,
        sql.functions.now,
    }
)
_COMPARISONS = frozenset(
    {
        operators.eq,
        operators.ne,
        operators.lt,
        operators.le,
        operators.gt,
        operators.ge,
    }
)
_NULL_TESTS = frozenset({operators.is_, operators.is_not})
_DISTINCT_TESTS = frozenset(
    {operators.is_distinct_from, operators.is_not_distinct_from}
)
_SET_TESTS = frozenset({operators.in_op, operators.not_in_op})
# Operators whose right side is a LIKE pattern.  Postgres raises when
# matching reaches a pattern's trailing escape character, which depends on
# the value matched ('admin' LIKE 'x\\' is false, 'xx' LIKE 'x\\' raises),
# so the pattern must be a literal that is checked when the policy is
# built.  Regular expressions are left out: Postgres raises on an invalid
# one for every value but NULL, and its syntax cannot be checked here.
_PATTERN_TESTS = frozenset(
    {
        operators.like_op,
        operators.not_like_op,
        operators.ilike_op,
        operators.not_ilike_op,
        operators.startswith_op,
        operators.not_startswith_op,
        operators.endswith_op,
        operators.not_endswith_op,
        operators.contains_op,
        operators.not_contains_op,
        operators.icontains_op,
        operators.not_icontains_op,
        operators.istartswith_op,
        operators.not_istartswith_op,
        operators.iendswith_op,
        operators.not_iendswith_op,
    }
)
_RANGE_TESTS = frozenset({operators.between_op, operators.not_between_op})
# Functions that always return text, which may be concatenated.
_TEXT_FUNCTIONS = frozenset(
    {"btrim", "concat", "lower", "ltrim", "rtrim", "trim", "upper"}
)
# What the other functions return, as kinds (see ``_Where.kind``).
_FUNCTION_KINDS = {
    "char_length": "integer",
    "current_date": "date",
    "current_time": "timetz",
    "current_timestamp": "timestamptz",
    "length": "integer",
    "localtime": "time",
    "localtimestamp": "timestamp",
    "now": "timestamptz",
    **dict.fromkeys(_TEXT_FUNCTIONS, "text"),
}
# How many arguments each function's built-ins take (at least, at most):
# with others, it would be an overload that could do anything.
_ARITIES: dict[str, tuple[int, int | None]] = {
    **dict.fromkeys(
        (
            "current_date",
            "current_time",
            "current_timestamp",
            "localtime",
            "localtimestamp",
            "now",
        ),
        (0, 0),
    ),
    **dict.fromkeys(("char_length", "length", "lower", "upper"), (1, 1)),
    **dict.fromkeys(("btrim", "ltrim", "rtrim", "trim"), (1, 2)),
    **dict.fromkeys(("coalesce", "concat"), (1, None)),
}
# Text functions that Postgres also has for bytea (btrim(bytea, bytea)
# returns bytea): their arguments must be text.
_TEXT_ARGUMENT_FUNCTIONS = _TEXT_FUNCTIONS - {"concat"}
# Functions whose arguments Postgres converts to one type.
_UNIFYING_FUNCTIONS = frozenset({"coalesce"})
# Kinds that may be converted to one type, or compared, without a
# conversion that fails for some values: an integer converts to numeric or
# float without failing.  Numeric to float overflows, as do a date or a
# timestamp to a timestamp with time zone near the end of their ranges.
_UNIFIABLE_KINDS = (
    frozenset({"integer", "numeric"}),
    frozenset({"integer", "float"}),
)
# Kinds that Postgres compares with each other: without converting them
# (dates and timestamps, the integer types), or by a conversion that never
# fails.
_COMPARABLE_KINDS = (
    *_UNIFIABLE_KINDS,
    frozenset({"date", "timestamp", "timestamptz"}),
    frozenset({"time", "timetz"}),
)
_POSTGRES = postgresql.dialect()
_ARRAY_OF = "array of "
_QUOTED = re.compile(r"'(?:[^']|'')*'")
_INTEGER = re.compile(r"-?\d+")
_NUMBER = re.compile(r"-?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?")
# The types a LIKE pattern may be of, which render a string unchanged.
_PLAIN_STRING_TYPES = frozenset(
    {
        sqltypes.NullType,
        sqltypes.String,
        sqltypes.Text,
        sqltypes.Unicode,
        sqltypes.UnicodeText,
        sqltypes.VARCHAR,
        sqltypes.CHAR,
        sqltypes.NVARCHAR,
        sqltypes.NCHAR,
        sqltypes.TEXT,
    }
)
_LITERAL_TYPES = (
    str,
    int,
    float,
    decimal.Decimal,
    datetime.date,
    datetime.time,
    datetime.timedelta,
    uuid.UUID,
    enum.Enum,
)


@dataclasses.dataclass(frozen=True, eq=False)
class _Conjunct:
    """One condition of a ``where``, joined to the others with ``AND``.

    ``expr`` reads the columns of its table, which ``columns`` names (none
    for a condition on the session only); ``key`` is its SQL, by which
    conditions are compared.  ``values`` is ``(column, values)`` for
    ``column IN (constants)`` and ``column = constant``, which imply
    ``column IN`` any superset of the values; each value is kept as the SQL
    literal its bind renders, so that only values that are surely the same
    compare equal.  ``identity`` is ``(column,
    condition_arg)`` for ``column = <context value>``."""

    expr: elements.ColumnElement
    key: str
    columns: tuple[str, ...]
    values: tuple[str, frozenset[typing.Any]] | None = None
    identity: tuple[sqlalchemy.Column, policy.ConditionArg] | None = None


def _flatten_and(expr: elements.ColumnElement) -> list[elements.ColumnElement]:
    if isinstance(expr, elements.Grouping):
        inner = expr.element
        if (
            isinstance(inner, elements.BooleanClauseList)
            and inner.operator is operators.and_
        ):
            return _flatten_and(inner)
        return [expr]
    if isinstance(expr, elements.BooleanClauseList) and expr.operator is operators.and_:
        return [part for clause in expr.clauses for part in _flatten_and(clause)]
    return [expr]


# Bind types whose values ``_constant_values`` compares (exactly these
# classes, not subclasses).
_PLAIN_TYPES = frozenset(
    {
        sqltypes.BigInteger,
        sqltypes.Boolean,
        sqltypes.Integer,
        sqltypes.SmallInteger,
        sqltypes.String,
        sqltypes.Text,
        sqltypes.Unicode,
        sqltypes.UnicodeText,
    }
)


def _wraps_binds(element: typing.Any) -> bool:
    """Whether ``element`` has a type that wraps binds in SQL, as written
    or as adapted to Postgres (``with_variant``)."""
    type_ = getattr(element, "type", None)
    if type_ is None:
        return False
    try:
        adapted = type_.dialect_impl(policy._POSTGRES_DIALECT)
    except Exception:  # noqa: BLE001 - an unknown type is taken to wrap them
        return True
    return any(getattr(t, "_has_bind_expression", True) for t in (type_, adapted))


# While a ``where`` runs, testing the truth of an ``==`` or ``!=`` SQL
# expression or of a mapped attribute raises (other SQL expressions always
# do): ``a and b``, ``not a``, ``a == b == c`` or ``x if Model.flag else y``
# would otherwise silently keep only one condition.
_TESTING_WHERE: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "rls_testing_where", default=False
)
_binary_bool = elements.BinaryExpression.__bool__


def _guarded_bool(self: elements.BinaryExpression) -> bool:
    if _TESTING_WHERE.get():
        raise TypeError(
            "the truth of a SQL expression is not defined in a where: combine "
            "conditions with &, | and ~ (or sqlalchemy.and_, or_ and not_), "
            "not Python's and, or, not or chained comparisons"
        )
    return _binary_bool(self)


elements.BinaryExpression.__bool__ = _guarded_bool  # type: ignore[method-assign]


def _guarded_attribute_bool(self: typing.Any) -> bool:
    # A mapped attribute (Model.flag in a where, which gets the mapped class)
    # is otherwise always true, so "x if Model.flag else y" keeps only x.
    if _TESTING_WHERE.get():
        raise TypeError(
            f"the truth of {self} is not defined in a where: it is a column, "
            "not a row's value (write the condition in SQL, e.g. "
            "(Model.flag & x) | (~Model.flag & y))"
        )
    return True


orm.attributes.QueryableAttribute.__bool__ = _guarded_attribute_bool  # type: ignore[attr-defined]


def _constant_values(
    expr: elements.ColumnElement, table: sqlalchemy.Table
) -> tuple[str, frozenset[typing.Any]] | None:
    if not isinstance(expr, elements.BinaryExpression):
        return None
    left, right = expr.left, expr.right
    if not isinstance(left, sqlalchemy.Column) or left.table is not table:
        return None
    if not isinstance(right, elements.BindParameter):
        return None
    if right.callable is not None:
        return None
    if expr.operator is operators.in_op and right.expanding:
        values = list(right.value or ())
    elif expr.operator is operators.eq and not right.expanding:
        values = [right.value]
    else:
        return None
    # Only plain values of built-in types are compared, by the SQL literal
    # they render: Python equality equates different literals (1 and True,
    # 10**18 + 128 and 1e18), and a TypeDecorator, Enum or custom type may
    # render a value differently or wrap the bind in SQL (bind_expression).
    # Anything else proves nothing.
    if type(right.type) not in _PLAIN_TYPES or any(v is None for v in values):
        return None
    try:
        process = right.type.dialect_impl(policy._POSTGRES_DIALECT).literal_processor(
            policy._POSTGRES_DIALECT
        )
        if process is None:
            return None
        literals = frozenset(str(process(v)) for v in values)
    except (
        TypeError,
        ValueError,
        LookupError,
        NotImplementedError,
        sqlalchemy.exc.SQLAlchemyError,
    ):
        return None
    return left.name, literals


def _postgres_types(type_: typing.Any) -> list[typing.Any]:
    """A SQLAlchemy type, then what it stands for on Postgres in turn: its
    Postgres variant, a TypeDecorator's implementation, a domain's
    underlying type.  The last is the type Postgres sees."""
    types = [type_]
    for _ in range(100):
        variant = getattr(type_, "_variant_mapping", {}).get("postgresql")
        if variant is not None:
            type_ = variant
        elif isinstance(type_, sqltypes.TypeDecorator):
            # A type SQLAlchemy adapts to a native one on Postgres (Interval
            # to INTERVAL, rather than its emulation's DateTime), else the
            # decorator's implementation.
            adapted = type_.dialect_impl(_POSTGRES)
            if isinstance(adapted, sqltypes.TypeDecorator):
                adapted = type_.load_dialect_impl(_POSTGRES)
            type_ = adapted
        elif isinstance(type_, postgresql.DOMAIN):
            type_ = type_.data_type
        else:
            break
        types.append(type_)
    return types


def _type_kind(type_: typing.Any) -> str | None:
    """The kind of a SQLAlchemy type as Postgres sees it (see
    ``_Where.kind``): see ``_postgres_types``, and an array's element
    kind."""
    type_ = _postgres_types(type_)[-1]
    if isinstance(type_, sqltypes.NullType):
        return None
    if isinstance(type_, sqltypes.ARRAY):
        return f"{_ARRAY_OF}{_type_kind(type_.item_type)}"
    if isinstance(type_, sqltypes.LargeBinary):
        return "bytea"
    if isinstance(type_, sqltypes.Boolean):
        return "boolean"
    if isinstance(type_, sqltypes.Integer):
        return "integer"
    if isinstance(type_, sqltypes.Float):
        return "float"
    if isinstance(type_, sqltypes.Numeric):
        return "numeric"
    if isinstance(type_, sqltypes.Enum) and type_.native_enum:
        return f"enum {type_.name}"
    if isinstance(type_, sqltypes.String):
        return "text"
    if isinstance(type_, sqltypes.DateTime):
        return "timestamptz" if type_.timezone else "timestamp"
    if isinstance(type_, sqltypes.Date):
        return "date"
    if isinstance(type_, sqltypes.Time):
        return "timetz" if type_.timezone else "time"
    if isinstance(type_, sqltypes.Uuid):
        return "uuid"
    if isinstance(type_, (sqltypes.Interval, postgresql.INTERVAL)):
        return "interval"
    return type(type_).__name__


def _render(element: typing.Any) -> str:
    """``element`` as the policy's SQL has it."""
    return str(
        element.compile(dialect=_POSTGRES, compile_kwargs={"literal_binds": True})
    )


def _literal_kind(bind: elements.BindParameter) -> str | None:
    """The kind Postgres gives a literal, read from the SQL it renders to
    (its SQLAlchemy type decides that, not its Python value: a Numeric
    literal of "1e600" renders as a number): numbers are typed, while
    strings (dates and enum members are written as strings) and NULL take
    the other operand's type.  Anything else is a kind equal to no other."""
    try:
        text = _render(bind)
    except Exception:  # noqa: BLE001 - a literal it cannot render
        return f"a literal of {bind.type!r}"
    if text == "NULL" or _QUOTED.fullmatch(text):
        return None
    if text.lower() in ("true", "false"):
        return "boolean"
    if _INTEGER.fullmatch(text):
        # Beyond bigint, Postgres reads an integer as numeric.
        return "integer" if -(2**63) <= int(text) < 2**63 else "numeric"
    if _NUMBER.fullmatch(text):
        return "numeric"
    return f"a literal {text}"


def _common_kind(kinds: set[str]) -> str | None:
    """The kind Postgres converts ``kinds`` to (``unify`` rejects the
    conversions that fail for some values).  Kinds Postgres cannot convert
    to one type make a kind equal to no other, so that whatever compares
    with it is rejected rather than left unchecked."""
    if len(kinds) <= 1:
        return next(iter(kinds), None)
    if kinds <= {"integer", "numeric", "float"}:
        return "float" if "float" in kinds else "numeric"
    return f"a mix of {sorted(kinds)}"


@dataclasses.dataclass
class _Where:
    """Checks a ``where`` against what it may contain:

    - conditions: ``&``, ``|`` and ``~`` of conditions, a comparison
      (``==``, ``!=``, ``<``, ``<=``, ``>``, ``>=``, ``IS [NOT] DISTINCT
      FROM``) of two operands, an operand ``IS [NOT] NULL`` (``TRUE``,
      ``FALSE``), a comparison of an operand with ``ANY`` or ``ALL`` of an
      array column or condition_arg (``any_(Model.ids)``), an operand
      ``[NOT] IN`` literals or operands, an operand
      ``[NOT] BETWEEN [SYMMETRIC]`` two operands, an operand ``[NOT]
      [I]LIKE`` (``startswith``, ``endswith``, ``contains`` and their
      ``i`` forms) a literal pattern that does not end in its escape
      character, a boolean column of the table,
      ``true()`` and ``false()``, and a boolean function call
      (``coalesce(flag, false)``);
    - operands: a column of the table, one of the ``condition_args``, a
      literal of a plain Python type (``str``, ``int``, ``Decimal``,
      ``date``, an ``Enum`` member, ...) whose type does not wrap binds in
      SQL, ``NULL``, the ``||`` of text operands, and the functions in
      ``_FUNCTIONS`` of operands.

    Every piece of it is SQL whose meaning is known, which reads only the
    row and the session (a view may evaluate it without row level
    security), and none of it raises on a row's values, which a session
    could otherwise use to learn about rows it cannot see: arithmetic and
    casts, which can, are left out, a LIKE pattern must be a literal
    checked here, and only text is concatenated (Postgres raises on arrays
    of different shapes)."""

    table: sqlalchemy.Table
    args: dict[int, policy.ConditionArg]
    used: set[int]
    error: typing.Callable[[str], ValueError]

    def reject(self, element: typing.Any, what: str) -> typing.NoReturn:
        raise self.error(
            f"its where contains {what} ({element}); a where may only compare "
            f"columns of {self.table.fullname!r}, condition_args and literals (with "
            "==, !=, <, <=, >, >=, is_, is_distinct_from, any_, all_, in_, "
            "between, like, "
            "ilike, startswith, endswith, contains, || of text and "
            f"{sorted(_FUNCTIONS)}), combined with &, | and ~; write other "
            "policies with from_sqla"
        )

    def condition(self, element: typing.Any) -> None:
        if isinstance(element, elements.Grouping):
            self.condition(element.element)
        elif isinstance(element, elements.BooleanClauseList):
            if element.operator not in (operators.and_, operators.or_):
                self.reject(element, "an operator other than AND and OR")
            for clause in element.clauses:
                self.condition(clause)
        elif isinstance(element, elements.AsBoolean):
            # A boolean column, or NOT one.
            if element.operator not in (operators.is_true, operators.is_false):
                self.reject(element, "a unary operator other than NOT")
            self.condition(element.element)
        elif isinstance(element, elements.UnaryExpression):
            if element.operator is not operators.inv or element.modifier is not None:
                self.reject(element, "a unary operator other than NOT")
            self.condition(element.element)
        elif isinstance(element, (elements.True_, elements.False_)):
            pass
        elif isinstance(element, sql.functions.FunctionElement) and isinstance(
            element.type, sqltypes.Boolean
        ):
            # coalesce(flag, false)
            self.operand(element)
        elif isinstance(element, sqlalchemy.Column):
            self.column(element)
            if not isinstance(element.type, sqltypes.Boolean):
                self.reject(element, "a column that is not boolean as a condition")
        elif isinstance(element, elements.BinaryExpression):
            if element.operator in _COMPARISONS and isinstance(
                element.right, elements.CollectionAggregate
            ):
                # x = ANY (array), x <> ALL (array)
                self.operand(element.left)
                self.array(element.right)
                array: typing.Any = element.right.element
                while isinstance(array, elements.Grouping):
                    array = array.element
                item = str(_type_kind(array.type))[len(_ARRAY_OF) :]
                self.compared_kinds(
                    element,
                    self.kind(element.left),
                    None if item == "None" else item,
                )
            elif element.operator in _COMPARISONS | _DISTINCT_TESTS:
                self.operand(element.left)
                self.operand(element.right)
                self.compared(element, element.left, element.right)
            elif element.operator in _NULL_TESTS:
                self.operand(element.left)
                if not isinstance(
                    element.right, (elements.Null, elements.True_, elements.False_)
                ):
                    self.reject(element, "IS with something other than NULL")
            elif element.operator in _SET_TESTS:
                self.operand(element.left)
                self.members(element.right)
                right = element.right
                if isinstance(right, elements.Grouping) and isinstance(
                    right.element, elements.ClauseList
                ):
                    # Postgres compares members that read the row pairwise
                    # (an OR of comparisons), and converts the others (no
                    # column) to one type for = ANY, which fails, if it
                    # does, on every row alike.
                    for member in right.element.clauses:
                        self.compared(element, element.left, member)
            elif element.operator in _RANGE_TESTS:
                self.operand(element.left)
                bounds = element.right
                if (
                    not isinstance(bounds, elements.ExpressionClauseList)
                    or bounds.operator is not operators.and_
                    or len(bounds.clauses) != 2
                ):
                    self.reject(element, "BETWEEN without two bounds")
                for bound in bounds.clauses:
                    self.operand(bound)
                    self.compared(element, element.left, bound)
                self.boolean(element)
            elif element.operator in _PATTERN_TESTS:
                self.operand(element.left)
                for part in visitors.iterate(element):
                    type_ = getattr(part, "type", None)
                    if any(
                        getattr(t, "collation", None) for t in _postgres_types(type_)
                    ):
                        # A nondeterministic collation makes ILIKE (and
                        # LIKE before Postgres 18) raise on every value
                        # but NULL.
                        self.reject(
                            element,
                            f"a LIKE of {type_!r}, which has a collation",
                        )
                if self.kind(element.left) not in ("text", None):
                    # bytea LIKE decodes the pattern's escapes first, so
                    # the check of its trailing escape would not hold.
                    self.reject(
                        element, f"LIKE on {self.kind(element.left)}, which is not text"
                    )
                self.pattern(element)
                self.boolean(element)
            else:
                self.reject(
                    element,
                    f"the operator {getattr(element.operator, '__name__', element.operator)}",
                )
        else:
            self.reject(element, type(element).__name__)

    def operand(self, element: typing.Any) -> None:
        if id(element) in self.args:
            self.used.add(id(element))
        elif isinstance(element, elements.Grouping):
            self.operand(element.element)
        elif isinstance(element, sqlalchemy.Column):
            self.column(element)
        elif isinstance(element, elements.BindParameter):
            self.literals(element)
        elif isinstance(element, (elements.Null, elements.True_, elements.False_)):
            pass
        elif (
            isinstance(element, elements.BinaryExpression)
            and element.operator is operators.concat_op
        ):
            self.text(element.left)
            self.text(element.right)
        elif (
            isinstance(element, elements.ExpressionClauseList)
            and element.operator is operators.concat_op
        ):
            # a || b || c
            for part in element.clauses:
                self.text(part)
        elif isinstance(element, sql.functions.FunctionElement):
            # A schema-qualified name (func.app.lower) may be any function.
            if (
                type(element) not in _FUNCTION_CLASSES
                or getattr(element, "packagenames", None)
                or element.name.lower() not in _FUNCTIONS
            ):
                self.reject(element, f"a call to {element.name}()")
            if _render(element).startswith('"'):
                # A quoted_name compiles as a quoted identifier ("TRIM"),
                # which names some other function than the built-in.
                self.reject(element, f"a call to a quoted {element.name}()")
            name = element.name.lower()
            least, most = _ARITIES[name]
            count = len(element.clauses.clauses)
            if count < least or (most is not None and count > most):
                self.reject(element, f"{name}() with {count} arguments")
            for argument in element.clauses.clauses:
                self.operand(argument)
            arguments = list(element.clauses.clauses)
            if name in _UNIFYING_FUNCTIONS:
                self.unify(element, arguments)
            elif name in _TEXT_ARGUMENT_FUNCTIONS:
                for argument in arguments:
                    if self.kind(argument) not in ("text", None):
                        self.reject(element, f"{name}() of {self.kind(argument)}")
        else:
            self.reject(element, type(element).__name__)

    def kind(self, element: typing.Any, *, literal: bool = False) -> str | None:
        """What Postgres sees an operand as, for the conversions that can
        fail on it.  A literal is None, unless ``literal``: Postgres
        converts a literal once, when it plans the statement, so whether
        that fails does not depend on the row; but a literal's type is the
        type of the function results it flows into, which are converted
        row by row (coalesce(amount, 1e600) = score)."""
        while isinstance(element, elements.Grouping):
            element = element.element
        if id(element) in self.args:
            return _type_kind(element.type)
        if isinstance(element, elements.BindParameter):
            return _literal_kind(element) if literal else None
        if isinstance(element, elements.Null):
            return None
        if isinstance(element, (elements.True_, elements.False_)):
            return "boolean" if literal else None
        if isinstance(
            element, (elements.BinaryExpression, elements.ExpressionClauseList)
        ) and (element.operator is operators.concat_op):
            return "text"
        if isinstance(element, sql.functions.FunctionElement):
            name = element.name.lower()
            if name in _FUNCTION_KINDS:
                return _FUNCTION_KINDS[name]
            kinds = [self.kind(a, literal=True) for a in element.clauses.clauses]
            return _common_kind({k for k in kinds if k is not None})
        return _type_kind(element.type)

    def unify(self, element: typing.Any, arguments: list[typing.Any]) -> None:
        """The arguments of coalesce, which Postgres
        converts to one type: only conversions that never fail."""
        kinds = {
            kind for argument in arguments if (kind := self.kind(argument)) is not None
        }
        if len(kinds) > 1 and not any(kinds <= ok for ok in _UNIFIABLE_KINDS):
            self.reject(
                element,
                f"arguments of {sorted(kinds)}, which Postgres converts to one "
                "type, a conversion that fails for some values (a date beyond "
                "the timestamp range, a numeric beyond the float range)",
            )

    def compared(
        self, element: typing.Any, left: typing.Any, right: typing.Any
    ) -> None:
        """Two operands of a comparison: of the same kind, or of kinds that
        Postgres compares without a conversion that fails for some values
        (a numeric compared with a float is converted to float)."""
        self.compared_kinds(element, self.kind(left), self.kind(right))

    def compared_kinds(
        self, element: typing.Any, left: str | None, right: str | None
    ) -> None:
        if left is None or right is None or left == right:
            return
        if not any({left, right} <= ok for ok in _COMPARABLE_KINDS):
            self.reject(
                element,
                f"a comparison of {left} with {right}, which Postgres converts "
                "to one type, or cannot compare (a numeric compared with a "
                "float is converted to float, overflowing for some values)",
            )

    @staticmethod
    def boolean(element: elements.BinaryExpression) -> None:
        # SQLAlchemy leaves BETWEEN untyped,
        # and a policy must be a boolean expression.
        if isinstance(element.type, sqltypes.NullType):
            element.type = sqltypes.BOOLEANTYPE

    def array(self, element: elements.CollectionAggregate) -> None:
        """``ANY`` or ``ALL`` of an array column of the table or of one of
        the ``condition_args``."""
        if element.operator not in (operators.any_op, operators.all_op) or (
            element.modifier is not None
        ):
            self.reject(element, "an aggregate other than ANY and ALL")
        array: typing.Any = element.element
        while isinstance(array, elements.Grouping):
            array = array.element
        if id(array) in self.args:
            self.used.add(id(array))
        elif isinstance(array, sqlalchemy.Column):
            self.column(array)
        else:
            self.reject(
                element, "ANY or ALL of something other than a column or condition_arg"
            )
        if not (_type_kind(array.type) or "").startswith(_ARRAY_OF):
            # As Postgres sees it: an array's postgresql variant may differ.
            self.reject(element, f"ANY or ALL of {array.type!r}, which is not an array")

    def members(self, element: typing.Any) -> None:
        """The right side of ``IN``: literals, or a list of operands."""
        if isinstance(element, elements.Grouping) and isinstance(
            element.element, elements.ClauseList
        ):
            if element.element.operator is not operators.comma_op:
                self.reject(element, "IN without a list")
            for member in element.element.clauses:
                self.operand(member)
        else:
            self.literals(element)

    def text(self, element: typing.Any) -> None:
        """An operand of ``||``, which must be text: Postgres concatenates
        arrays too, and raises on arrays of different shapes."""
        self.operand(element)
        kind = self.kind(element, literal=True)
        if kind not in ("text", None):
            self.reject(element, f"|| of {kind}, which is not text")

    def pattern(self, element: elements.BinaryExpression) -> None:
        """The pattern of ``LIKE``: a string literal that does not end in
        its escape character, so that matching never raises, whatever the
        row."""
        pattern: typing.Any = element.right
        while isinstance(pattern, elements.Grouping):
            pattern = pattern.element
        if not isinstance(pattern, elements.BindParameter) or not isinstance(
            pattern.value, str
        ):
            self.reject(
                element,
                "a LIKE pattern that is not a string literal (Postgres raises "
                "on a pattern that ends in its escape character, depending on "
                "the row matched, so only a literal can be checked)",
            )
        self.literals(pattern)
        if type(pattern.type) not in _PLAIN_STRING_TYPES or getattr(
            pattern.type, "_variant_mapping", None
        ):
            # Another type may change the literal when it is rendered (a
            # TypeDecorator's process_bind_param, a literal processor), so
            # the pattern checked would not be the pattern Postgres sees.
            self.reject(
                element,
                f"a LIKE pattern of {pattern.type!r}, which may change it "
                "when it is rendered (use sqlalchemy.literal(pattern, "
                "sqlalchemy.String))",
            )
        escape = element.modifiers.get("escape")
        if escape is None:
            escape = "\\"
        if not isinstance(escape, str) or len(escape) > 1:
            self.reject(element, "an escape that is not one character")
        if not escape:
            return
        # The pattern as Postgres sees it: autoescape escapes the literal,
        # and startswith, endswith and contains add '%' around it, which
        # may be the escape character itself (escape="%").
        value = pattern.value
        if element.modifiers.get("autoescape"):
            value = (
                value.replace(escape, escape * 2)
                .replace("%", escape + "%")
                .replace("_", escape + "_")
            )
        name = element.operator.__name__
        if "startswith" in name or "contains" in name:
            value += "%"
        if "endswith" in name or "contains" in name:
            value = "%" + value
        trailing = len(value) - len(value.rstrip(escape))
        if trailing % 2:
            self.reject(
                element,
                "a LIKE pattern that ends in its escape character (with the "
                "'%' that startswith and contains add)",
            )

    def column(self, element: sqlalchemy.Column) -> None:
        if element.table is not self.table:
            raise self.error(
                f"its where reads {element.table}.{element.name}; a where may "
                f"only read columns of {self.table.fullname!r}"
            )

    def literals(self, element: typing.Any) -> None:
        """A literal, or the literals of ``IN``."""
        if not isinstance(element, elements.BindParameter):
            self.reject(element, f"{type(element).__name__} where literals go")
        if element.callable is not None:
            # Its value is only known when the statement is compiled.
            self.reject(element, "a bind parameter with a callable value")
        if _wraps_binds(element):
            # Compiling the bind (directly or through a Postgres variant)
            # wraps it in its type's bind_expression, which this check does
            # not see and could read other tables.
            self.reject(
                element, f"a literal of {element.type!r}, which wraps it in SQL"
            )
        values = list(element.value or ()) if element.expanding else [element.value]
        for value in values:
            if value is not None and not isinstance(value, _LITERAL_TYPES):
                self.reject(element, f"a literal of Python type {type(value)}")


def _compile_where(
    step: policy.Step,
    mapper: orm.Mapper,
    error: typing.Callable[[str], ValueError],
) -> list[_Conjunct]:
    """The conjuncts of ``step.where`` on the rows of ``mapper``'s table."""
    assert step.where is not None
    table = typing.cast(sqlalchemy.Table, mapper.local_table)
    values = [_value(arg) for arg in step.condition_args]
    args = {
        id(value): arg for value, arg in zip(values, step.condition_args, strict=True)
    }
    token = _TESTING_WHERE.set(True)
    try:
        result = step.where(mapper.class_, *values)
    except Exception as exc:
        raise error(f"its where raised {exc!r}") from exc
    finally:
        _TESTING_WHERE.reset(token)
    if isinstance(result, bool):
        raise error(
            "its where returned a Python bool, not an expression (combine "
            "conditions with & or sqlalchemy.and_, not 'and' or 'or')"
        )
    if hasattr(result, "__clause_element__"):
        result = result.__clause_element__()
    if not isinstance(result, elements.ColumnElement) or not (
        isinstance(result.type, sqltypes.Boolean)
        # SQLAlchemy does not type BETWEEN.
        or (
            isinstance(result, elements.BinaryExpression)
            and result.operator in _RANGE_TESTS | _PATTERN_TESTS
        )
    ):
        raise error("its where must return a SQLAlchemy boolean expression")
    used: set[int] = set()
    _Where(table, args, used, error).condition(result)
    unused = [arg.comparator_name for value, arg in args.items() if value not in used]
    if unused:
        raise error(f"its where does not use condition_args {unused}")
    conjuncts = []
    for part in _flatten_and(result):
        identity = None
        if isinstance(part, elements.BinaryExpression) and part.operator is (
            operators.eq
        ):
            for column, other in ((part.left, part.right), (part.right, part.left)):
                if (
                    isinstance(column, sqlalchemy.Column)
                    and column.table is table
                    and id(other) in args
                ):
                    identity = (table.c[column.key], args[id(other)])
                    break
        plain = typing.cast(elements.ColumnElement, sql_util._deep_deannotate(part))
        columns = tuple(
            dict.fromkeys(
                element.name
                for element in sql.visitors.iterate(plain)
                if isinstance(element, sqlalchemy.Column)
            )
        )
        key = str(
            plain.compile(
                dialect=policy._POSTGRES_DIALECT,
                compile_kwargs={"literal_binds": True},
            )
        )
        conjuncts.append(
            _Conjunct(plain, key, columns, _constant_values(plain, table), identity)
        )
    return conjuncts


def _dedupe(conjuncts: typing.Iterable[_Conjunct]) -> tuple[_Conjunct, ...]:
    return tuple({c.key: c for c in conjuncts}.values())


def _implied(
    given: typing.Sequence[_Conjunct], required: typing.Sequence[_Conjunct]
) -> bool:
    """Whether ``given`` (all true) implies every one of ``required``:
    syntactically, or by ``column IN`` a subset of the values."""

    def implies(g: _Conjunct, r: _Conjunct) -> bool:
        if g.key == r.key:
            return True
        return (
            g.values is not None
            and r.values is not None
            and g.values[0] == r.values[0]
            and g.values[1] <= r.values[1]
        )

    return all(any(implies(g, r) for g in given) for r in required)


def _same_conditions(a: typing.Sequence[_Conjunct], b: typing.Sequence[_Conjunct]):
    return {c.key for c in a} == {c.key for c in b}


def _render_on_policy_table(
    expr: elements.ColumnElement, table: sqlalchemy.Table
) -> elements.ColumnElement:
    """``expr`` with the columns of the policy's own table referring to the
    row being checked (see ``policy._policy_table_column``)."""

    def replace(element: typing.Any, **_: typing.Any) -> typing.Any:
        if isinstance(element, sqlalchemy.Column) and element.table is table:
            return policy._policy_table_column(element)
        return None

    return sql.visitors.replacement_traverse(expr, {}, replace)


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

    path: tuple[str | policy.Join, ...]
    column: str | None = None
    condition_arg: policy.ConditionArg | None = None
    # The ``Step`` conditions on each position of the path: the row itself,
    # then the row each relationship leads to.  Empty without conditions.
    filters: tuple[tuple[policy.Step, ...], ...] = ()
    # A **row** term (``from_row``) grants the row when the path leads to a
    # row for which the conditions on its last position hold.
    row: bool = False

    @property
    def delegated(self) -> bool:
        return self.condition_arg is None and not self.row

    def at(self, position: int) -> tuple[policy.Step, ...]:
        return self.filters[position] if self.filters else ()

    def prefixed(
        self,
        path: tuple[str | policy.Join, ...],
        filters: tuple[tuple[policy.Step, ...], ...] = (),
    ) -> _Term:
        """The term followed from the end of ``path``, whose conditions
        (``filters``) are kept: the last position of ``path`` is this term's
        first."""
        before = filters or tuple(() for _ in range(len(path) + 1))
        after = self.filters or tuple(() for _ in range(len(self.path) + 1))
        merged = (*before[:-1], (*before[-1], *after[0]), *after[1:])
        return _Term(
            (*path, *self.path),
            self.column,
            self.condition_arg,
            merged if any(merged) else (),
            self.row,
        )

    def condition_args(self) -> list[policy.ConditionArg]:
        return [
            arg
            for steps in self.filters
            for step in steps
            for arg in step.condition_args
        ]


@dataclasses.dataclass(frozen=True, eq=False)
class _Goal:
    """A term as columns: ``chain`` and what its end must satisfy (equal
    ``condition_arg``; with ``row``, only the conditions of its last step;
    otherwise be visible).

    ``start`` holds the conditions on the row the chain starts from, and
    ``session`` those that read no column, wherever they were declared."""

    chain: _Chain
    condition_arg: policy.ConditionArg | None
    row: bool = False
    start: tuple[_Conjunct, ...] = ()
    session: tuple[_Conjunct, ...] = ()

    @property
    def delegated(self) -> bool:
        return self.condition_arg is None and not self.row

    def same_shape(self, other: _Goal) -> bool:
        """The same joins to the same kind of end, whatever the conditions."""
        if self.row is not other.row:
            return False
        if self.condition_arg is None or other.condition_arg is None:
            if self.condition_arg is not other.condition_arg:
                return False
        elif not _same_value(self.condition_arg, other.condition_arg):
            return False
        return self.chain.same_as(other.chain)

    def covers(self, other: _Goal) -> bool:
        """Whether this goal, a policy's, grants every row ``other`` needs:
        the same path, with conditions that ``other``'s imply."""
        return (
            self.same_shape(other)
            and _implied(other.session, self.session)
            and _implied(other.start, self.start)
            and all(
                _implied(theirs.conjuncts, mine.conjuncts)
                for mine, theirs in zip(
                    self.chain.steps, other.chain.steps, strict=True
                )
            )
        )

    def grants_exactly(self, other: _Goal) -> bool:
        """Whether reading the start row under this goal, a policy's, checks
        exactly the rest of ``other`` when ``other``'s conditions on the
        session and on that row are written too: the same path with the
        same conditions after it, and conditions on the session and the row
        that ``other``'s imply."""
        return (
            self.same_shape(other)
            and _implied(other.session, self.session)
            and _implied(other.start, self.start)
            and all(
                _same_conditions(mine.conjuncts, theirs.conjuncts)
                for mine, theirs in zip(
                    self.chain.steps, other.chain.steps, strict=True
                )
            )
        )

    def rest(self, index: int) -> _Goal:
        """The goal of the table at step ``index``: the rest of the path."""
        step = self.chain.steps[index]
        assert step.out_col is not None or index == len(self.chain.steps) - 1
        return _Goal(
            _Chain(step.out_col, self.chain.steps[index + 1 :]),
            self.condition_arg,
            self.row,
            step.conjuncts,
            self.session,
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
            # Policy.delegated_access rejects link_policies with a Join.
            prop = mapper.relationships.get(typing.cast(str, p.path[0]))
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


@dataclasses.dataclass(frozen=True)
class _Writer:
    """What the tables a policy reads need to know of the policy being
    written (the outermost one, through ``via=`` and expansion).

    ``allow_bypass_rls`` is False when it, or a policy on the way, has no
    bypass clause: a related table whose policies allow ``bypass_rls`` then
    grants more than the path.  ``shared`` lists the session-only
    ``from_row`` policies of its table that grant every row of the
    expression being written (see ``_writer``), by the
    keys of their conditions, with whether they allow ``bypass_rls``: when
    one of them holds, the table grants every row, so the same policy of a
    table the path reads grants nothing more (an admin policy that every
    table has).  A restrictive policy has none: it must hold on its own."""

    allow_bypass_rls: bool = True
    shared: tuple[tuple[frozenset[str], bool], ...] = ()

    @property
    def key(self) -> str:
        return repr(
            (
                self.allow_bypass_rls,
                sorted((sorted(keys), bypass) for keys, bypass in self.shared),
            )
        )

    def without_bypass(self) -> _Writer:
        return dataclasses.replace(self, allow_bypass_rls=False)

    def exempts(self, p: typing.Any, mapper: orm.Mapper) -> bool:
        """Whether ``p``, a permissive policy of a table the path reads,
        grants no row that the policy's own table does not already grant
        whenever ``p`` does."""
        keys = _session_only(p, mapper)
        return keys is not None and any(
            shared == keys and (bypass or not p.allow_bypass_rls)
            for shared, bypass in self.shared
        )


def _session_only(p: typing.Any, mapper: orm.Mapper) -> frozenset[str] | None:
    """The keys of the conditions of ``p`` if it is a permissive
    ``from_row`` policy for every role whose ``USING`` depends only on the
    session.  Its ``with_check``, if any, is not looked at: see
    ``_writer``."""
    if (
        not isinstance(p, RowPolicy)
        or p.path
        or p.policy_type is not policy.PolicyType.permissive
        or not _applies_to_everyone(p.roles)
    ):
        return None
    goals = _policy_goals(p, mapper)
    if not goals or len(goals) != 1:
        return None
    goal = goals[0]
    if (
        not goal.row
        or goal.start
        or goal.chain.steps
        or goal.chain.start is not None
        or not goal.session
    ):
        return None
    return frozenset(c.key for c in goal.session)


def _writer(p: typing.Any, mapper: orm.Mapper, *, check: bool | None = None) -> _Writer:
    """The writer of ``p``'s expression: its ``WITH CHECK`` expression if
    ``check``, else its own, which is a ``WITH CHECK`` too for ``INSERT``
    and, without ``with_check``, for ``UPDATE`` and ``ALL``.

    Only what Postgres evaluates counts: a table the path reads applies
    its policies' ``USING`` (see ``_Writer.exempts``), and the policy's own
    table grants a session every row of a ``USING`` when a session-only
    policy holds, but of a ``WITH CHECK`` only when that policy has no
    ``with_check`` of its own."""
    if check is None:
        check = p.cmd is policy.Command.insert or (
            p.cmd in (policy.Command.update, policy.Command.all)
            and not getattr(p, "with_check", None)
        )
    if p.policy_type is not policy.PolicyType.permissive:
        # A restrictive policy must hold on its own: that its table's
        # permissive admin policy grants the row does not make it hold.
        return _Writer(p.allow_bypass_rls)
    table = typing.cast(sqlalchemy.Table, mapper.local_table)
    declared = _declared(table, table.metadata)
    shared: list[tuple[frozenset[str], bool]] = []
    if declared is not None and declared[0] is not None:
        for q in declared[1]:
            if isinstance(q, policy.ExternalPolicy):
                continue
            if q.cmd is not policy.Command.all and q.cmd is not p.cmd:
                continue
            if check and getattr(q, "with_check", None):
                continue
            keys = _session_only(q, declared[0])
            if keys is not None:
                shared.append((keys, q.allow_bypass_rls))
    return _Writer(p.allow_bypass_rls, tuple(shared))


_NO_WRITER = _Writer()


def _policy_terms(
    p: typing.Any,
    mapper: orm.Mapper,
    memo: _Memo | None = None,
    writer: _Writer = _NO_WRITER,
) -> list[_Term] | None:
    """The terms of a declared policy, or None if it is not a path.

    The terms of full delegation depend on the policy being written (see
    ``_Writer``)."""
    if isinstance(p, ColumnPolicy):
        return [_Term(p.path, p.column, p.condition_arg, p.filters)]
    if isinstance(p, RowPolicy):
        return [_Term(p.path, filters=p.filters, row=True)]
    if isinstance(p, DelegatedPolicy):
        memo = _memo(mapper) if memo is None else memo
        if not p.allow_bypass_rls:
            writer = writer.without_bypass()
        return _cached(
            memo,
            mapper,
            f"terms {writer.key}",
            p,
            lambda: p._terms(mapper, memo, writer),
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
            return [_goal(mapper, term, p._error) for term in terms]
        except ValueError:
            return None

    try:
        return _cached(_memo(mapper), mapper, "goals", p, compute)
    except _Cycle:
        return None


def _target(mapper: orm.Mapper, item: str | policy.Join) -> orm.Mapper:
    """The model a path item that ``_chain`` accepted leads to."""
    if isinstance(item, policy.Join):
        return item.mapper()
    return mapper.relationships[item].mapper


def _chain(
    mapper: orm.Mapper,
    term: _Term,
    error: typing.Callable[[orm.Mapper, str], ValueError],
    keep_session: bool = False,
) -> _Chain:
    """``term``'s path as equalities, every table included.

    ``keep_session`` keeps the conditions that read no column on the steps
    they were declared on."""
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
        return _Chain(end(mapper, table), ())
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

    for position, name in enumerate(term.path, start=1):
        prop: orm.RelationshipProperty[typing.Any] | None = None
        if isinstance(name, policy.Join):
            target = name.mapper()
        else:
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
        if prop is not None and (
            prop.target is not target_table
            or (
                prop.secondary is not None
                and not isinstance(prop.secondary, sqlalchemy.Table)
            )
        ):
            raise error(
                mapper,
                f"{name!r} targets an alias or a selectable, not a table; "
                "use from_sqla",
            )
        if prop is None:
            assert isinstance(name, policy.Join)
            joined: list[tuple[str, sqlalchemy.Table]] = [
                (name.local, current_table),
                (name.remote, target_table),
            ]
            for column, on in joined:
                if column not in on.c:
                    raise error(mapper, f"{on.fullname!r} has no column {column!r}")
            leave(current_table.c[name.local])
            steps.append([target_table, target_table.c[name.remote], None, ()])
        elif prop.secondary is None:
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
            steps.append([target_table, remote, None, ()])
        else:
            secondary = typing.cast(sqlalchemy.Table, prop.secondary)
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
            steps.append([secondary, pairs[0][1], secondary_pairs[0][1], ()])
            steps.append([target_table, secondary_pairs[0][0], None, ()])
        current_mapper, current_table = target, target_table
        if term.at(position):
            if target.inherits is not None or target.local_table is not target_table:
                raise error(mapper, f"{name!r} leads to an inheriting class")
            steps[-1][3] = tuple(
                c
                for c in _position_conjuncts(mapper, term, position, target, error)
                if c.columns or keep_session
            )
    steps[-1][2] = end(current_mapper, current_table)
    assert start is not None
    # A path may read a table more than once, and the policy's own table
    # (peer paths): each occurrence is aliased where it could be confused
    # with another (see ``_reads``), and a plan that would read the
    # policy's own table under its policies is rejected (see
    # ``_PathPolicy._checked_plans``).
    return _Chain(start, tuple(_Step(*step) for step in steps))


def _position_conjuncts(
    mapper: orm.Mapper,
    term: _Term,
    position: int,
    target: orm.Mapper,
    error: typing.Callable[[orm.Mapper, str], ValueError],
) -> list[_Conjunct]:
    """The conditions of ``term`` on the row at ``position``, of
    ``target``'s table."""
    return [
        conjunct
        for step in term.at(position)
        for conjunct in _compile_where(
            step, target, lambda message: error(mapper, message)
        )
    ]


def _goal(
    mapper: orm.Mapper,
    term: _Term,
    error: typing.Callable[[orm.Mapper, str], ValueError],
    inline: bool = False,
) -> _Goal:
    """``term`` as columns and conditions.

    A row term whose last row is compared with a context value (``row.c ==
    arg``) becomes the identity term ``from_column`` declares, with the
    other conditions on that row, so that both are written and proven the
    same way.

    With ``inline``, the conditions of the rows the path reads all stay where
    they were declared, in that order, as in a subquery written by hand."""
    chain = _chain(mapper, term, error, keep_session=inline)
    own = _position_conjuncts(mapper, term, 0, mapper, error) if term.at(0) else []
    session = [c for c in own if not c.columns]
    for position in range(1, len(term.path) + 1):
        if term.at(position) and not inline:
            current = mapper
            for name in term.path[:position]:
                current = _target(current, name)
            session += [
                c
                for c in _position_conjuncts(mapper, term, position, current, error)
                if not c.columns
            ]
    start = tuple(c for c in own if c.columns)
    condition_arg = term.condition_arg
    row = term.row
    if row and not (inline and chain.steps):
        last = chain.steps[-1].conjuncts if chain.steps else start
        identity = next((c for c in last if c.identity is not None), None)
        if identity is not None:
            assert identity.identity is not None
            column, condition_arg = identity.identity
            remaining = tuple(c for c in last if c is not identity)
            row = False
            if chain.steps:
                step = chain.steps[-1]
                chain = _Chain(
                    chain.start,
                    (
                        *chain.steps[:-1],
                        _Step(step.table, step.in_col, column, remaining),
                    ),
                )
            else:
                chain, start = _Chain(column, ()), remaining
    return _Goal(chain, condition_arg, row, start, _dedupe(session))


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
        proven = goals is not None and any(g.covers(goal) for g in goals)
    if proven:
        return None
    return (
        "has no permissive from_column, from_row or delegated_access SELECT "
        "policy for every role following the rest of the path"
        + (" to the same context value" if goal.condition_arg is not None else "")
        + (" with conditions the path's imply" if _has_conditions(goal) else "")
    )


def _has_conditions(goal: _Goal) -> bool:
    return bool(
        goal.session or goal.start or any(step.conjuncts for step in goal.chain.steps)
    )


def _ineligible_reason(
    table: sqlalchemy.Table,
    goal: _Goal,
    writer: _Writer,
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
    the policy being written has one too.  Session-only policies that the
    policy's own table has too (see ``_Writer``) don't count.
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
        if writer.exempts(p, declared_mapper):
            continue
        goals = _policy_goals(p, declared_mapper)
        if goals is None or not all(g.grants_exactly(goal) for g in goals):
            return "has another permissive SELECT policy"
        if p.allow_bypass_rls and not writer.allow_bypass_rls:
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
    # The context value the end is compared with: the term's, or the one a
    # row term's condition compares its last row with.
    condition_arg: policy.ConditionArg | None = None
    # Conditions written outside the plan: on the session only, then on the
    # policy's own row.
    session: tuple[_Conjunct, ...] = ()
    start: tuple[_Conjunct, ...] = ()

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
                or step.conjuncts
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
    chain: _Chain, rest: tuple[_Step, ...], value: elements.ColumnElement | None
) -> PathView:
    reads = _reads(chain.steps)
    # The key is projected as stored: a type's column_expression (e.g. a
    # TypeDecorator that lowercases it) would change which rows match.
    key = sqlalchemy.type_coerce(reads[0].in_col, sqltypes.NullType())
    check = PrivilegeCheck.in_schema(chain.steps[0].table.schema)
    last = reads[-1].out_col
    compared = []
    if value is not None:
        assert last is not None
        compared.append(last == value)
    query = (
        sqlalchemy.select(key.label("path_key"))
        .select_from(_join(reads))
        .where(
            *compared,
            *(condition for read in reads for condition in read.conditions),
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


@dataclasses.dataclass(frozen=True, eq=False)
class _Read:
    """A step as the SQL of a plan reads it: from its table, or from an
    alias of it, with its columns and conditions on that."""

    from_: sql.FromClause
    in_col: elements.ColumnElement
    out_col: elements.ColumnElement | None
    conditions: tuple[elements.ColumnElement, ...]


# As ``policy._policy_exists`` names them, so that a policy whose path
# reads a table named like its own is named the same either way.
_ALIAS_PREFIX = "rls_"


def _reads(
    steps: typing.Sequence[_Step], outer: sqlalchemy.Table | None = None
) -> list[_Read]:
    """``steps`` as read by one ``FROM`` clause, inside a policy of
    ``outer`` (or a view, without one).

    A table read more than once is aliased at every occurrence, so that the
    joins and conditions of each refer to its own row.  So is a table named
    like ``outer``: the policy refers to the row being checked by the name
    of its table (see ``policy._policy_table_column``), which Postgres
    would otherwise resolve to the closer occurrence, whether it is the
    policy's own table or a table of the same name in another schema.
    Other tables are read under their own names, as before."""
    counts: dict[sqlalchemy.Table, int] = {}
    for step in steps:
        counts[step.table] = counts.get(step.table, 0) + 1
    taken = {step.table.name for step in steps}
    if outer is not None:
        taken.add(outer.name)
    names = (
        name
        for name in (
            f"{_ALIAS_PREFIX}{i}" for i in range(1, len(steps) + len(taken) + 1)
        )
        if name not in taken
    )
    reads = []
    for step in steps:
        if counts[step.table] > 1 or (
            outer is not None and step.table.name == outer.name
        ):
            alias = step.table.alias(next(names))
            adapter = sql_util.ClauseAdapter(alias)
            reads.append(
                _Read(
                    alias,
                    alias.c[step.in_col.key],
                    alias.c[step.out_col.key] if step.out_col is not None else None,
                    tuple(adapter.traverse(c.expr) for c in step.conjuncts),
                )
            )
        else:
            reads.append(
                _Read(
                    step.table,
                    step.in_col,
                    step.out_col,
                    tuple(c.expr for c in step.conjuncts),
                )
            )
    return reads


def _join(reads: typing.Sequence[_Read]) -> sql.FromClause:
    from_: sql.FromClause = reads[0].from_
    for before, read in itertools.pairwise(reads):
        assert before.out_col is not None
        from_ = from_.join(read.from_, before.out_col == read.in_col)
    return from_


def _plan(
    mapper: orm.Mapper,
    term: _Term,
    goal: _Goal,
    strategy: Strategy,
    writer: _Writer,
) -> _Plan:
    """Choose how to write ``term``: the cheapest of a comparison, the view,
    an ``EXISTS`` that stops at the first table granting exactly the rest of
    the path, and the inline subquery that applies."""
    outer: dict[str, typing.Any] = {
        "condition_arg": goal.condition_arg,
        "session": goal.session,
        "start": goal.start,
    }
    raw = goal.chain
    delegated = goal.delegated
    if not raw.steps:
        return _Plan(term, _Kind.compare, raw, **outer)
    if strategy is Strategy.inline:
        return _Plan(term, _Kind.exists if delegated else _Kind.inline, raw, **outer)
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
        return _Plan(
            term, _Kind.compare, _Chain(raw.start, ()), unread=raw.steps, **outer
        )

    chain = _Chain(raw.start, tuple(raw.steps[i] for i in kept))
    if not delegated and not any(i in unproven for i in kept):
        value = _value(goal.condition_arg) if goal.condition_arg is not None else None
        view = _view(chain, raw.steps[kept[0] :], value)
        return _Plan(term, _Kind.view, chain, view, unread=raw.steps, **outer)

    # Stop at the first kept table that grants exactly the rest of the path:
    # reading it under its policies checks the rest of the path.
    for position, index in enumerate(kept):
        if delegated and index == last:
            break
        if (
            _ineligible_reason(
                raw.steps[index].table, goal.rest(index), writer, metadata
            )
            is None
        ):
            return _exists_plan(term, goal, kept, position, unproven, left_out)
    if delegated:
        return _exists_plan(term, goal, kept, len(kept) - 1, unproven, left_out)
    return _Plan(
        term,
        _Kind.inline,
        chain,
        unproven={
            raw.steps[i].table.fullname: unproven[i] for i in kept if i in unproven
        },
        unread=tuple(raw.steps[i] for i in sorted(left_out)),
        **outer,
    )


def _exists_plan(
    term: _Term,
    goal: _Goal,
    kept: list[int],
    position: int,
    unproven: dict[int, str],
    left_out: set[int],
) -> _Plan:
    """An ``EXISTS`` over the kept tables up to ``kept[position]``, which is
    read under its own policies in place of the rest of the path."""
    raw = goal.chain
    read = kept[: position + 1]
    end = kept[position]
    # The tables before the end are read under their policies too.
    reasons = {
        raw.steps[i].table.fullname: unproven[i] for i in read[:-1] if i in unproven
    }
    at_end = end == len(raw.steps) - 1
    delegated_end = goal.delegated and at_end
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
        compares_end=at_end and goal.condition_arg is not None,
        condition_arg=goal.condition_arg,
        session=goal.session,
        start=goal.start,
    )


def _expression(
    plan: _Plan, mapper: orm.Mapper, check: PrivilegeCheck
) -> elements.ColumnElement:
    """The SQL of a plan, after the privilege checks of the tables it does
    not read itself, in the path's order, as Postgres checks those of the
    inline subquery's tables, and the conditions on the session and on the
    policy's own row."""
    table = typing.cast(sqlalchemy.Table, mapper.local_table)
    outer = [conjunct.expr for conjunct in plan.session] + [
        _render_on_policy_table(conjunct.expr, table) for conjunct in plan.start
    ]
    expression: elements.ColumnElement | None
    condition_arg = plan.condition_arg
    if plan.kind is _Kind.relationship:
        clause = policy._RelationshipClause(
            relationship=typing.cast(str, plan.term.path[0])
        )
        expression = clause._clause(mapper)[0]()
    else:
        assert plan.chain is not None
        start = (
            policy._policy_table_column(plan.chain.start)
            if plan.chain.start is not None
            else None
        )
        steps = plan.chain.steps
        if plan.kind is _Kind.compare:
            if condition_arg is None:
                expression = None
            else:
                assert start is not None
                expression = start == _value(condition_arg)
        elif plan.kind is _Kind.view:
            assert plan.view is not None and start is not None
            view = sql.table(
                plan.view.name, sql.column("path_key"), schema=plan.view.schemaname
            )
            expression = policy._policy_exists(table, view, view.c.path_key == start)
        else:
            # A one-step EXISTS, or inline: the tables of the chain with
            # their conditions; the end is compared with the value when
            # inline, or when the EXISTS stops at it.
            assert start is not None
            reads = _reads(steps, table)
            conditions = [
                reads[0].in_col == start,
                *(condition for read in reads for condition in read.conditions),
            ]
            if condition_arg is not None and (
                plan.kind is _Kind.inline or plan.compares_end
            ):
                last = reads[-1].out_col
                assert last is not None
                conditions.append(last == _value(condition_arg))
            expression = (
                sqlalchemy.select(sql.literal_column("1"))
                .select_from(_join(reads))
                .where(*conditions)
                .exists()
            )
    checks = [
        check.call(table, columns) for table, columns in _read_columns(plan.unread)
    ]
    parts = [*checks, *outer, *([expression] if expression is not None else [])]
    assert parts, "a plan writes at least one condition"
    if len(parts) == 1:
        return parts[0]
    return sqlalchemy.and_(*parts)


# --- Declarations ----------------------------------------------------------


class _PathPolicy(policy.DeferredPolicy):
    """What ``ColumnPolicy``, ``RowPolicy`` and ``DelegatedPolicy`` share:
    they are turned into terms, and each term is planned and written by the
    same engine."""

    path: tuple[str | policy.Join, ...] = ()
    # The ``Step`` conditions on each position of the path (see ``_Term``).
    filters: tuple[tuple[policy.Step, ...], ...] = ()
    strategy: Strategy = Strategy.auto
    # The policies whose conditions, all of which must hold, are the
    # ``WITH CHECK`` expression; without them, Postgres checks new rows
    # with the path itself.
    with_check: tuple[_PathPolicy, ...] = ()

    @property
    def comparator_names(self) -> tuple[str, ...]:
        names = [] if self.condition_arg is None else [self.condition_arg]
        names += [
            arg for steps in self.filters for s in steps for arg in s.condition_args
        ]
        via = getattr(self, "via", None)
        return tuple(
            dict.fromkeys(
                [arg.comparator_name for arg in names]
                + list(via.comparator_names if via is not None else ())
                + [name for check in self.with_check for name in check.comparator_names]
            )
        )

    def _error(self, mapper: orm.Mapper, message: str) -> ValueError:
        return ValueError(
            f"Cannot build an RLS policy {self.label} of "
            f"{mapper.class_.__name__}: {message}"
        )

    def _terms(
        self, mapper: orm.Mapper, memo: _Memo, writer: _Writer = _NO_WRITER
    ) -> list[_Term]:
        raise NotImplementedError

    def _default_name(self, mapper: orm.Mapper) -> list[str]:
        raise NotImplementedError

    def _validate(self, mapper: orm.Mapper) -> None:
        """Raise ``ValueError`` for declarations that cannot be resolved."""

    def _plans(self, mapper: orm.Mapper, writer: _Writer | None = None) -> list[_Plan]:
        """The plans of the policy's terms.  ``writer`` is the policy being
        written, when this one is one of its ``with_check`` policies."""
        self._validate(mapper)
        writer = _writer(self, mapper) if writer is None else writer
        terms = _policy_terms(self, mapper, writer=writer)
        assert terms is not None
        return [self._plan_term(mapper, term, writer) for term in terms]

    def _plan_term(self, mapper: orm.Mapper, term: _Term, writer: _Writer) -> _Plan:
        if (
            term.delegated
            and len(term.path) == 1
            and isinstance(term.path[0], str)
            and not term.at(1)
        ):
            # One relationship, joined on its own condition, which may be
            # more than a column equality.
            own = (
                _position_conjuncts(mapper, term, 0, mapper, self._error)
                if term.at(0)
                else []
            )
            return _Plan(
                term,
                _Kind.relationship,
                session=_dedupe(c for c in own if not c.columns),
                start=tuple(c for c in own if c.columns),
            )
        goal = _goal(mapper, term, self._error, inline=self.strategy is Strategy.inline)
        return _plan(mapper, term, goal, self.strategy, writer)

    def _checked_plans(self, mapper: orm.Mapper) -> list[_Plan]:
        """The plans, unless one reads the policy's own table under its
        policies: Postgres rejects that as infinite recursion when the
        table is queried, since the table's policies apply to every row a
        policy of it reads.  A path that reaches the policy's own table
        (a peer path) can only read it through a view, which needs every
        table it reads to be proven, leave it out, or stop before it at a
        table that grants exactly the rest of the path."""
        plans = self._plans(mapper)
        table = typing.cast(sqlalchemy.Table, mapper.local_table)
        for plan in plans:
            if table.fullname not in plan.read_under_policies:
                continue
            if self.strategy is Strategy.inline:
                why = (
                    'strategy="inline" reads every table of the path under '
                    'its policies; use strategy="auto"'
                )
            elif (
                plan.term.delegated
                and plan.chain is not None
                and (plan.chain.steps[-1].table is table)
            ):
                why = "it delegates to the policy's own table"
            else:
                reasons = "; ".join(
                    f"{name!r} {reason}" for name, reason in plan.unproven.items()
                )
                why = (
                    "it can only be read through a view, when every table the "
                    "path reads is proven, left out, or not reached, when an "
                    "earlier table grants exactly the rest of the path, and "
                    + (reasons or "no table grants exactly the rest of the path")
                    + ". Declare on each table a permissive SELECT policy "
                    "for every role that follows the rest of the path from "
                    "it, such as from_column(<column>, condition_arg=...) on "
                    "the last one"
                )
            raise self._error(
                mapper,
                f"the path reads {table.fullname!r}, the policy's own table, "
                "under its policies, which Postgres rejects as infinite "
                f"recursion: {why}; or write the policy with from_sqla",
            )
        return plans

    def _check_plans(self, mapper: orm.Mapper) -> list[list[_Plan]]:
        """The plans of each ``with_check`` policy.  They are written for
        the same command and table as this policy, so they see the writer
        of its ``WITH CHECK``: a session-only policy of the table without a
        ``with_check`` of its own (see ``_writer``) lets the session write
        any row, so the same policy of a table a check reads grants nothing
        more.  They apply to this policy's roles, so
        they are planned with them (a ``via=`` of a check must apply to
        those roles)."""
        if not self.with_check:
            return []
        writer = _writer(self, mapper, check=True)
        return [
            check.model_copy(update={"roles": self.roles})._plans(mapper, writer)
            for check in self.with_check
        ]

    def resolve_with_views(
        self, mapper: orm.Mapper
    ) -> tuple[policy.Policy, tuple[PathView | PrivilegeCheck, ...]]:
        plans = self._checked_plans(mapper)
        check_plans = self._check_plans(mapper)
        all_plans = [*plans, *(plan for group in check_plans for plan in group)]
        check = PrivilegeCheck.in_schema(
            typing.cast(sqlalchemy.Table, mapper.local_table).schema
        )
        unproven = {
            table: reason
            for plan in all_plans
            for table, reason in plan.unproven.items()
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
        name = (
            self.base_name
            or "_".join(
                [self.policy_type.value, *self._default_name(mapper), self.cmd.value]
            ).lower()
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
            check_expr=(
                (
                    lambda: sqlalchemy.and_(
                        *(
                            sqlalchemy.or_(
                                *(_expression(plan, mapper, check) for plan in group)
                            )
                            for group in check_plans
                        )
                    )
                )
                if check_plans
                else None
            ),
            roles=self.roles,
        )
        comparator_names = tuple(
            dict.fromkeys(
                arg.comparator_name
                for plan in all_plans
                for arg in (
                    *([plan.term.condition_arg] if plan.term.condition_arg else []),
                    *plan.term.condition_args(),
                )
            )
        )
        resolved = resolved.model_copy(update={"comparator_names": comparator_names})
        needed: dict[str, PathView | PrivilegeCheck] = {}
        for plan in all_plans:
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
        return self._read_tables(mapper, self._checked_plans(mapper))

    def check_referenced_tables(self, mapper: orm.Mapper) -> frozenset[str]:
        return self._read_tables(
            mapper, [plan for group in self._check_plans(mapper) for plan in group]
        )

    def _read_tables(self, mapper: orm.Mapper, plans: list[_Plan]) -> frozenset[str]:
        tables: set[str] = set()
        for plan in plans:
            if plan.kind is _Kind.relationship:
                clause = policy._RelationshipClause(
                    relationship=typing.cast(str, plan.term.path[0])
                )
                tables |= clause.referenced_tables(mapper)
            else:
                tables |= plan.read_under_policies
        return frozenset(tables)


class ColumnPolicy(_PathPolicy):
    """A policy declared with ``Policy.from_column``."""

    column: str
    condition_arg: policy.ConditionArg

    @property
    def label(self) -> str:
        return f"for column {[*self.path, self.column]!r}"

    def _terms(
        self, mapper: orm.Mapper, memo: _Memo, writer: _Writer = _NO_WRITER
    ) -> list[_Term]:
        return [_Term(self.path, self.column, self.condition_arg, self.filters)]

    def _default_name(self, mapper: orm.Mapper) -> list[str]:
        return [*map(str, self.path), self.column, self.condition_arg.comparator_name]


class RowPolicy(_PathPolicy):
    """A policy declared with ``Policy.from_row``: its ``where`` is the
    last ``Step`` condition of the last position of the path."""

    @property
    def label(self) -> str:
        return f"for the row at {list(self.path)!r}" if self.path else "for the row"

    def _terms(
        self, mapper: orm.Mapper, memo: _Memo, writer: _Writer = _NO_WRITER
    ) -> list[_Term]:
        return [_Term(self.path, filters=self.filters, row=True)]

    def _default_name(self, mapper: orm.Mapper) -> list[str]:
        end = self.filters[-1][-1]
        return [
            *map(str, self.path),
            "where",
            *(arg.comparator_name for arg in end.condition_args),
        ]


class DelegatedPolicy(_PathPolicy):
    """A policy declared with ``Policy.delegated_access``."""

    via: _PathPolicy | None = None
    link_policies: bool = False

    @property
    def label(self) -> str:
        return f"delegating to {list(self.path)!r}"

    def _default_name(self, mapper: orm.Mapper) -> list[str]:
        if self.via is None:
            return [*map(str, self.path)]
        return [
            *map(str, self.path),
            "via",
            *self.via._default_name(self._end_mapper(mapper)),
        ]

    def _plans(self, mapper: orm.Mapper, writer: _Writer | None = None) -> list[_Plan]:
        # Full delegation is expanded only when that pays: if a term would
        # read a table that is not proven under its policies, one EXISTS
        # over the path, reading the related table under its own policies,
        # grows linearly instead.  Inline writes that EXISTS too, which is
        # what the policy means.
        if self.via is not None:
            return super()._plans(mapper, writer)
        opaque = _Term(self.path, filters=self.filters)
        if self.strategy is Strategy.auto:
            plans = super()._plans(mapper, writer)
            expanded = not (
                len(plans) == 1
                and plans[0].term.delegated
                and plans[0].term.path == self.path
            )
            if not expanded or not any(plan.unproven for plan in plans):
                return plans
        else:
            self._validate(mapper)
        writer = _writer(self, mapper) if writer is None else writer
        return [self._plan_term(mapper, opaque, writer)]

    def _end_mapper(self, mapper: orm.Mapper) -> orm.Mapper:
        current = mapper
        for name in self.path:
            if isinstance(name, policy.Join):
                current = name.mapper()
                continue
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
        if len(self.path) == 1 and isinstance(self.path[0], str):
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
        self, mapper: orm.Mapper, memo: _Memo, writer: _Writer = _NO_WRITER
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
                sub = _policy_terms(via, via_mapper, memo, writer)
            except _Cycle:
                raise self._error(
                    mapper, "its via= policies delegate to each other in a cycle"
                ) from None
            assert sub is not None
            return [term.prefixed(self.path, self.filters) for term in sub]

        # Full delegation: the row is visible when the related row is, which
        # is when one of the related table's permissive SELECT policies
        # grants it.  If they are all paths, each becomes a path from here,
        # read with the related table's restrictive policies like the rest
        # of the path; otherwise one EXISTS reads the related table.  A
        # session-only policy that the policy's own table has too grants
        # nothing more (see ``_Writer``), so it is left out.
        opaque = [_Term(self.path, filters=self.filters)]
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
            if writer.exempts(p, end_declared_mapper):
                continue
            if not isinstance(p, _PathPolicy):
                return opaque
            if p.allow_bypass_rls and not writer.allow_bypass_rls:
                return opaque
            try:
                sub = _policy_terms(p, end_declared_mapper, memo, writer)
            except ValueError, _Cycle:
                return opaque
            assert sub is not None
            terms.extend(term.prefixed(self.path, self.filters) for term in sub)
            if len(terms) > _MAX_TERMS:
                return opaque
        if not terms:
            return opaque
        own = typing.cast(sqlalchemy.Table, mapper.local_table)
        try:
            for term in terms:
                goal = _goal(mapper, term, self._error)
                # An expanded path that reaches the policy's own table is
                # not written: the one EXISTS over the path means the same.
                if any(step.table is own for step in goal.chain.steps):
                    return opaque
        except ValueError:
            return opaque
        return terms

    def link_table_policies(
        self, mapper: orm.Mapper
    ) -> tuple[str, list[policy.Policy], frozenset[str], policy.RowVisibleFunction]:
        if len(self.path) != 1 or not isinstance(self.path[0], str):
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
