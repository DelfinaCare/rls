import dataclasses
import enum
import hashlib
import inspect
import json
import re
import typing
from collections import abc

import pydantic
import sqlalchemy
from sqlalchemy import orm
from sqlalchemy import sql
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import elements
from sqlalchemy.sql import operators
from sqlalchemy.sql import util as sql_util
from sqlalchemy.sql import visitors

_CONDITION_ARGS_PREFIX = "rls"

# Policies, views and functions are compiled to SQL text with their
# literals inline, and later executed as text (``sqlalchemy.text``), which
# escapes "%" for drivers with a "%" paramstyle by itself: compiling for
# such a paramstyle too would double the "%" of a literal ("50%" stored as
# "50%%", and a LIKE pattern changed).
_POSTGRES_DIALECT = postgresql.dialect(paramstyle="named")
# Used to quote identifiers (reserved words, mixed case, special characters)
# when building DDL statements.
_IDENTIFIER_PREPARER = _POSTGRES_DIALECT.identifier_preparer

# Postgres silently truncates identifiers longer than NAMEDATALEN - 1 bytes.
_MAX_IDENTIFIER_BYTES = 63
_POLICY_HASH_LENGTH = 8
# Lowercase, since Postgres folds unquoted identifiers to lowercase.
_POLICY_HASH_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"

# Context field names are Python identifiers, so a comparator name that is not
# one can never be set by a session.
_COMPARATOR_NAME_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
BYPASS_RLS_SETTING = "bypass_rls"

# Role specifications that are keywords rather than role names, so they must
# not be quoted in ``TO`` clauses.
_ROLE_KEYWORDS = frozenset({"PUBLIC", "CURRENT_ROLE", "CURRENT_USER", "SESSION_USER"})

# ``MetaData.info`` keys.  ``rls_policies`` maps table names to the policies
# declared for them; ``RELATIONSHIP_MAPPERS_KEY`` maps the tables that still
# have unresolved ``DeferredPolicy`` entries to their mapper.
# ``DECLARATIONS_KEY`` maps table names to the mapper that declared their
# policies (None for ``register.table_policies``) and the policies as
# declared, which ``rls_policies`` no longer holds once they are resolved.
_POLICIES_KEY = "rls_policies"
RELATIONSHIP_MAPPERS_KEY = "rls_relationship_mappers"
DECLARATIONS_KEY = "rls_declarations"
# Set by ``rls.register.base_wrapper``; see ``names_are_hashed``.
HASH_POLICY_NAMES_KEY = "rls_hash_policy_names"
# Memoizes the terms of path policies while ``resolved_policies`` resolves
# them (see ``rls.paths``).
TERMS_CACHE_KEY = "rls_path_terms"


class Command(str, enum.Enum):
    # policies: https://www.postgresql.org/docs/current/sql-createpolicy.html
    all = "ALL"
    select = "SELECT"
    insert = "INSERT"
    update = "UPDATE"
    delete = "DELETE"


class PolicyType(str, enum.Enum):
    permissive = "PERMISSIVE"
    restrictive = "RESTRICTIVE"


class RlsMode(str, enum.Enum):
    """How row level security is turned on for a table.

    ``enable`` only enables RLS, so the table owner bypasses the policies.
    ``enable_and_force`` also forces RLS, so the table owner is subject to them.
    """

    enable = "ENABLE"
    enable_and_force = "ENABLE_AND_FORCE"


DEFAULT_RLS_MODE = RlsMode.enable_and_force


def quote_identifier(name: str) -> str:
    """Quote a Postgres identifier if needed (e.g. reserved words, mixed case)."""
    return _IDENTIFIER_PREPARER.quote(name)


def quote_table(table_name: str, schemaname: str | None = None) -> str:
    """Return the quoted, optionally schema-qualified, name of a table."""
    quoted = quote_identifier(table_name)
    if schemaname is None:
        return quoted
    return f"{_IDENTIFIER_PREPARER.quote_schema(schemaname)}.{quoted}"


# Marks the helper functions generated for association tables, and records
# what they check, so that autogenerate can find, compare and drop them.
ROW_VISIBLE_FUNCTION_MARKER = "-- rls_row_visible "
_ROW_VISIBLE_FUNCTION_PREFIX = "rls_visible_"


@dataclasses.dataclass(frozen=True)
class RowVisibleFunction:
    """A helper function used by the policies generated for association
    tables (``Policy.delegated_access(..., link_policies=True)``): whether
    the session can see the row of ``table_name`` whose ``column_name``
    equals the argument.

    It is a plain (``SECURITY INVOKER``) function, so the lookup applies the
    table's own RLS policies.  Postgres rejects a policy that reads a table
    whose policies read the policy's table back (as an association table and
    the model whose relationship policy reads it do), even when nothing would
    recurse at run time; a function body is planned separately, so calling
    one avoids that.  Each table gets its own function with a static query,
    so PL/pgSQL caches its plan.  The function lives in the table's schema.
    """

    table_name: str
    column_name: str
    key_type: str
    schemaname: str | None = None

    @property
    def name(self) -> str:
        # The hash keeps names of different table and column pairs distinct
        # (``a_b.c`` and ``a.b_c`` would otherwise collide).  SQLAlchemy does
        # not quote function names with uppercase letters, so names are
        # lowercase.
        digest = hashlib.sha256(
            json.dumps([self.table_name, self.column_name]).encode()
        ).hexdigest()[:_POLICY_HASH_LENGTH]
        name = f"{_ROW_VISIBLE_FUNCTION_PREFIX}{self.table_name}_{self.column_name}"
        keep = _MAX_IDENTIFIER_BYTES - _POLICY_HASH_LENGTH - 1
        prefix = name.lower().encode()[:keep].decode(errors="ignore")
        return f"{prefix}_{digest}"

    @property
    def qualified_name(self) -> str:
        quoted = quote_identifier(self.name)
        if self.schemaname is None:
            return quoted
        return f"{_IDENTIFIER_PREPARER.quote_schema(self.schemaname)}.{quoted}"

    @property
    def signature(self) -> str:
        return f"{self.qualified_name}({self.key_type})"

    def body(self, quoted_schema: str) -> str:
        """The function's body, reading the table in ``quoted_schema``.

        The table is always schema-qualified: a function looks tables up on
        the caller's ``search_path`` when it runs, so an unqualified name
        could find a temporary table the caller created.
        """
        marker = json.dumps(
            {
                "schema": self.schemaname,
                "table": self.table_name,
                "column": self.column_name,
                "type": self.key_type,
            },
            sort_keys=True,
        )
        table = f"{quoted_schema}.{quote_identifier(self.table_name)}"
        return (
            f"\n{ROW_VISIBLE_FUNCTION_MARKER}{marker}\nBEGIN\n"
            f"    RETURN EXISTS (SELECT 1 FROM {table} "
            f"WHERE {table}.{quote_identifier(self.column_name)} = $1);\nEND\n"
        )

    @property
    def quoted_schema(self) -> str | None:
        if self.schemaname is None:
            return None
        return _IDENTIFIER_PREPARER.quote_schema(self.schemaname)

    @property
    def create_sql(self) -> str:
        """The statement that creates (or replaces) the function.

        A function for a table without a schema is created in, and reads
        the table from, the ``current_schema()`` of the connection that runs
        the statement, just as the policies' table names are resolved when
        they are created.
        """
        definition = (
            "CREATE OR REPLACE FUNCTION {name}({key_type}) RETURNS boolean "
            "LANGUAGE plpgsql STABLE AS $rls${body}$rls$"
        )
        if self.quoted_schema is not None:
            return definition.format(
                name=self.qualified_name,
                key_type=self.key_type,
                body=self.body(self.quoted_schema),
            )
        sentinel = "\x00schema\x00"
        template = definition.format(
            name=f"{sentinel}.{quote_identifier(self.name)}",
            key_type=self.key_type,
            body=self.body(sentinel),
        )
        template = template.replace("%", "%%").replace(sentinel, "%1$I")
        return (
            "DO $rls_create$\nBEGIN\n    EXECUTE format("
            f"$rls_template${template}$rls_template$, current_schema());\n"
            "END\n$rls_create$"
        )

    @property
    def drop_sql(self) -> str:
        return f"DROP FUNCTION IF EXISTS {self.signature}"

    @classmethod
    def from_body(cls, body: str) -> RowVisibleFunction | None:
        """Read the function described by the marker in a function body."""
        for line in body.splitlines():
            if line.startswith(ROW_VISIBLE_FUNCTION_MARKER):
                try:
                    marker = json.loads(line[len(ROW_VISIBLE_FUNCTION_MARKER) :])
                    return cls(
                        table_name=marker["table"],
                        column_name=marker["column"],
                        key_type=marker["type"],
                        schemaname=marker["schema"],
                    )
                except ValueError, KeyError, TypeError:
                    return None
        return None


_ROW_VISIBLE_FUNCTIONS_KEY = "rls_row_visible_functions"
# ``MetaData.info`` key: the views read by the resolved path policies of each
# table (see ``rls.paths.path_views``).
PATH_VIEWS_KEY = "rls_path_views"
_GENERATED_LINK_POLICIES_KEY = "rls_generated_link_policies"


def row_visible_functions(metadata: sqlalchemy.MetaData) -> list[RowVisibleFunction]:
    """The helper functions the policies registered on ``metadata`` call."""
    _resolve_policies(metadata)
    functions: dict[str, RowVisibleFunction] = {}
    for by_name in metadata.info.get(_ROW_VISIBLE_FUNCTIONS_KEY, {}).values():
        functions.update(by_name)
    return list(functions.values())


class ConditionArg(pydantic.BaseModel):
    """A context value referenced by a policy expression.

    ``type`` is the SQLAlchemy type the value is cast to in the policy.  It
    can be a type class (e.g. ``Integer``) or, when the type needs
    arguments, an instance (e.g. ``DateTime(timezone=True)`` for
    ``timestamptz`` or ``Enum(MyEnum, name="my_enum")`` for a native enum).

    ``subquery=False`` reads the setting directly instead of in a scalar
    subquery.  Postgres then evaluates it for every row, so only use it to
    keep the SQL of existing hand-written policies unchanged.
    """

    model_config = pydantic.ConfigDict(arbitrary_types_allowed=True)

    comparator_name: str
    type: type[sql.sqltypes.TypeEngine] | sql.sqltypes.TypeEngine
    subquery: bool = True

    @pydantic.field_validator("comparator_name")
    @classmethod
    def _check_comparator_name(cls, value: str) -> str:
        if not _COMPARATOR_NAME_PATTERN.fullmatch(value):
            raise ValueError(
                f"comparator_name {value!r} must be a valid Python identifier, "
                "since it has to match the name of a context field"
            )
        if value == BYPASS_RLS_SETTING:
            raise ValueError(f"comparator_name cannot be {BYPASS_RLS_SETTING!r}")
        return value


@dataclasses.dataclass(frozen=True)
class Join:
    """A path item that joins a model on a column equality, for tables that
    no relationship connects directly.

    ``Join(UserPractice, local="account_id", remote="account_id")`` leads to
    the ``UserPractice`` rows whose ``account_id`` equals the ``account_id``
    of the row the path has reached.  It means what a relationship with that
    join condition would.  ``local`` and ``remote`` are column names.

    ``model`` is a mapped class, or a function returning one that is defined
    later.
    """

    model: type | typing.Callable[[], type]
    _: dataclasses.KW_ONLY
    local: str
    remote: str

    def mapper(self) -> orm.Mapper:
        model = self.model if isinstance(self.model, type) else self.model()
        return orm.class_mapper(model)

    def __str__(self) -> str:
        table = typing.cast(sqlalchemy.Table, self.mapper().local_table)
        return table.name


class Step:
    """One position of the path of ``Policy.from_column``,
    ``Policy.from_row`` or ``Policy.delegated_access``, with a condition on
    the row it reaches.

    ``Step("practice", where=lambda Practice: Practice.approved)`` follows
    the relationship ``practice`` and requires the practice it leads to to
    be approved.  ``where`` is called with the mapped class of that row's
    model, followed by the values of ``condition_args`` (as in
    ``Policy.from_sqla``), and returns a SQLAlchemy boolean expression.
    Without a relationship (``Step(where=...)``), only allowed first, the
    condition is on the policy's own row.

    The expression may only compare columns of that row's table, literals
    and the ``condition_args`` (``==``, ``!=``, ``<``, ..., ``is_``,
    ``is_distinct_from``, ``in_``, ``between``, ``like`` and ``ilike`` with
    a literal pattern, ...), with a few functions such as ``lower`` and
    ``coalesce``, combined with ``&``, ``|`` and ``~``, since the policy may
    evaluate it in a view that reads its table without row level security;
    see the README for the full list.  Python's ``and``, ``or`` and ``not`` on SQL comparisons
    raise.  Every ``condition_args`` value must be used.
    """

    __slots__ = ("condition_args", "relationship", "where")

    def __init__(
        self,
        relationship: str | Join | None = None,
        *,
        where: typing.Callable[..., elements.ColumnElement] | None = None,
        condition_args: abc.Sequence[ConditionArg] = (),
    ) -> None:
        if relationship is not None and not isinstance(relationship, str | Join):
            raise TypeError("the relationship of a Step must be a name or a Join")
        if where is None:
            if relationship is None:
                raise TypeError("a Step without a relationship needs a where")
            if condition_args:
                raise TypeError("condition_args needs a where")
        elif not callable(where):
            raise TypeError("where must be a callable returning an expression")
        args = tuple(condition_args)
        if not all(isinstance(arg, ConditionArg) for arg in args):
            raise TypeError("condition_args must be ConditionArg objects")
        if where is not None:
            _check_arity(where, 1 + len(args), "where (the row, then condition_args)")
        self.relationship = relationship
        self.where = where
        self.condition_args = args

    def __repr__(self) -> str:
        return f"Step({self.relationship!r}, where={self.where!r})"


def _check_arity(function: typing.Callable[..., typing.Any], count: int, what: str):
    parameters = inspect.signature(function).parameters.values()
    if any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in parameters):
        return
    if len(parameters) != count:
        raise TypeError(
            f"{what} takes {count} argument{'s' if count != 1 else ''}, "
            f"got a callable taking {len(parameters)}"
        )


def _with_check(
    with_check: typing.Any,
    cmd: Command,
    allow_bypass_rls: bool,
) -> tuple[typing.Any, ...]:
    """Validate the ``with_check`` argument of a path policy: the path
    policy declarations whose conditions, all of which must hold, are its
    ``WITH CHECK`` expression."""
    from rls import paths

    if with_check is None:
        return ()
    checks = (
        (with_check,) if isinstance(with_check, DeferredPolicy) else tuple(with_check)
    )
    if not checks:
        raise TypeError("with_check must not be empty; omit it instead")
    if cmd not in (Command.all, Command.update):
        raise TypeError(
            f"{cmd.value} policies cannot have with_check; only UPDATE and ALL "
            "policies have both USING and WITH CHECK (an INSERT policy's "
            "condition already is its check)"
        )
    for check in checks:
        if not isinstance(check, paths._PathPolicy):
            raise TypeError(
                "with_check must be policies declared with Policy.from_column, "
                "Policy.from_row or Policy.delegated_access"
            )
        ignored = [
            what
            for what, set_ in (
                ("cmd", check.cmd is not Command.all),
                ("policy_type", check.policy_type is not PolicyType.permissive),
                ("roles", check.roles is not None),
                ("name", check.base_name is not None),
                ("with_check", bool(check.with_check)),
                ("link_policies", bool(getattr(check, "link_policies", False))),
            )
            if set_
        ]
        if ignored:
            raise TypeError(
                "a with_check policy only gives a path and its condition: "
                f"declare it without {', '.join(ignored)}"
            )
        if check.allow_bypass_rls != allow_bypass_rls:
            raise TypeError(
                "a with_check policy must have the same allow_bypass_rls as "
                "the policy it checks"
            )
    return checks


def _split_path(
    items: abc.Sequence[str | Join | Step], what: str
) -> tuple[tuple[str | Join, ...], tuple[tuple[Step, ...], ...]]:
    """Relationship names (or ``Join`` items) and, for each position of the path (the policy's
    own row, then the row each relationship leads to), the ``Step``
    conditions on it."""
    names: list[str | Join] = []
    filters: list[list[Step]] = [[]]
    for index, item in enumerate(items):
        if isinstance(item, Step):
            if item.relationship is None:
                if index != 0:
                    raise TypeError(
                        f"{what}: a Step without a relationship (a condition on "
                        "the policy's own row) is only allowed first"
                    )
                filters[0].append(item)
                continue
            names.append(item.relationship)
            filters.append([item] if item.where is not None else [])
        elif isinstance(item, str | Join):
            names.append(item)
            filters.append([])
        else:
            raise TypeError(
                f"{what}: the path holds relationship names, Joins and Steps, "
                f"not {item!r}"
            )
    if not any(filters):
        return tuple(names), ()
    return tuple(names), tuple(tuple(f) for f in filters)


def _wrap_rls_value_setting(
    value_name: str,
    value_type: type[sql.sqltypes.TypeEngine] | sql.sqltypes.TypeEngine,
    subquery: bool = True,
) -> elements.ColumnElement:
    """The context value ``value_name``, read from its session setting.

    It is wrapped in a scalar subquery, which Postgres evaluates once per
    statement (as an InitPlan).  ``current_setting`` is only ``STABLE``, so
    a bare call is evaluated again for every row a policy is checked on,
    which ``subquery=False`` (see ``ConditionArg``) accepts.
    """
    value = sql.func.nullif(
        sql.func.current_setting(f"{_CONDITION_ARGS_PREFIX}.{value_name}", True),
        "",
    ).cast(value_type)
    compiled = value.compile(
        dialect=_POSTGRES_DIALECT, compile_kwargs={"literal_binds": True}
    )
    if not subquery:
        return sql.literal_column(str(compiled), type_=value.type)
    rendered = f"(SELECT {compiled})"
    if isinstance(value.type, sqlalchemy.ARRAY):
        # ``x = ANY ((SELECT ...))`` compares x with the rows of a subquery,
        # however many parentheses surround it.  A cast makes it an
        # expression, so that ANY and ALL see the array; casting to the type
        # the subquery already has costs nothing.
        type_name = value.type.compile(dialect=_POSTGRES_DIALECT)
        rendered = f"CAST({rendered} AS {type_name})"
    return sql.literal_column(rendered, type_=value.type)


def compile_sqla_expr(
    expr: typing.Callable[..., elements.ColumnElement],
    condition_args: list[ConditionArg] | None,
    allow_bypass_rls: bool = True,
) -> str:
    """Validate and compile a custom expression into a SQL string.

    Returns the compiled SQL expression string.
    """

    condition_args_length = len(condition_args) if condition_args is not None else 0
    lambda_args_length = len(inspect.signature(expr).parameters)
    if condition_args_length != lambda_args_length:
        raise ValueError(
            f"Length mismatch for arguments. Expected {condition_args_length}, got {lambda_args_length}"
        )

    args = []
    for arg in condition_args or []:
        args.append(
            _wrap_rls_value_setting(arg.comparator_name, arg.type, arg.subquery)
        )

    clause_element = expr(*args)

    if not isinstance(clause_element.type, sqlalchemy.Boolean):
        raise TypeError("Expression does not evaluate to a Boolean value")

    if allow_bypass_rls:
        # The bypass check comes first: Postgres evaluates the arguments of
        # an OR in order and stops at the first that is true, so a session
        # with bypass_rls does not evaluate the rest of the policy (nor the
        # subqueries in it) for any row.
        clause_element = sql.or_(
            _wrap_rls_value_setting(BYPASS_RLS_SETTING, sqlalchemy.Boolean),
            clause_element,
        )

    # Compile for PostgreSQL: the generic dialect renders some types with
    # names Postgres does not have or that do not round-trip the value (e.g.
    # DateTime as DATETIME, Uuid as CHAR(32)).
    return str(
        clause_element.compile(
            dialect=_POSTGRES_DIALECT, compile_kwargs={"literal_binds": True}
        )
    )


def render_role(role: str) -> str:
    """Render a role for a ``TO`` clause, quoting it unless it is a keyword
    such as ``PUBLIC`` or ``CURRENT_USER``."""
    if role.upper() in _ROLE_KEYWORDS:
        return role.upper()
    return quote_identifier(role)


def _hashed_policy_name(
    base_name: str,
    policy_type: PolicyType,
    cmd: Command,
    expr: str,
    check_expr: str | None = None,
    roles: abc.Sequence[str] | None = None,
) -> str:
    """Append a short hash of the policy definition to ``base_name``.

    Postgres rewrites policy expressions when storing them, so the stored
    expression cannot be reliably compared to the one generated by
    SQLAlchemy.  Embedding a hash of the policy type, command, expressions
    and roles in the policy name lets us detect changes by comparing names
    alone.  The check expression and roles are only hashed when set, so
    names of policies that do not use them are unchanged.

    The base name is truncated if needed so that the resulting identifier
    fits within Postgres' identifier length limit (otherwise Postgres would
    truncate the hash away).
    """
    policy_sql = f"{policy_type.value} {cmd.value} {expr}"
    if check_expr is not None:
        policy_sql += f" WITH CHECK {check_expr}"
    if roles is not None:
        policy_sql += f" TO {', '.join(render_role(role) for role in sorted(roles))}"
    value = int.from_bytes(hashlib.sha256(policy_sql.encode("utf-8")).digest())
    base_len = len(_POLICY_HASH_ALPHABET)
    chars = []
    for _ in range(_POLICY_HASH_LENGTH):
        value, rem = divmod(value, base_len)
        chars.append(_POLICY_HASH_ALPHABET[rem])
    digest = "".join(chars)
    max_base_bytes = _MAX_IDENTIFIER_BYTES - len(digest) - 1
    base = base_name.encode("utf-8")[:max_base_bytes].decode("utf-8", "ignore")
    return f"{base}_{digest}"


class Policy(pydantic.BaseModel):
    """A single row-level security policy attached to a database table.

    ``expr`` is the ``USING`` expression, except for ``INSERT`` policies where
    it is the ``WITH CHECK`` expression.  ``check_expr`` is an optional,
    separate ``WITH CHECK`` expression for ``UPDATE`` and ``ALL`` policies;
    when it is not set, Postgres checks new rows with ``expr``.

    ``roles`` lists the roles the policy applies to (``TO ...``); ``None``
    applies it to all roles (``PUBLIC``).

    ``comparator_names`` are the context fields the policy reads, used to
    validate the context model (see ``rls.register``).

    ``allow_bypass_rls`` says whether ``expr`` lets ``bypass_rls()`` sessions
    through.  It describes ``expr`` and does not change it: ``from_sqla``
    sets it when it adds the bypass clause.

    ``plain_name`` is the name without the hash that ``from_sqla`` appends,
    used when hashes are turned off (see ``rls.register.base_wrapper``).
    """

    cmd: Command = Command.all
    expr: str
    name: str
    policy_type: PolicyType = PolicyType.permissive
    check_expr: str | None = None
    roles: tuple[str, ...] | None = None
    comparator_names: tuple[str, ...] = ()
    allow_bypass_rls: bool = False
    plain_name: str | None = None

    @pydantic.model_validator(mode="after")
    def _check_policy(self) -> typing.Self:
        if self.check_expr is not None and self.cmd not in (
            Command.all,
            Command.update,
        ):
            raise ValueError(
                f"{self.cmd.value} policies cannot have a separate check_expr; "
                "only UPDATE and ALL policies have both USING and WITH CHECK"
            )
        if self.roles is not None and not self.roles:
            raise ValueError("roles must not be empty; use None for all roles")
        return self

    @classmethod
    def from_sqla(
        cls,
        expr: typing.Callable[..., elements.ColumnElement],
        condition_args: list[ConditionArg],
        cmd: Command,
        name: str | None = None,
        allow_bypass_rls: bool = True,
        policy_type: PolicyType = PolicyType.permissive,
        check_expr: typing.Callable[..., elements.ColumnElement] | None = None,
        roles: abc.Sequence[str] | None = None,
    ) -> Policy:
        """Build a policy from a SQLAlchemy expression.

        ``check_expr`` is an optional ``WITH CHECK`` expression for ``UPDATE``
        and ``ALL`` policies.  It receives the same ``condition_args`` as
        ``expr``.

        The policy name ends with a short hash of the policy definition
        (type, command, compiled expressions and roles).  Postgres rewrites
        policy expressions when storing them, so alembic autogenerate detects
        changes by comparing policy names rather than expressions.  With
        ``rls.register.base_wrapper(Base, hash_policy_names=False)``, the
        policy is created under ``name`` itself instead.
        """
        if isinstance(roles, str):
            raise TypeError("roles must be a sequence of role names, not a string")
        compiled_expr = compile_sqla_expr(expr, condition_args, allow_bypass_rls)
        compiled_check_expr = (
            compile_sqla_expr(check_expr, condition_args, allow_bypass_rls)
            if check_expr is not None
            else None
        )
        roles_tuple = tuple(roles) if roles is not None else None
        if name is None:
            name_parts: list[str] = [policy_type.value]
            name_parts.extend(arg.comparator_name for arg in condition_args)
            name_parts.append(cmd.value)
            name = "_".join(name_parts).lower()
        hashed_name = _hashed_policy_name(
            name.lower(),
            policy_type,
            cmd,
            compiled_expr,
            check_expr=compiled_check_expr,
            roles=roles_tuple,
        )
        return cls(
            expr=compiled_expr,
            cmd=cmd,
            name=hashed_name,
            policy_type=policy_type,
            check_expr=compiled_check_expr,
            roles=roles_tuple,
            comparator_names=tuple(arg.comparator_name for arg in condition_args),
            allow_bypass_rls=allow_bypass_rls,
            plain_name=name,
        )

    @classmethod
    def from_column(
        cls,
        *path_to_column: str | Join | Step,
        condition_arg: ConditionArg,
        cmd: Command = Command.all,
        name: str | None = None,
        allow_bypass_rls: bool = True,
        policy_type: PolicyType = PolicyType.permissive,
        roles: abc.Sequence[str] | None = None,
        strategy: str = "auto",
        with_check: DeferredPolicy | abc.Sequence[DeferredPolicy] | None = None,
    ) -> DeferredPolicy:
        """Declare a policy that grants a row when a path of relationships
        leads from it to a row whose column equals a context value.

        ``path_to_column`` names relationships, starting from the model the
        policy is declared on, each one of the model the previous one leads
        to, and ends with the name of a column of the last model:
        ``from_column("patient", "practice", "providers", "id",
        condition_arg=provider_id)``.  With only a column, the policy
        compares a column of the row itself: ``from_column("id",
        condition_arg=account_id)``.

        A relationship can be given as a ``Step`` with a ``where`` condition
        on the row it leads to, and the path can start with a ``Step``
        without a relationship, a condition on the policy's own row.  A
        ``Join`` stands for a relationship the models do not declare.

        The path may read a table more than once, or come back to the
        policy's own table (a peer path, such as the other providers of a
        provider's practices).  The policy's own table is never read under
        its policies, which Postgres rejects as infinite recursion: it is
        read through a view, which needs every table of the path to be
        proven, and resolving the policy raises otherwise (see the README).

        It grants what the ``EXISTS`` subquery you would write by hand
        grants, reading every table on the way under its own policies.
        With the default ``strategy="auto"``, the library writes the
        cheapest equivalent it can prove from the declarations; see
        ``rls.paths``.  ``strategy="inline"`` always writes the subquery.

        ``with_check`` gives an ``UPDATE`` or ``ALL`` policy a different
        condition for the rows it writes (``WITH CHECK``): one policy
        declared with ``from_column``, ``from_row`` or ``delegated_access``,
        or a sequence of them that must all hold, evaluated on the new row
        instead of the path itself.  They only give a path and its
        condition: they must keep the defaults of ``cmd``, ``policy_type``,
        ``roles`` and ``name``, and have the same ``allow_bypass_rls``::

            # Providers can update the notes of their practices' patients,
            # but only leave them on patients of approved practices.
            Policy.from_column(
                "patient", "practice", "providers", "id",
                condition_arg=provider_id,
                with_check=Policy.from_column(
                    "patient",
                    Step("practice", where=lambda Practice: Practice.approved),
                    "providers", "id",
                    condition_arg=provider_id,
                ),
            )

        The new row is checked with ``with_check`` only, not with the path.

        The remaining arguments behave as in ``from_sqla``; ``name``
        defaults to ``<policy_type>_<path>_<column>_<comparator name>_<cmd>``.
        """
        from rls import paths

        if not path_to_column or not isinstance(path_to_column[-1], str):
            raise TypeError("from_column needs the name of a column last")
        if isinstance(roles, str):
            raise TypeError("roles must be a sequence of role names, not a string")
        path, filters = _split_path(path_to_column[:-1], "from_column")
        checks = _with_check(with_check, cmd, allow_bypass_rls)
        return paths.ColumnPolicy(
            path=path,
            filters=filters,
            column=path_to_column[-1],
            condition_arg=condition_arg,
            cmd=cmd,
            base_name=name,
            allow_bypass_rls=allow_bypass_rls,
            policy_type=policy_type,
            roles=tuple(roles) if roles is not None else None,
            strategy=paths.Strategy(strategy),
            with_check=checks,
        )

    @classmethod
    def from_row(
        cls,
        *path: str | Join | Step,
        where: typing.Callable[..., elements.ColumnElement],
        condition_args: abc.Sequence[ConditionArg] = (),
        cmd: Command = Command.all,
        name: str | None = None,
        allow_bypass_rls: bool = True,
        policy_type: PolicyType = PolicyType.permissive,
        roles: abc.Sequence[str] | None = None,
        strategy: str = "auto",
        with_check: DeferredPolicy | abc.Sequence[DeferredPolicy] | None = None,
    ) -> DeferredPolicy:
        """Declare a policy that grants a row when a path of relationships
        leads from it to a row for which ``where`` holds.

        ``path`` is a path as in ``from_column``, without the column.
        ``where`` is called with the mapped class of the model the path
        leads to (the policy's own model without a path) and the values of
        ``condition_args``, and returns a SQLAlchemy boolean expression, with
        the restrictions of ``Step``'s ``where``::

            # Admins can read every row.
            Policy.from_row(
                where=lambda _, provider_type: provider_type == "admin",
                condition_args=[provider_type],
                cmd=Command.select,
            )
            # Practice admins can manage the practice.
            Policy.from_row(
                "provider_practices",
                where=lambda ProviderPractice, provider_id: (
                    (ProviderPractice.provider_id == provider_id)
                    & (ProviderPractice.role == "practice_admin")
                ),
                condition_args=[provider_id],
            )

        ``from_column(*path, "column", condition_arg=arg)`` is the same as
        ``from_row(*path, where=lambda Model, arg: Model.column == arg,
        condition_args=[arg])``, and is written the same way.

        The remaining arguments, ``with_check`` included, behave as in
        ``from_column``; ``name`` defaults to
        ``<policy_type>_<path>_where_<condition_args>_<cmd>``.
        """
        from rls import paths

        if isinstance(roles, str):
            raise TypeError("roles must be a sequence of role names, not a string")
        checks = _with_check(with_check, cmd, allow_bypass_rls)
        end = Step(where=where, condition_args=condition_args)
        names, filters = _split_path(path, "from_row")
        filters = filters or tuple(() for _ in range(len(names) + 1))
        filters = (*filters[:-1], (*filters[-1], end))
        return paths.RowPolicy(
            path=names,
            filters=filters,
            cmd=cmd,
            base_name=name,
            allow_bypass_rls=allow_bypass_rls,
            policy_type=policy_type,
            roles=tuple(roles) if roles is not None else None,
            strategy=paths.Strategy(strategy),
            with_check=checks,
        )

    @classmethod
    def delegated_access(
        cls,
        *path_to_table: str | Join | Step,
        via: DeferredPolicy | None = None,
        cmd: Command = Command.all,
        name: str | None = None,
        allow_bypass_rls: bool = True,
        policy_type: PolicyType = PolicyType.permissive,
        roles: abc.Sequence[str] | None = None,
        link_policies: bool = False,
        strategy: str = "auto",
        with_check: DeferredPolicy | abc.Sequence[DeferredPolicy] | None = None,
    ) -> DeferredPolicy:
        """Declare a policy that grants a row when a path of relationships
        leads from it to a row the session can see.

        ``path_to_table`` names relationships, or gives ``Step`` objects, as
        in ``from_column``.
        Without ``via``, a row is accessible when it is related to a row
        that any of the related model's ``SELECT`` policies grants.

        ``via`` delegates through one policy of the related model only:
        pass the object returned by ``from_column`` or ``delegated_access``
        that the related model lists in its ``__rls_policies__``.  The row is
        then accessible when the related row is visible and that policy's
        path, followed from it, holds: the two paths are joined into one.
        It must be a permissive ``SELECT`` or ``ALL`` policy, and apply to
        at least the roles this one applies to.

        A new row of a many-to-many or one-to-many relationship has no links
        yet, so it never passes the policy's ``INSERT`` check: such rows can
        only be inserted with ``bypass_rls()``, or by sessions allowed by
        another ``INSERT`` policy on the table.  The links of a many-to-many
        relationship decide who can access a row, so its association table
        must have policies of its own: for a single many-to-many
        relationship, pass ``link_policies=True`` to generate them (a link
        is visible when its related row is, and can be written when both
        rows it connects are), or declare them with
        ``rls.register.table_policies``.

        The remaining arguments, ``with_check`` included, behave as in
        ``from_column``; ``name`` defaults to ``<policy_type>_<path>_<cmd>``.
        """
        from rls import paths

        path, filters = _split_path(path_to_table, "delegated_access")
        if not path:
            raise TypeError("delegated_access needs at least one relationship")
        if isinstance(roles, str):
            raise TypeError("roles must be a sequence of role names, not a string")
        if via is not None and not isinstance(via, paths._PathPolicy):
            raise TypeError(
                "via must be a policy declared with Policy.from_column, "
                "Policy.from_row or Policy.delegated_access"
            )
        if via is not None and link_policies:
            raise ValueError("link_policies cannot be combined with via")
        if link_policies and any(isinstance(item, Join) for item in path):
            raise ValueError("link_policies needs a relationship, not a Join")
        if filters and link_policies:
            raise ValueError("link_policies cannot be combined with Step conditions")
        checks = _with_check(with_check, cmd, allow_bypass_rls)
        return paths.DelegatedPolicy(
            path=path,
            filters=filters,
            via=via,
            cmd=cmd,
            base_name=name,
            allow_bypass_rls=allow_bypass_rls,
            policy_type=policy_type,
            roles=tuple(roles) if roles is not None else None,
            link_policies=link_policies,
            strategy=paths.Strategy(strategy),
            with_check=checks,
        )

    def render_policy(
        self, table_name: str, schemaname: str | None = None
    ) -> sqlalchemy.TextClause:
        """Generate a SQL CREATE POLICY statement.

        ``table_name`` and ``schemaname`` are unquoted identifiers; they, the
        policy name and the roles are quoted as needed.
        """

        # See docs here: https://www.postgresql.org/docs/current/sql-createpolicy.html
        header = (
            f"CREATE POLICY {quote_identifier(self.name)}"
            f" ON {quote_table(table_name, schemaname)}"
            f" AS {self.policy_type.value} FOR {self.cmd.value}"
        )
        if self.roles is not None:
            header += f" TO {', '.join(render_role(role) for role in self.roles)}"
        using: str | None
        check: str | None
        match self.cmd:
            case Command.select | Command.delete:
                using, check = self.expr, None
            case Command.insert:
                using, check = None, self.expr
            case Command.update | Command.all:
                # Without WITH CHECK, Postgres checks new rows with USING.
                using, check = self.expr, self.check_expr
            case _:
                raise ValueError(f'Unknown policy command "{self.cmd}"')
        clauses = []
        if using is not None:
            clauses.append(f"USING ({using})")
        if check is not None:
            clauses.append(f"WITH CHECK ({check})")
        # Escape colons so that quoted identifiers are not parsed as bind params.
        header = header.replace(":", "\\:")
        return sqlalchemy.text(" ".join([header, *clauses]))


def check_unique_policy_names(
    table_name: str,
    policies: abc.Iterable[Policy | ExternalPolicy | DeferredPolicy],
) -> None:
    """Raise ``ValueError`` if two policies on a table share a name.

    Postgres rejects that.  Names that embed a hash of the definition only
    collide if the policies are identical, plain ones whenever they are equal.
    Relationship and path policies have no name until they are resolved, so
    unresolved ones are skipped.
    """
    seen: set[str] = set()
    duplicates: set[str] = set()
    for p in policies:
        if isinstance(p, DeferredPolicy):
            continue
        if p.name in seen:
            duplicates.add(p.name)
        seen.add(p.name)
    if duplicates:
        raise ValueError(
            f"Duplicate RLS policy names on table {table_name!r}: "
            f"{sorted(duplicates)}. Remove the duplicate policies or give "
            "them different names."
        )


class ExternalPolicy(pydantic.BaseModel):
    """A row-level security policy managed outside of this package.

    List an ``ExternalPolicy`` in a model's ``__rls_policies__`` to declare
    that a policy with this name already exists on the table and is managed
    elsewhere (e.g. by hand-written migrations).  Alembic autogenerate will
    neither create nor drop it, and
    ``rls.create_policies.create_policies_no_commit`` skips it.  This allows
    an existing RLS codebase to be migrated to this package one policy at a
    time.

    ``name`` must match the policy name stored in Postgres exactly.
    """

    name: str


def _table_label(table: sql.FromClause) -> str:
    return getattr(table, "fullname", None) or str(table)


def _policy_table_column(column: sqlalchemy.Column) -> elements.ColumnElement:
    """Reference a column of the table the policy is attached to.

    A regular column would add its table to the ``FROM`` clause of the
    policy's subquery instead of referring to the row being checked.
    """
    table = typing.cast(sqlalchemy.Table, column.table)
    return sql.literal_column(
        f"{quote_table(table.name, table.schema)}.{quote_identifier(column.name)}",
        type_=column.type,
    )


def _policy_exists(
    policy_table: sql.FromClause,
    from_: sql.FromClause,
    *where: elements.ColumnElement,
) -> elements.ColumnElement:
    """``EXISTS (SELECT 1 FROM from_ WHERE where)`` in a policy of
    ``policy_table``, whose ``where`` refers to the row being checked with
    ``_policy_table_column``.

    Postgres resolves that reference, ``note.patient_id``, to the innermost
    ``FROM`` item named ``note``.  A table of the subquery with the policy
    table's name, in another schema (``archive.note``), would take it: the
    subquery would compare that table with itself instead of with the row
    being checked.  Such tables are read under an alias (``rls_1``, ...).
    Other subqueries are written as before, so their policies keep their
    names.
    """
    name = typing.cast(str, getattr(policy_table, "name", "")).lower()
    tables = [
        table
        for table in sql_util.find_tables(from_)
        if isinstance(table, sql.TableClause)
    ]
    taken = {name, *(table.name.lower() for table in tables)}
    aliases = (f"rls_{index}" for index in range(1, len(taken) + len(tables) + 1))
    for table in tables:
        if table.name.lower() != name:
            continue
        alias = next(candidate for candidate in aliases if candidate not in taken)
        adapter = sql_util.ClauseAdapter(table.alias(alias))
        from_ = adapter.traverse(from_)
        where = tuple(adapter.traverse(condition) for condition in where)
    return (
        sqlalchemy.select(sql.literal_column("1"))
        .select_from(from_)
        .where(*where)
        .exists()
    )


def _is_column_equality(
    expr: elements.ColumnElement,
    a: elements.ColumnElement,
    b: elements.ColumnElement,
) -> bool:
    """Whether ``expr`` is exactly ``a = b`` (in either order), with no
    other criteria."""
    if not isinstance(expr, elements.BinaryExpression):
        return False
    if expr.operator is not operators.eq:
        return False
    left, right = expr.left, expr.right
    return (left.compare(a) and right.compare(b)) or (
        left.compare(b) and right.compare(a)
    )


class DeferredPolicy(pydantic.BaseModel):
    """A policy declaration that depends on the model's relationships, which
    are only known once SQLAlchemy has configured the mappers.  It is turned
    into a ``Policy`` by ``resolve`` (done for you by alembic autogenerate
    and ``create_policies_no_commit``).  See ``Policy.from_column`` and
    ``Policy.delegated_access``.
    """

    model_config = pydantic.ConfigDict(frozen=True, arbitrary_types_allowed=True)

    cmd: Command = Command.all
    condition_arg: ConditionArg | None = None
    base_name: str | None = None
    allow_bypass_rls: bool = True
    policy_type: PolicyType = PolicyType.permissive
    roles: tuple[str, ...] | None = None

    @pydantic.model_validator(mode="after")
    def _check_roles(self) -> typing.Self:
        if self.roles is not None and not self.roles:
            raise ValueError("roles must not be empty; use None for all roles")
        return self

    @property
    def comparator_names(self) -> tuple[str, ...]:
        """The context fields the policy reads."""
        if self.condition_arg is None:
            return ()
        return (self.condition_arg.comparator_name,)

    @property
    def label(self) -> str:
        """Describes the declaration in error messages."""
        raise NotImplementedError

    def resolve(self, mapper: orm.Mapper) -> Policy:
        """Build the ``Policy`` for the model mapped by ``mapper``."""
        raise NotImplementedError

    def resolve_with_views(
        self, mapper: orm.Mapper
    ) -> tuple[Policy, tuple[typing.Any, ...]]:
        """Build the ``Policy`` and the ``rls.paths.PathView`` and
        ``rls.paths.PrivilegeCheck`` objects it uses, which must exist before
        it is created."""
        return self.resolve(mapper), ()

    def referenced_tables(self, mapper: orm.Mapper) -> frozenset[str]:
        """Names of the tables the policy's ``USING`` reads under their own
        policies."""
        raise NotImplementedError

    def check_referenced_tables(self, mapper: orm.Mapper) -> frozenset[str]:
        """Names of the tables the policy's separate ``WITH CHECK``, if it
        has one, reads under their own policies."""
        return frozenset()


class _RelationshipClause(DeferredPolicy):
    """The ``EXISTS`` over the table one relationship leads to, joined on
    the relationship's own join condition, which ``Policy.delegated_access``
    writes for a single relationship it cannot expand, and the generated
    policies of its association table (``link_policies=True``)."""

    relationship: str

    @property
    def label(self) -> str:
        return f"for relationship {self.relationship!r}"

    def _error(self, mapper: orm.Mapper, message: str) -> ValueError:
        return ValueError(
            f"Cannot build an RLS policy from relationship "
            f"{mapper.class_.__name__}.{self.relationship}: {message}"
        )

    def _clause(
        self, mapper: orm.Mapper
    ) -> tuple[typing.Callable[..., elements.ColumnElement], frozenset[sql.FromClause]]:
        """Return the policy expression and the tables its subquery reads."""
        prop = mapper.attrs.get(self.relationship)
        if not isinstance(prop, orm.RelationshipProperty):
            raise self._error(
                mapper,
                f"{mapper.class_.__name__} has no relationship named "
                f"{self.relationship!r} (relationships: "
                f"{sorted(mapper.relationships.keys())})",
            )
        target_mapper = prop.mapper
        if target_mapper.single and target_mapper.inherits is not None:
            # SQLAlchemy restricts such relationships to the subclass with a
            # discriminator criterion that is not part of the join
            # condition, so a policy built from the join alone would also
            # match rows of the other classes sharing the table.
            raise self._error(
                mapper,
                f"it targets {target_mapper.class_.__name__}, which uses "
                "single table inheritance, and the policy cannot include "
                "the criterion that limits rows to that class. Use "
                "Policy.from_sqla instead.",
            )
        local_table = mapper.local_table
        secondary = prop.secondary
        target_tables: set[sql.FromClause] = set(sql_util.find_tables(prop.target))
        allowed = target_tables | {local_table}
        if secondary is not None:
            allowed.add(secondary)
        for element in visitors.iterate(prop.primaryjoin):
            if isinstance(element, sqlalchemy.Column) and element.table not in allowed:
                raise self._error(
                    mapper,
                    f"its join condition uses column {element}, which is not "
                    f"on the {_table_label(local_table)!r} table the policy "
                    "is attached to. Declare the policy on the model whose "
                    "table has the relationship's columns.",
                )

        def to_policy_table(element: typing.Any, **_: typing.Any) -> typing.Any:
            if isinstance(element, sqlalchemy.Column) and element.table is local_table:
                return _policy_table_column(element)
            return None

        primaryjoin = visitors.replacement_traverse(
            prop.primaryjoin, {}, to_policy_table
        )

        def check_not_self_referential(tables: abc.Iterable[sql.FromClause]) -> None:
            if local_table in tables:
                raise self._error(
                    mapper,
                    "the relationship is self-referential, so the policy "
                    f"would have to read {_table_label(local_table)!r} from "
                    "its own policy, which Postgres rejects as infinite "
                    "recursion. Use Policy.from_sqla instead.",
                )

        # Accessible when a related row is visible to the session.
        from_: sql.FromClause = prop.target
        tables = set(target_tables)
        if secondary is not None:
            from_ = secondary.join(prop.target, prop.secondaryjoin)
            tables.add(secondary)
        check_not_self_referential(tables)

        def expression() -> elements.ColumnElement:
            return _policy_exists(local_table, from_, primaryjoin)

        return expression, frozenset(tables)

    def check(self, mapper: orm.Mapper) -> None:
        """Raise ``ValueError`` if the relationship cannot be turned into a
        policy, or if the table that decides access (the association table
        of a many-to-many relationship, otherwise the related table) has no
        RLS policies of its own."""
        _, tables = self._clause(mapper)
        prop = mapper.relationships[self.relationship]
        metadata = typing.cast(sqlalchemy.Table, mapper.local_table).metadata
        declared = metadata.info.get(_POLICIES_KEY, {})
        if prop.secondary is not None:
            if not declared.get(_table_label(prop.secondary)):
                raise self._error(
                    mapper,
                    f"the association table {_table_label(prop.secondary)!r} "
                    "has no RLS policies, so anyone who can write to it could "
                    "link rows to gain access to them. Pass link_policies=True "
                    "to generate them, or declare them with "
                    "rls.register.table_policies.",
                )
        elif not any(declared.get(_table_label(table)) for table in tables):
            raise self._error(
                mapper,
                f"{sorted(_table_label(table) for table in tables)} "
                "have no RLS policies, so every row with a related row "
                "would be accessible. Declare __rls_policies__ on the "
                "related model.",
            )

    def link_table_policies(
        self, mapper: orm.Mapper
    ) -> tuple[str, list[Policy], frozenset[str], RowVisibleFunction]:
        """Build the policies of the association table of a many-to-many
        relationship (``link_policies=True``).

        Returns the association table's name, its policies, the names of the
        tables its ``SELECT`` policy reads, and the helper function its
        other policies call.
        """
        # Validates the relationship.
        self._clause(mapper)
        prop = mapper.relationships[self.relationship]
        secondary = prop.secondary
        if secondary is None or prop.secondaryjoin is None:
            raise self._error(
                mapper,
                "link_policies is only supported for many-to-many "
                "relationships, which have an association (secondary) table.",
            )
        pairs = prop.synchronize_pairs
        secondary_pairs = prop.secondary_synchronize_pairs or []
        if (
            len(pairs) != 1
            or len(secondary_pairs) != 1
            or pairs[0][0].table is not mapper.local_table
        ):
            raise self._error(
                mapper,
                "link_policies needs a relationship that joins each side to "
                "the association table on a single column. Declare the "
                "association table's policies with "
                "rls.register.table_policies instead.",
            )
        source_key, link_source = pairs[0]
        source_table = typing.cast(sqlalchemy.Table, source_key.table)

        def link_column(element: typing.Any, **_: typing.Any) -> typing.Any:
            if isinstance(element, sqlalchemy.Column) and element.table is secondary:
                return _policy_table_column(element)
            return None

        secondaryjoin: elements.ColumnElement = visitors.replacement_traverse(
            prop.secondaryjoin, {}, link_column
        )
        target_tables = frozenset(sql_util.find_tables(prop.target))

        def target_visible() -> elements.ColumnElement:
            return _policy_exists(secondary, prop.target, secondaryjoin)

        function = RowVisibleFunction(
            table_name=source_table.name,
            column_name=source_key.name,
            key_type=source_key.type.compile(dialect=_POSTGRES_DIALECT),
            schemaname=source_table.schema,
        )

        def both_visible() -> elements.ColumnElement:
            # The function's name is rendered as created, since SQLAlchemy
            # would not quote a mixed-case schema name.
            link_column_sql = _policy_table_column(
                typing.cast(sqlalchemy.Column, link_source)
            ).compile(dialect=_POSTGRES_DIALECT)
            source_visible = sql.literal_column(
                f"{function.qualified_name}({link_column_sql})",
                type_=sqlalchemy.Boolean,
            )
            return sql.and_(source_visible, target_visible())

        base_name = f"link_{source_table.name}_{self.relationship}"
        link_policies = [
            Policy.from_sqla(
                expr=expr,
                condition_args=[],
                cmd=cmd,
                name=f"{base_name}_{cmd.value}".lower(),
                allow_bypass_rls=self.allow_bypass_rls,
                roles=self.roles,
            )
            for cmd, expr in (
                (Command.select, target_visible),
                (Command.insert, both_visible),
                (Command.update, both_visible),
                (Command.delete, both_visible),
            )
        ]
        return (
            _table_label(secondary),
            link_policies,
            frozenset(_table_label(table) for table in target_tables),
            function,
        )

    def referenced_tables(self, mapper: orm.Mapper) -> frozenset[str]:
        """Names of the tables read by the policy's subquery, if any."""
        return frozenset(_table_label(table) for table in self._clause(mapper)[1])


def _check_no_recursion(
    relationship_policies: abc.Mapping[
        str, abc.Sequence[tuple[DeferredPolicy, orm.Mapper]]
    ],
    link_reads: abc.Mapping[str, abc.Set[str]] | None = None,
) -> None:
    """Raise ``ValueError`` if relationship or path policies read each
    other's tables in a cycle, which Postgres rejects when the tables are
    queried.

    Only the ``USING`` of ``SELECT`` and ``ALL`` policies applies to the
    rows a policy's subquery reads, so only those can form a cycle.  A
    separate ``WITH CHECK`` is only evaluated on the rows written to its own
    table, but Postgres rejects it too if a table it reads reads that table
    back: so its reads start a path through the ``USING`` reads, which
    must not lead back to its table.  ``link_reads`` are the tables read by
    the generated ``SELECT`` policies of association tables.
    """
    reads: dict[str, set[str]] = {
        table_name: set(tables) for table_name, tables in (link_reads or {}).items()
    }
    for table_name, entries in relationship_policies.items():
        for relationship_policy, mapper in entries:
            if relationship_policy.cmd in (Command.select, Command.all):
                reads.setdefault(table_name, set()).update(
                    relationship_policy.referenced_tables(mapper)
                )

    # Tables whose reads have been fully explored and are known to be
    # acyclic, so shared dependencies are only explored once.
    done: set[str] = set()

    def visit(table_name: str, path: tuple[str, ...]) -> None:
        if table_name in done:
            return
        if table_name in path:
            cycle = [*path[path.index(table_name) :], table_name]
            raise ValueError(
                "RLS relationship or path policies read each other's tables in a "
                f"cycle ({' -> '.join(cycle)}), which Postgres rejects as "
                "infinite recursion. Derive the policies in one direction "
                "only, e.g. from the child to its parent."
            )
        for other in sorted(reads.get(table_name, ())):
            visit(other, (*path, table_name))
        done.add(table_name)

    for table_name in sorted(reads):
        visit(table_name, ())

    for table_name, entries in relationship_policies.items():
        checked: set[str] = set()
        for relationship_policy, mapper in entries:
            checked |= relationship_policy.check_referenced_tables(mapper)
        reached: set[str] = set()
        pending = sorted(checked)
        while pending:
            other = pending.pop()
            if other == table_name:
                raise ValueError(
                    f"An RLS with_check policy of {table_name!r} reads "
                    f"{sorted(checked)}, whose policies read {table_name!r} "
                    "back, which Postgres rejects as infinite recursion when "
                    f"rows of {table_name!r} are written. Derive the policies "
                    "in one direction only, e.g. from the child to its parent."
                )
            if other in reached:
                continue
            reached.add(other)
            pending.extend(sorted(reads.get(other, ())))


def has_resolved_state(metadata: sqlalchemy.MetaData, table_name: str) -> bool:
    """Whether resolving the deferred policies of ``table_name`` left
    generated link policies, helper functions or views behind, which
    resolving it again (even without deferred policies) removes."""
    return any(
        table_name in metadata.info.get(key, {})
        for key in (
            _GENERATED_LINK_POLICIES_KEY,
            _ROW_VISIBLE_FUNCTIONS_KEY,
            PATH_VIEWS_KEY,
        )
    )


def names_are_hashed(metadata: sqlalchemy.MetaData) -> bool:
    """Whether the policies of ``metadata`` are created under names that end
    with a hash of their definition (see ``rls.register.base_wrapper``)."""
    return metadata.info.get(HASH_POLICY_NAMES_KEY, True)


def _with_plain_name(p: Policy | ExternalPolicy) -> Policy | ExternalPolicy:
    """Return ``p`` under its name without a hash, if it has one."""
    if isinstance(p, ExternalPolicy) or p.plain_name is None:
        return p
    # Postgres truncates longer names, so they would never match the
    # database's.
    name = p.plain_name.encode("utf-8")[:_MAX_IDENTIFIER_BYTES]
    return p.model_copy(update={"name": name.decode("utf-8", "ignore")})


def _bypass_gap_policies(
    policies: abc.Sequence[Policy | ExternalPolicy],
) -> list[Policy]:
    """Return policies that let ``bypass_rls()`` sessions run the commands
    that no permissive policy in ``policies`` covers.

    Postgres rejects a command without a permissive policy, and the bypass
    clause is only part of the declared policies, so a table with only a
    ``SELECT`` policy would otherwise be read-only for those sessions too.

    A permissive policy with ``allow_bypass_rls=False`` covers its command:
    it opted out, which another policy must not undo.  The result is limited
    to the roles of the policies that allow bypass, and is empty if none
    does.
    """
    declared = [p for p in policies if isinstance(p, Policy)]
    bypassable = [p for p in declared if p.allow_bypass_rls]
    if not bypassable:
        return []
    covered = {p.cmd for p in declared if p.policy_type is PolicyType.permissive}
    if Command.all in covered:
        return []
    gaps = (
        [cmd for cmd in Command if cmd is not Command.all and cmd not in covered]
        if covered
        else [Command.all]
    )
    # None stands for every role, so one policy without roles covers them all.
    for_everyone = any(p.roles is None for p in bypassable)
    roles = sorted({role for p in bypassable for role in p.roles or ()})
    return [
        Policy.from_sqla(
            # No session passes the expression, so only the bypass clause does.
            expr=lambda: sql.false(),
            condition_args=[],
            cmd=cmd,
            name=f"bypass_rls_{cmd.value.lower()}",
            roles=None if for_everyone else roles,
        )
        for cmd in gaps
    ]


def resolved_policies(
    metadata: sqlalchemy.MetaData,
) -> dict[str, list[Policy | ExternalPolicy]]:
    """Return the policies to create for ``metadata``, keyed by table name.

    These are the registered policies, with the ones declared with
    ``Policy.from_column``, ``Policy.from_row`` or ``Policy.delegated_access``
    resolved (see ``_resolve_policies``), and the policies that let
    ``bypass_rls()`` sessions run the commands they leave out.  They have the
    names they are created under, with or without a hash.
    """
    resolved = {
        table_name: [*policies, *_bypass_gap_policies(policies)]
        for table_name, policies in _resolve_policies(metadata).items()
    }
    if names_are_hashed(metadata):
        return resolved
    return {
        table_name: [_with_plain_name(p) for p in policies]
        for table_name, policies in resolved.items()
    }


def _resolve_policies(
    metadata: sqlalchemy.MetaData,
) -> dict[str, list[Policy | ExternalPolicy]]:
    """Resolve the deferred policies registered on ``metadata``, which
    configures the mappers of their registry, and return all the registered
    policies.  The result is stored, so they are only resolved once."""
    policies = metadata.info[_POLICIES_KEY]
    pending: dict[str, orm.Mapper] = metadata.info.get(RELATIONSHIP_MAPPERS_KEY, {})
    if pending:
        # Proofs read the terms of every table on every path; they only
        # hold while the declarations do, so the memo lasts one pass.
        metadata.info[TERMS_CACHE_KEY] = {}
        try:
            # Only configure the registries involved, so that unrelated models
            # elsewhere in the process cannot make this fail.
            for registry in {mapper.registry for mapper in pending.values()}:
                registry.configure(cascade=True)
            # Generate the policies of association tables first, so that the
            # relationship policies find them.  They are kept apart from the
            # declared policies, so that resolving again (e.g. after the base is
            # registered again) replaces them instead of adding them twice.
            generated_by: dict[str, dict[str, list[Policy]]] = metadata.info.setdefault(
                _GENERATED_LINK_POLICIES_KEY, {}
            )
            new_generated: dict[str, dict[str, list[Policy]]] = {}
            link_reads: dict[str, set[str]] = {}
            new_functions: dict[str, dict[str, RowVisibleFunction]] = {}
            for table_name, mapper in pending.items():
                for p in policies[table_name]:
                    if isinstance(p, DeferredPolicy) and getattr(
                        p, "link_policies", False
                    ):
                        link_table, generated, reads, function = typing.cast(
                            typing.Any, p
                        ).link_table_policies(mapper)
                        new_generated.setdefault(table_name, {}).setdefault(
                            link_table, []
                        ).extend(generated)
                        link_reads.setdefault(link_table, set()).update(reads)
                        new_functions.setdefault(table_name, {})[
                            function.qualified_name
                        ] = function
            # The association tables' policies without the ones previously
            # generated for the tables being resolved, plus the new ones.
            link_tables = {
                link_table
                for table_name in pending
                for by_table in (
                    generated_by.get(table_name, {}),
                    new_generated.get(table_name, {}),
                )
                for link_table in by_table
            }
            link_table_policies: dict[str, list[Policy | ExternalPolicy]] = {}
            for link_table in link_tables:
                stale = {
                    id(p)
                    for table_name in pending
                    for p in generated_by.get(table_name, {}).get(link_table, [])
                }
                combined = [
                    p for p in policies.get(link_table, []) if id(p) not in stale
                ]
                for by_table in new_generated.values():
                    combined.extend(by_table.get(link_table, []))
                check_unique_policy_names(link_table, combined)
                link_table_policies[link_table] = combined
            # The relationship policies check that the association tables have
            # policies, so the new ones are put in place while they resolve, and
            # the previous ones restored if anything fails.
            missing = object()
            previous = {
                link_table: policies.get(link_table, missing)
                for link_table in link_table_policies
            }
            policies.update(link_table_policies)
            try:
                _check_no_recursion(
                    {
                        table_name: [
                            (p, mapper)
                            for p in policies[table_name]
                            if isinstance(p, DeferredPolicy)
                        ]
                        for table_name, mapper in pending.items()
                    },
                    link_reads,
                )
                resolved: dict[str, list[Policy | ExternalPolicy]] = {}
                new_views: dict[str, dict[str, typing.Any]] = {}
                for table_name, mapper in pending.items():
                    table_policies: list[Policy | ExternalPolicy] = []
                    for p in policies[table_name]:
                        if isinstance(p, DeferredPolicy):
                            resolved_policy, views = p.resolve_with_views(mapper)
                            for view in views:
                                new_views.setdefault(table_name, {})[
                                    view.qualified_name
                                ] = view
                            table_policies.append(resolved_policy)
                        else:
                            table_policies.append(p)
                    resolved[table_name] = table_policies
                for table_name, table_policies in resolved.items():
                    check_unique_policy_names(table_name, table_policies)
            except Exception:
                for link_table, old in previous.items():
                    if old is missing:
                        policies.pop(link_table, None)
                    else:
                        policies[link_table] = old
                raise
            # Everything is valid: store the result.
            modes = metadata.info.setdefault("rls_modes", {})
            for link_table, combined in link_table_policies.items():
                if combined:
                    modes.setdefault(link_table, DEFAULT_RLS_MODE)
                else:
                    policies.pop(link_table, None)
            functions_by = metadata.info.setdefault(_ROW_VISIBLE_FUNCTIONS_KEY, {})
            views_by = metadata.info.setdefault(PATH_VIEWS_KEY, {})
            for table_name in pending:
                generated_by.pop(table_name, None)
                functions_by.pop(table_name, None)
                views_by.pop(table_name, None)
            generated_by.update(new_generated)
            functions_by.update(new_functions)
            views_by.update(new_views)
            policies.update(resolved)
            pending.clear()
        finally:
            metadata.info.pop(TERMS_CACHE_KEY, None)
    return policies
