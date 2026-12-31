import os
import typing

import sqlalchemy as sa
from alembic import autogenerate
from alembic import operations as alembic_operations
from alembic.autogenerate import api as autogenerate_api
from alembic.operations import ops as migrate_ops
from alembic.util import DispatchPriority

from . import paths
from . import policy

SUPPRESS_ALEMBIC_GENERATION_ENV_VAR = "RLS_SUPPRESS_ALEMBIC_GENERATION"
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})

# The policy autogenerate creates, and rolls back, to see how Postgres stores
# a declared one.
_COMPARISON_POLICY_NAME = "rls_autogenerate_comparison"

# Errors of a policy that uses a table, column, function, type, enum value or
# schema that does not exist (yet), or whose type is different: Postgres reads
# a literal as the type of the column it is compared to.
_MISSING_OBJECT_SQLSTATES = frozenset(
    {
        "22003",  # numeric_value_out_of_range
        "22007",  # invalid_datetime_format
        "22008",  # datetime_field_overflow
        "22P02",  # invalid_text_representation
        "3F000",  # invalid_schema_name
        "42P01",  # undefined_table
        "42703",  # undefined_column
        "42704",  # undefined_object
        "42804",  # datatype_mismatch
        "42809",  # wrong_object_type
        "42846",  # cannot_coerce
        "42883",  # undefined_function
    }
)


def alembic_generation_suppressed() -> bool:
    """Return whether RLS alembic autogenerate is disabled by the environment.

    Set ``RLS_SUPPRESS_ALEMBIC_GENERATION`` to ``1``, ``true``, ``yes`` or
    ``on`` (case-insensitive) to stop autogenerate from emitting any RLS
    operations, e.g. while migrating an existing RLS codebase.
    """
    value = os.environ.get(SUPPRESS_ALEMBIC_GENERATION_ENV_VAR, "")
    return value.strip().lower() in _TRUTHY_ENV_VALUES


@alembic_operations.Operations.register_operation("enable_rls")
class EnableRlsOp(alembic_operations.MigrateOperation):
    """Enable RowLevelSecurity, forcing it unless ``force`` is False.

    ``previously_enabled`` and ``previously_forced`` record the table's state
    before the operation, when autogenerate knows it, so that the reverse
    operation restores that state rather than disabling RLS.
    """

    def __init__(
        self,
        tablename: str,
        schemaname: str | None = None,
        force: bool = True,
        previously_enabled: bool = False,
        previously_forced: bool = False,
    ) -> None:
        self.tablename = tablename
        self.schemaname = schemaname
        self.force = force
        self.previously_enabled = previously_enabled
        self.previously_forced = previously_forced

    @classmethod
    def enable_rls(
        cls,
        operations: alembic_operations.Operations,
        tablename: str,
        **kw: typing.Any,
    ) -> None:
        op = EnableRlsOp(tablename, **kw)
        operations.invoke(op)

    def reverse(self) -> EnableRlsOp | DisableRlsOp:
        # only needed to support autogenerate
        if self.previously_enabled:
            return EnableRlsOp(
                self.tablename,
                schemaname=self.schemaname,
                force=self.previously_forced,
                previously_enabled=True,
                previously_forced=self.force,
            )
        return DisableRlsOp(
            self.tablename, schemaname=self.schemaname, previously_forced=self.force
        )


@alembic_operations.Operations.register_operation("disable_rls")
class DisableRlsOp(alembic_operations.MigrateOperation):
    """Disable RowLevelSecurity.

    ``previously_forced`` records whether the table forced RLS before the
    operation, so that the reverse operation restores it as it was.
    """

    def __init__(
        self,
        tablename: str,
        schemaname: str | None = None,
        previously_forced: bool = True,
    ) -> None:
        self.tablename = tablename
        self.schemaname = schemaname
        self.previously_forced = previously_forced

    @classmethod
    def disable_rls(
        cls,
        operations: alembic_operations.Operations,
        tablename: str,
        **kw: typing.Any,
    ) -> None:
        op = DisableRlsOp(tablename, **kw)
        operations.invoke(op)

    def reverse(self) -> EnableRlsOp:
        # only needed to support autogenerate
        return EnableRlsOp(
            self.tablename,
            schemaname=self.schemaname,
            force=self.previously_forced,
        )


class _RowVisibleFunctionOp(alembic_operations.MigrateOperation):
    """Base class of the operations on the helper functions used by the
    generated policies of association tables (see
    ``policy.RowVisibleFunction``)."""

    def __init__(
        self,
        table_name: str,
        column_name: str,
        key_type: str,
        schemaname: str | None = None,
    ) -> None:
        self.table_name = table_name
        self.column_name = column_name
        self.key_type = key_type
        self.schemaname = schemaname

    def _kwargs(self) -> dict[str, typing.Any]:
        return {
            "table_name": self.table_name,
            "column_name": self.column_name,
            "key_type": self.key_type,
            "schemaname": self.schemaname,
        }

    def to_function(self) -> policy.RowVisibleFunction:
        return policy.RowVisibleFunction(**self._kwargs())

    @classmethod
    def from_function(
        cls, function: policy.RowVisibleFunction, **kw: typing.Any
    ) -> typing.Self:
        return cls(
            table_name=function.table_name,
            column_name=function.column_name,
            key_type=function.key_type,
            schemaname=function.schemaname,
            **kw,
        )


@alembic_operations.Operations.register_operation("create_rls_row_visible_function")
class CreateRowVisibleFunctionOp(_RowVisibleFunctionOp):
    """Create (or replace) the helper function that checks whether the
    session can see a row of ``table_name``.

    ``replaces`` records whether the function already existed, so that the
    reverse operation only drops a function this one created.
    """

    def __init__(
        self,
        table_name: str,
        column_name: str,
        key_type: str,
        schemaname: str | None = None,
        replaces: bool = False,
    ) -> None:
        super().__init__(table_name, column_name, key_type, schemaname)
        self.replaces = replaces

    @classmethod
    def create_rls_row_visible_function(
        cls,
        operations: alembic_operations.Operations,
        table_name: str,
        column_name: str,
        key_type: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(
            CreateRowVisibleFunctionOp(table_name, column_name, key_type, **kw)
        )

    def reverse(self) -> CreateRowVisibleFunctionOp | DropRowVisibleFunctionOp:
        # The previous version of a replaced function is not known, so the
        # function is left in place.
        if self.replaces:
            return CreateRowVisibleFunctionOp(**self._kwargs(), replaces=True)
        return DropRowVisibleFunctionOp(**self._kwargs())


@alembic_operations.Operations.register_operation("drop_rls_row_visible_function")
class DropRowVisibleFunctionOp(_RowVisibleFunctionOp):
    """Drop the helper function that checks whether the session can see a
    row of ``table_name``."""

    @classmethod
    def drop_rls_row_visible_function(
        cls,
        operations: alembic_operations.Operations,
        table_name: str,
        column_name: str,
        key_type: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(
            DropRowVisibleFunctionOp(table_name, column_name, key_type, **kw)
        )

    def reverse(self) -> CreateRowVisibleFunctionOp:
        return CreateRowVisibleFunctionOp(**self._kwargs())


@alembic_operations.Operations.implementation_for(CreateRowVisibleFunctionOp)
def create_rls_row_visible_function(
    operations: alembic_operations.Operations,
    operation: CreateRowVisibleFunctionOp,
) -> None:
    operations.execute(_escape_colons(operation.to_function().create_sql))


@alembic_operations.Operations.implementation_for(DropRowVisibleFunctionOp)
def drop_rls_row_visible_function(
    operations: alembic_operations.Operations,
    operation: DropRowVisibleFunctionOp,
) -> None:
    operations.execute(_escape_colons(operation.to_function().drop_sql))


class _PathViewOp(alembic_operations.MigrateOperation):
    """Base class of the operations on the views read by path policies (see
    ``rls.paths.PathView``).  ``definition`` is the view's query, so that
    each operation can be reversed without the models."""

    def __init__(
        self, name: str, definition: str, schemaname: str | None = None
    ) -> None:
        self.name = name
        self.definition = definition
        self.schemaname = schemaname

    def _kwargs(self) -> dict[str, typing.Any]:
        return {
            "name": self.name,
            "definition": self.definition,
            "schemaname": self.schemaname,
        }

    def to_view(self) -> paths.PathView:
        return paths.PathView(self.name, self.schemaname, self.definition)

    @classmethod
    def from_view(cls, view: paths.PathView) -> typing.Self:
        return cls(view.name, view.definition, schemaname=view.schemaname)


@alembic_operations.Operations.register_operation("create_rls_path_view")
class CreatePathViewOp(_PathViewOp):
    """Create the view of a path policy, and grant ``SELECT`` on it."""

    @classmethod
    def create_rls_path_view(
        cls,
        operations: alembic_operations.Operations,
        name: str,
        definition: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(CreatePathViewOp(name, definition, **kw))

    def reverse(self) -> DropPathViewOp:
        return DropPathViewOp(**self._kwargs())

    def to_diff_tuple(self) -> tuple:
        return ("create_rls_path_view", self.schemaname, self.name)


@alembic_operations.Operations.register_operation("drop_rls_path_view")
class DropPathViewOp(_PathViewOp):
    """Drop the view of a path policy."""

    @classmethod
    def drop_rls_path_view(
        cls,
        operations: alembic_operations.Operations,
        name: str,
        definition: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(DropPathViewOp(name, definition, **kw))

    def reverse(self) -> CreatePathViewOp:
        return CreatePathViewOp(**self._kwargs())

    def to_diff_tuple(self) -> tuple:
        return ("drop_rls_path_view", self.schemaname, self.name)


@alembic_operations.Operations.implementation_for(CreatePathViewOp)
def create_rls_path_view(
    operations: alembic_operations.Operations, operation: CreatePathViewOp
) -> None:
    for statement in operation.to_view().create_sql:
        operations.execute(_escape_colons(statement))


@alembic_operations.Operations.implementation_for(DropPathViewOp)
def drop_rls_path_view(
    operations: alembic_operations.Operations, operation: DropPathViewOp
) -> None:
    operations.execute(_escape_colons(operation.to_view().drop_sql))


class _PrivilegeCheckOp(alembic_operations.MigrateOperation):
    """Base class of the operations on the function that path policies and
    their views call to check privileges (see ``rls.paths.PrivilegeCheck``).
    ``body`` is its PL/pgSQL body, so that each operation can be reversed
    without the models."""

    def __init__(self, name: str, body: str, schemaname: str | None = None) -> None:
        self.name = name
        self.body = body
        self.schemaname = schemaname

    def _kwargs(self) -> dict[str, typing.Any]:
        return {"name": self.name, "body": self.body, "schemaname": self.schemaname}

    def to_check(self) -> paths.PrivilegeCheck:
        return paths.PrivilegeCheck(self.name, self.schemaname, self.body)

    @classmethod
    def from_check(cls, check: paths.PrivilegeCheck) -> typing.Self:
        return cls(check.name, check.body, schemaname=check.schemaname)


@alembic_operations.Operations.register_operation("create_rls_privilege_check")
class CreatePrivilegeCheckOp(_PrivilegeCheckOp):
    """Create the privilege check function of path policies."""

    @classmethod
    def create_rls_privilege_check(
        cls,
        operations: alembic_operations.Operations,
        name: str,
        body: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(CreatePrivilegeCheckOp(name, body, **kw))

    def reverse(self) -> DropPrivilegeCheckOp:
        return DropPrivilegeCheckOp(**self._kwargs())

    def to_diff_tuple(self) -> tuple:
        return ("create_rls_privilege_check", self.schemaname, self.name)


@alembic_operations.Operations.register_operation("drop_rls_privilege_check")
class DropPrivilegeCheckOp(_PrivilegeCheckOp):
    """Drop the privilege check function of path policies."""

    @classmethod
    def drop_rls_privilege_check(
        cls,
        operations: alembic_operations.Operations,
        name: str,
        body: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(DropPrivilegeCheckOp(name, body, **kw))

    def reverse(self) -> CreatePrivilegeCheckOp:
        return CreatePrivilegeCheckOp(**self._kwargs())

    def to_diff_tuple(self) -> tuple:
        return ("drop_rls_privilege_check", self.schemaname, self.name)


@alembic_operations.Operations.implementation_for(CreatePrivilegeCheckOp)
def create_rls_privilege_check(
    operations: alembic_operations.Operations, operation: CreatePrivilegeCheckOp
) -> None:
    for statement in operation.to_check().create_sql:
        operations.execute(_escape_colons(statement))


@alembic_operations.Operations.implementation_for(DropPrivilegeCheckOp)
def drop_rls_privilege_check(
    operations: alembic_operations.Operations, operation: DropPrivilegeCheckOp
) -> None:
    operations.execute(_escape_colons(operation.to_check().drop_sql))


def _qualified_name(tablename: str, schemaname: str | None) -> str:
    return f"{schemaname}.{tablename}" if schemaname is not None else tablename


def _ddl_table_name(tablename: str, schemaname: str | None) -> str:
    """Quote a table name for use in DDL passed to ``operations.execute``.

    Colons are escaped since Alembic wraps string statements in ``text()``.
    """
    return _escape_colons(policy.quote_table(tablename, schemaname))


def _escape_colons(sql: str) -> str:
    return sql.replace(":", "\\:")


@alembic_operations.Operations.implementation_for(EnableRlsOp)
def enable_rls(
    operations: alembic_operations.Operations, operation: EnableRlsOp
) -> None:
    name = _ddl_table_name(operation.tablename, operation.schemaname)
    operations.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
    # Table owners bypass RLS unless it is forced.  Migrations usually run as
    # the table owner, which is often the same role the application uses.
    if operation.force:
        operations.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
    else:
        operations.execute(f"ALTER TABLE {name} NO FORCE ROW LEVEL SECURITY")


@alembic_operations.Operations.implementation_for(DisableRlsOp)
def disable_rls(
    operations: alembic_operations.Operations, operation: DisableRlsOp
) -> None:
    name = _ddl_table_name(operation.tablename, operation.schemaname)
    operations.execute(f"ALTER TABLE {name} NO FORCE ROW LEVEL SECURITY")
    operations.execute(f"ALTER TABLE {name} DISABLE ROW LEVEL SECURITY")


class RLSOp(typing.Protocol):
    """Protocol describing the RLS-specific operations added to Alembic's ``op`` object.

    Use ``cast(RLSOp, op)`` inside generated migration files to get fully-typed
    access to these operations without ``# type: ignore`` suppressions.
    """

    def enable_rls(
        self,
        tablename: str,
        schemaname: str | None = None,
        force: bool = True,
        **kw: typing.Any,
    ) -> None: ...

    def disable_rls(self, tablename: str, **kw: typing.Any) -> None: ...

    def create_rls_row_visible_function(
        self,
        table_name: str,
        column_name: str,
        key_type: str,
        schemaname: str | None = None,
        replaces: bool = False,
    ) -> None: ...

    def drop_rls_row_visible_function(
        self,
        table_name: str,
        column_name: str,
        key_type: str,
        schemaname: str | None = None,
    ) -> None: ...

    def create_rls_path_view(
        self, name: str, definition: str, schemaname: str | None = None
    ) -> None: ...

    def drop_rls_path_view(
        self, name: str, definition: str, schemaname: str | None = None
    ) -> None: ...

    def create_rls_privilege_check(
        self, name: str, body: str, schemaname: str | None = None
    ) -> None: ...

    def drop_rls_privilege_check(
        self, name: str, body: str, schemaname: str | None = None
    ) -> None: ...

    def create_policy(
        self,
        table_name: str,
        policy_name: str,
        policy_type: str,
        cmd: str,
        expr: str,
        schemaname: str | None = None,
        check_expr: str | None = None,
        roles: typing.Sequence[str] | None = None,
        **kw: typing.Any,
    ) -> None: ...

    def drop_policy(
        self,
        table_name: str,
        policy_name: str,
        policy_type: str,
        cmd: str,
        expr: str,
        schemaname: str | None = None,
        check_expr: str | None = None,
        roles: typing.Sequence[str] | None = None,
        **kw: typing.Any,
    ) -> None: ...


def _add_rls_imports(autogen_context: autogenerate_api.AutogenContext) -> None:
    """Inject the imports needed to use ``typing.cast(alembic_ops.RLSOp, op)`` in a migration file."""
    autogen_context.imports.add("import typing")
    autogen_context.imports.add("from rls import alembic_ops")


def _render_schemaname(schemaname: str | None) -> str:
    return f", schemaname={schemaname!r}" if schemaname is not None else ""


@autogenerate.renderers.dispatch_for(EnableRlsOp)
def render_enable_rls(
    autogen_context: autogenerate_api.AutogenContext, op: EnableRlsOp
) -> str:
    _add_rls_imports(autogen_context)
    return (
        f"typing.cast(alembic_ops.RLSOp, op).enable_rls({op.tablename!r}"
        f"{_render_schemaname(op.schemaname)}"
        f"{'' if op.force else ', force=False'})"
    )


@autogenerate.renderers.dispatch_for(DisableRlsOp)
def render_disable_rls(
    autogen_context: autogenerate_api.AutogenContext, op: DisableRlsOp
) -> str:
    _add_rls_imports(autogen_context)
    return (
        f"typing.cast(alembic_ops.RLSOp, op).disable_rls({op.tablename!r}"
        f"{_render_schemaname(op.schemaname)})"
    )


def _render_function_op(name: str, op: _RowVisibleFunctionOp, *extra: str) -> str:
    args = [repr(op.table_name), repr(op.column_name), repr(op.key_type)]
    if op.schemaname is not None:
        args.append(f"schemaname={op.schemaname!r}")
    args.extend(extra)
    return f"typing.cast(alembic_ops.RLSOp, op).{name}({', '.join(args)})"


@autogenerate.renderers.dispatch_for(CreateRowVisibleFunctionOp)
def render_create_rls_row_visible_function(
    autogen_context: autogenerate_api.AutogenContext,
    op: CreateRowVisibleFunctionOp,
) -> str:
    _add_rls_imports(autogen_context)
    extra = ("replaces=True",) if op.replaces else ()
    return _render_function_op("create_rls_row_visible_function", op, *extra)


@autogenerate.renderers.dispatch_for(DropRowVisibleFunctionOp)
def render_drop_rls_row_visible_function(
    autogen_context: autogenerate_api.AutogenContext,
    op: DropRowVisibleFunctionOp,
) -> str:
    _add_rls_imports(autogen_context)
    return _render_function_op("drop_rls_row_visible_function", op)


def _render_path_view_op(name: str, op: _PathViewOp) -> str:
    return (
        f"typing.cast(alembic_ops.RLSOp, op).{name}({op.name!r}, {op.definition!r}"
        f"{_render_schemaname(op.schemaname)})"
    )


@autogenerate.renderers.dispatch_for(CreatePathViewOp)
def render_create_rls_path_view(
    autogen_context: autogenerate_api.AutogenContext, op: CreatePathViewOp
) -> str:
    _add_rls_imports(autogen_context)
    return _render_path_view_op("create_rls_path_view", op)


@autogenerate.renderers.dispatch_for(DropPathViewOp)
def render_drop_rls_path_view(
    autogen_context: autogenerate_api.AutogenContext, op: DropPathViewOp
) -> str:
    _add_rls_imports(autogen_context)
    return _render_path_view_op("drop_rls_path_view", op)


def _render_privilege_check_op(name: str, op: _PrivilegeCheckOp) -> str:
    return (
        f"typing.cast(alembic_ops.RLSOp, op).{name}({op.name!r}, {op.body!r}"
        f"{_render_schemaname(op.schemaname)})"
    )


@autogenerate.renderers.dispatch_for(CreatePrivilegeCheckOp)
def render_create_rls_privilege_check(
    autogen_context: autogenerate_api.AutogenContext, op: CreatePrivilegeCheckOp
) -> str:
    _add_rls_imports(autogen_context)
    return _render_privilege_check_op("create_rls_privilege_check", op)


@autogenerate.renderers.dispatch_for(DropPrivilegeCheckOp)
def render_drop_rls_privilege_check(
    autogen_context: autogenerate_api.AutogenContext, op: DropPrivilegeCheckOp
) -> str:
    _add_rls_imports(autogen_context)
    return _render_privilege_check_op("drop_rls_privilege_check", op)


def _schema_expr(schemaname: str | None) -> typing.Any:
    """Return the schema to look a table up in.

    Unqualified tables live in the connection's ``current_schema()`` (the
    first existing schema on its ``search_path``), not necessarily ``public``.
    """
    return schemaname if schemaname is not None else sa.func.current_schema()


def _roles_from_db(roles: typing.Sequence[str] | None) -> tuple[str, ...] | None:
    """Return the roles of a stored policy, or None if it applies to PUBLIC."""
    if not roles or list(roles) == ["public"]:
        return None
    return tuple(roles)


def check_rls_policies(
    conn: sa.Connection, schemaname: str | None, tablename: str
) -> list[policy.Policy]:
    """Retrieve all RLS policies applied to a table from the database."""
    columns = ["policyname", "permissive", "cmd", "roles", "qual", "with_check"]
    query: sa.Select = (
        sa.select(*[sa.column(c) for c in columns])
        .select_from(sa.table("pg_policies"))
        .where(sa.column("schemaname") == _schema_expr(schemaname))
        .where(sa.column("tablename") == tablename)
    )
    result = conn.execute(query).fetchall()

    policies = []
    for row in result:
        policy_data = dict(zip(columns, row))
        cmd = policy.Command(policy_data["cmd"])
        policy_type = policy.PolicyType(policy_data["permissive"])
        qual = policy_data["qual"]
        with_check = policy_data["with_check"]
        # Postgres ignores a policy where it lacks the expression that applies:
        # a permissive one then allows no rows, a restrictive one all of them.
        missing = "false" if policy_type == policy.PolicyType.permissive else "true"
        if cmd == policy.Command.insert:
            expr = with_check or missing
        else:
            expr = qual or missing
        # INSERT policies only have a WITH CHECK expression; other policies
        # only have a separate one if it differs from USING.
        separate_check = (
            with_check
            if cmd in (policy.Command.all, policy.Command.update) and with_check != expr
            else None
        )
        p = policy.Policy(
            name=policy_data["policyname"],
            cmd=cmd,
            expr=expr,
            policy_type=policy_type,
            check_expr=separate_check,
            roles=_roles_from_db(policy_data["roles"]),
        )
        policies.append(p)

    return policies


def check_table_exists(
    conn: sa.Connection, schemaname: str | None, tablename: str
) -> bool:
    result = conn.execute(
        sa.select(
            sa.select(sa.literal(1))
            .select_from(sa.table("tables", schema="information_schema"))
            .where(sa.column("table_schema") == _schema_expr(schemaname))
            .where(sa.column("table_name") == tablename)
            .exists()
        )
    ).scalar()
    return bool(result)


def _check_pg_class_flag(
    conn: sa.Connection, schemaname: str | None, tablename: str, flag: str
) -> bool:
    pg_class = sa.table(
        "pg_class",
        sa.column("relname"),
        sa.column("relnamespace"),
        sa.column(flag),
        schema="pg_catalog",
    )
    pg_namespace = sa.table(
        "pg_namespace", sa.column("oid"), sa.column("nspname"), schema="pg_catalog"
    )
    result = conn.execute(
        sa.select(pg_class.c[flag])
        .select_from(
            pg_class.join(pg_namespace, pg_namespace.c.oid == pg_class.c.relnamespace)
        )
        .where(pg_namespace.c.nspname == _schema_expr(schemaname))
        .where(pg_class.c.relname == tablename)
    ).scalar()
    return bool(result)


def check_rls_enabled(
    conn: sa.Connection, schemaname: str | None, tablename: str
) -> bool:
    return _check_pg_class_flag(conn, schemaname, tablename, "relrowsecurity")


def check_rls_forced(
    conn: sa.Connection, schemaname: str | None, tablename: str
) -> bool:
    return _check_pg_class_flag(conn, schemaname, tablename, "relforcerowsecurity")


def _cmd_value(cmd: policy.Command | str) -> str:
    """Return the plain string value of a Command enum member or a plain string."""
    return cmd.value if isinstance(cmd, policy.Command) else cmd


@autogenerate.comparators.dispatch_for("table")
def compare_table_level(
    autogen_context: autogenerate_api.AutogenContext,
    modify_ops: migrate_ops.ModifyTableOps,
    schemaname: str | None,
    tablename: str,
    conn_table: sa.Table | None,
    metadata_table: sa.Table | None,
) -> None:
    if alembic_generation_suppressed():
        return
    connection = autogen_context.connection
    assert connection is not None, "RLS autogenerate requires a database connection"
    if metadata_table is None:
        # The table is being dropped, which also drops its policies.  They
        # are still dropped explicitly first, since they may read other
        # tables this migration drops (see reorder_policy_operations).
        if conn_table is not None:
            modify_ops.ops.extend(
                _drop_policy_op(tablename, schemaname, policy_db)
                for policy_db in check_rls_policies(connection, schemaname, tablename)
            )
            # Dropping the table also turns off its row level security.  The
            # disable_rls records that state, so that the downgrade, which
            # re-creates the table, enables (and forces) RLS on it again.
            if check_rls_enabled(connection, schemaname, tablename):
                modify_ops.ops.append(
                    DisableRlsOp(
                        tablename=tablename,
                        schemaname=schemaname,
                        previously_forced=check_rls_forced(
                            connection, schemaname, tablename
                        ),
                    )
                )
        return

    # STEP 1. check if the table exists
    table_exists = check_table_exists(connection, schemaname, tablename)

    # STEP 2. Retrieve current RLS policies from the database.  Policies are
    # read even if RLS is disabled on the table, since they still exist and
    # must not be re-created (or must be dropped if no longer wanted).
    rls_enabled_db = (
        check_rls_enabled(connection, schemaname, tablename) if table_exists else False
    )
    rls_policies_db = (
        check_rls_policies(connection, schemaname, tablename) if table_exists else []
    )

    rls_forced_db = (
        check_rls_forced(connection, schemaname, tablename) if rls_enabled_db else False
    )

    # STEP 3. Get RLS policies defined in the metadata.  They are registered
    # under the table's schema-qualified name (``Table.fullname``).
    rls_policies_meta = policy.resolved_policies(metadata_table.metadata).get(
        _qualified_name(tablename, schemaname), []
    )
    policy.check_unique_policy_names(
        _qualified_name(tablename, schemaname), rls_policies_meta
    )
    rls_enabled_meta = bool(rls_policies_meta)
    rls_mode_meta = policy.RlsMode(
        metadata_table.metadata.info.get("rls_modes", {}).get(
            _qualified_name(tablename, schemaname), policy.DEFAULT_RLS_MODE
        )
    )
    rls_forced_meta = rls_mode_meta == policy.RlsMode.enable_and_force

    # STEP 4. Enable or disable RLS on the table if needed.  Tables whose
    # FORCE setting does not match the configured mode (e.g. tables enabled
    # without FORCE by older versions of this package) are re-enabled.
    if rls_enabled_meta and not (rls_enabled_db and rls_forced_db == rls_forced_meta):
        modify_ops.ops.append(
            EnableRlsOp(
                tablename=tablename,
                schemaname=schemaname,
                force=rls_forced_meta,
                previously_enabled=rls_enabled_db,
                previously_forced=rls_forced_db,
            )
        )
    if rls_enabled_db and not rls_enabled_meta:
        modify_ops.ops.append(
            DisableRlsOp(
                tablename=tablename,
                schemaname=schemaname,
                previously_forced=rls_forced_db,
            )
        )

    # STEP 5. Compare policies by name, and those with the same name as
    # Postgres stores them.  External policies are managed elsewhere, so they
    # are never created, but are kept if they exist.
    db_policies = {p.name: p for p in rls_policies_db}
    all_metadata_policy_names: set[str] = set()
    changed_policy_names: set[str] = set()
    create_ops: list[CreatePolicyOp] = []
    for policy_meta in rls_policies_meta:
        all_metadata_policy_names.add(policy_meta.name)
        if isinstance(policy_meta, policy.ExternalPolicy):
            continue
        policy_in_db = db_policies.get(policy_meta.name)
        if policy_in_db is not None:
            if _is_stored_as(
                connection, schemaname, tablename, policy_meta, policy_in_db
            ):
                continue
            changed_policy_names.add(policy_meta.name)
        # The policy is not in the database, or not as declared, so create it.
        create_ops.append(
            CreatePolicyOp(
                table_name=tablename,
                policy_type=policy_meta.policy_type.value,
                policy_name=policy_meta.name,
                cmd=_cmd_value(policy_meta.cmd),
                expr=policy_meta.expr,
                schemaname=schemaname,
                check_expr=policy_meta.check_expr,
                roles=policy_meta.roles,
            )
        )

    # Step 6. Drop policies in the database that are not in the metadata
    # (including outdated versions of changed policies) before creating new ones.
    for policy_db in rls_policies_db:
        if (
            policy_db.name not in all_metadata_policy_names
            or policy_db.name in changed_policy_names
        ):
            modify_ops.ops.append(_drop_policy_op(tablename, schemaname, policy_db))
    modify_ops.ops.extend(create_ops)


def _definition(p: policy.Policy) -> tuple[typing.Any, ...]:
    """What to compare of two policies read from the database."""
    roles = sorted(p.roles) if p.roles is not None else None
    return (p.cmd, p.policy_type, p.expr, p.check_expr, roles)


def _is_stored_as(
    connection: sa.Connection,
    schemaname: str | None,
    tablename: str,
    declared: policy.Policy,
    stored: policy.Policy,
) -> bool:
    """Whether creating ``declared`` would store what ``stored`` holds.

    Postgres rewrites expressions when it stores them, so ``declared`` is
    created under a temporary name to read back how it is stored.  The
    savepoint is always rolled back, which also releases the table's lock.
    """
    temporary = declared.model_copy(update={"name": _COMPARISON_POLICY_NAME})
    savepoint = connection.begin_nested()
    try:
        connection.execute(temporary.render_policy(tablename, schemaname=schemaname))
        (created,) = (
            p
            for p in check_rls_policies(connection, schemaname, tablename)
            if p.name == _COMPARISON_POLICY_NAME
        )
    except sa.exc.DBAPIError as e:
        if _is_missing_object_error(e):
            # The policy uses something this migration is yet to create or
            # change, which the stored policy therefore cannot use.
            return False
        raise
    finally:
        savepoint.rollback()
    return _definition(created) == _definition(stored)


def _is_missing_object_error(error: sa.exc.DBAPIError) -> bool:
    """Whether Postgres rejected a statement because of the names or types
    it uses, rather than e.g. for lack of privileges."""
    # psycopg and asyncpg call it sqlstate, psycopg2 pgcode.
    sqlstate = getattr(error.orig, "sqlstate", None) or getattr(
        error.orig, "pgcode", None
    )
    return sqlstate in _MISSING_OBJECT_SQLSTATES


def _drop_policy_op(
    tablename: str, schemaname: str | None, policy_db: policy.Policy
) -> DropPolicyOp:
    return DropPolicyOp(
        table_name=tablename,
        policy_type=policy_db.policy_type.value,
        policy_name=policy_db.name,
        cmd=_cmd_value(policy_db.cmd),
        expr=policy_db.expr,
        schemaname=schemaname,
        check_expr=policy_db.check_expr,
        roles=policy_db.roles,
    )


def _register_late_schema_comparator(
    fn: typing.Callable[..., typing.Any],
) -> typing.Callable[..., typing.Any]:
    """Register ``fn`` to run after Alembic has compared all tables."""
    # Alembic adds its own comparators after the ones registered here, so
    # this one must run with the last priority.
    return autogenerate.comparators.dispatch_for(
        "schema", priority=DispatchPriority.LAST
    )(fn)


def _metadatas(
    autogen_context: autogenerate_api.AutogenContext,
) -> list[sa.MetaData]:
    metadata = autogen_context.metadata
    if metadata is None:
        return []
    if isinstance(metadata, sa.MetaData):
        return [metadata]
    return list(metadata)


def _row_visible_function_ops(
    autogen_context: autogenerate_api.AutogenContext,
) -> tuple[list[CreateRowVisibleFunctionOp], list[DropRowVisibleFunctionOp]]:
    """Return the operations that create or update the helper functions the
    policies in the metadata call, and that drop the ones they no longer
    call."""
    metadatas = [m for m in _metadatas(autogen_context) if "rls_policies" in m.info]
    wanted = {
        function.signature: function
        for metadata in metadatas
        for function in policy.row_visible_functions(metadata)
    }
    connection = autogen_context.connection
    assert connection is not None, "RLS autogenerate requires a database connection"
    current_schema: str = connection.execute(
        sa.text("SELECT quote_ident(current_schema())")
    ).scalar_one()
    creates = []
    wanted_oids = set()
    for signature, function in wanted.items():
        row = connection.execute(
            sa.text(
                "SELECT oid, prosrc FROM pg_proc "
                "WHERE oid = to_regprocedure(:signature)"
            ),
            {"signature": signature},
        ).one_or_none()
        if row is not None:
            wanted_oids.add(row.oid)
            if row.prosrc == function.body(function.quoted_schema or current_schema):
                continue
        creates.append(
            CreateRowVisibleFunctionOp.from_function(function, replaces=row is not None)
        )
    # Generated functions in the schemas of the metadata's tables.
    schemas = sorted(
        {
            table.schema
            for metadata in metadatas
            for table in metadata.tables.values()
            if table.schema is not None
        }
    )
    existing = connection.execute(
        sa.text(
            "SELECT p.oid, p.prosrc FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE (n.nspname = current_schema() OR n.nspname = ANY(:schemas)) "
            "AND p.prosrc LIKE :marker"
        ),
        {
            "schemas": schemas,
            "marker": f"%{policy.ROW_VISIBLE_FUNCTION_MARKER}%",
        },
    ).all()
    metadata_tables = {
        key for metadata in _metadatas(autogen_context) for key in metadata.tables
    }
    drops = []
    for row in existing:
        if row.oid in wanted_oids:
            continue
        stale = policy.RowVisibleFunction.from_body(row.prosrc)
        if stale is None or not _manages_function(
            autogen_context, connection, row.oid, stale, metadata_tables
        ):
            continue
        drops.append(DropRowVisibleFunctionOp.from_function(stale))
    return creates, drops


def _manages_function(
    autogen_context: autogenerate_api.AutogenContext,
    connection: sa.Connection,
    oid: int,
    function: policy.RowVisibleFunction,
    metadata_tables: set[str],
) -> bool:
    """Whether this migration may drop an unused helper function.

    Its table must pass the migration's name filters, and every policy that
    still calls it must be on a table of the metadata (whose policies this
    migration drops if they are no longer declared), so that a function
    used by another base's policies is left alone.
    """
    if function.schemaname is not None and not autogen_context.run_name_filters(
        function.schemaname, "schema", {}
    ):
        return False
    if not autogen_context.run_name_filters(
        function.table_name, "table", {"schema_name": function.schemaname}
    ):
        return False
    dependents = connection.execute(
        sa.text(
            "SELECT n.nspname, c.relname, n.nspname = current_schema() AS current "
            "FROM pg_depend d "
            "JOIN pg_policy pol ON pol.oid = d.objid "
            "JOIN pg_class c ON c.oid = pol.polrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE d.classid = 'pg_policy'::regclass "
            "AND d.refclassid = 'pg_proc'::regclass AND d.refobjid = :oid"
        ),
        {"oid": oid},
    ).all()
    return all(
        f"{row.nspname}.{row.relname}" in metadata_tables
        or (row.current and row.relname in metadata_tables)
        for row in dependents
    )


def _path_view_ops(
    autogen_context: autogenerate_api.AutogenContext,
    upgrade_ops: migrate_ops.UpgradeOps,
) -> tuple[
    list[CreatePathViewOp],
    list[DropPathViewOp],
    list[CreatePrivilegeCheckOp],
    list[DropPrivilegeCheckOp],
]:
    """Return the operations that create the views (and privilege check
    functions) the path policies in the metadata use, and that drop the ones
    they no longer use.

    Views are named after their definition, so an existing view with the
    name of a wanted one is current.  A view with the prefix, in a schema of
    the metadata's tables or the connection's ``current_schema()``, that is
    no longer wanted is dropped if every policy that uses it is dropped by
    this migration (so a view used by another base's policies, or by a table
    the migration's filters leave out, stays).
    """
    metadatas = [m for m in _metadatas(autogen_context) if "rls_policies" in m.info]
    connection = autogen_context.connection
    assert connection is not None, "RLS autogenerate requires a database connection"
    current_schema: str = connection.execute(
        sa.text("SELECT current_schema()")
    ).scalar_one()
    wanted = {
        (view.schemaname or current_schema, view.name): view
        for metadata in metadatas
        for view in paths.path_views(metadata)
    }
    # The schemas of tables the migration drops too: their policies may be
    # the last ones using a view there, which would block the drop.
    schemas = sorted(
        {current_schema}
        | {
            table.schema
            for metadata in _metadatas(autogen_context)
            for table in metadata.tables.values()
            if table.schema is not None
        }
        | {
            op.schema
            for op in upgrade_ops.ops
            if isinstance(op, migrate_ops.ModifyTableOps | migrate_ops.DropTableOp)
            and op.schema is not None
        }
    )
    existing = {
        (row.nspname, row.relname): row
        for row in connection.execute(
            sa.text(
                "SELECT c.oid, n.nspname, c.relname, "
                "pg_get_viewdef(c.oid) AS definition FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE c.relkind = 'v' AND n.nspname = ANY(:schemas) "
                "AND starts_with(c.relname, :prefix)"
            ),
            {"schemas": schemas, "prefix": paths.VIEW_PREFIX},
        )
    }
    creates = [
        CreatePathViewOp.from_view(view)
        for key, view in sorted(wanted.items())
        if key not in existing
    ]
    dropped_policies = {
        (op.schema or current_schema, op.table_name, sub_op.policy_name)
        for op in upgrade_ops.ops
        if isinstance(op, migrate_ops.ModifyTableOps)
        for sub_op in op.ops
        if isinstance(sub_op, DropPolicyOp)
    }
    drops = []
    for (schemaname, name), row in sorted(existing.items()):
        if (schemaname, name) in wanted:
            continue
        users = connection.execute(
            sa.text(
                "SELECT n.nspname, c.relname, pol.polname FROM pg_depend d "
                "JOIN pg_policy pol ON pol.oid = d.objid "
                "JOIN pg_class c ON c.oid = pol.polrelid "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE d.classid = 'pg_policy'::regclass "
                "AND d.refclassid = 'pg_class'::regclass AND d.refobjid = :oid"
            ),
            {"oid": row.oid},
        ).all()
        if not all(tuple(user) in dropped_policies for user in users):
            continue
        drops.append(
            DropPathViewOp(
                name,
                row.definition.strip().rstrip(";"),
                schemaname=None if schemaname == current_schema else schemaname,
            )
        )
    check_creates, check_drops = _privilege_check_ops(
        connection,
        metadatas,
        schemas,
        current_schema,
        dropped_policies,
        {(op.schemaname or current_schema, op.name) for op in drops},
    )
    return creates, drops, check_creates, check_drops


def _privilege_check_ops(
    connection: sa.Connection,
    metadatas: list[sa.MetaData],
    schemas: list[str],
    current_schema: str,
    dropped_policies: set[tuple[str, str, str]],
    dropped_views: set[tuple[str, str]],
) -> tuple[list[CreatePrivilegeCheckOp], list[DropPrivilegeCheckOp]]:
    """The operations that create the privilege check functions the path
    policies and their views call, and drop the ones no longer called, once
    every policy and view calling one is dropped by this migration.  Their
    names end with a hash of their body, so an existing one is current."""
    wanted = {
        (check.schemaname or current_schema, check.name): check
        for metadata in metadatas
        for check in paths.path_privilege_checks(metadata)
    }
    existing = {
        (row.nspname, row.proname): row
        for row in connection.execute(
            sa.text(
                "SELECT p.oid, n.nspname, p.proname, p.prosrc FROM pg_proc p "
                "JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = ANY(:schemas) "
                "AND starts_with(p.proname, :prefix)"
            ),
            {"schemas": schemas, "prefix": paths.CHECK_PREFIX},
        )
    }
    creates = [
        CreatePrivilegeCheckOp.from_check(check)
        for key, check in sorted(wanted.items())
        if key not in existing
    ]
    drops = []
    for (schemaname, name), row in sorted(existing.items()):
        if (schemaname, name) in wanted:
            continue
        policies = connection.execute(
            sa.text(
                "SELECT n.nspname, c.relname, pol.polname FROM pg_depend d "
                "JOIN pg_policy pol ON pol.oid = d.objid "
                "JOIN pg_class c ON c.oid = pol.polrelid "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE d.classid = 'pg_policy'::regclass "
                "AND d.refclassid = 'pg_proc'::regclass AND d.refobjid = :oid"
            ),
            {"oid": row.oid},
        ).all()
        views = connection.execute(
            sa.text(
                "SELECT n.nspname, c.relname FROM pg_depend d "
                "JOIN pg_rewrite r ON r.oid = d.objid "
                "JOIN pg_class c ON c.oid = r.ev_class "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE d.classid = 'pg_rewrite'::regclass "
                "AND d.refclassid = 'pg_proc'::regclass AND d.refobjid = :oid"
            ),
            {"oid": row.oid},
        ).all()
        if not all(tuple(p) in dropped_policies for p in policies) or not all(
            tuple(v) in dropped_views for v in views
        ):
            continue
        drops.append(
            DropPrivilegeCheckOp(
                name,
                row.prosrc,
                schemaname=None if schemaname == current_schema else schemaname,
            )
        )
    return creates, drops


@_register_late_schema_comparator
def reorder_policy_operations(
    autogen_context: autogenerate_api.AutogenContext,
    upgrade_ops: migrate_ops.UpgradeOps,
    schemas: typing.Any,
) -> None:
    """Drop policies before, and create policies after, every other schema
    change of the migration.

    Alembic emits the operations of each table together, but a policy may
    read other tables (e.g. one derived from a relationship reads the
    related or association table) and their columns.  Postgres rejects
    dropping a table or column that an existing policy reads, and creating a
    policy that reads one that does not exist yet, and either may happen
    elsewhere in the same migration.  If the migration changes the schema,
    all policy drops are therefore moved to its start and all policy
    creations to its end.  The other operations (e.g. creating indexes that
    later foreign keys rely on) stay where they are.
    """
    if alembic_generation_suppressed():
        return
    top_level = upgrade_ops.ops
    changes_schema = any(
        not isinstance(op, migrate_ops.ModifyTableOps)
        or not all(isinstance(sub_op, _RLS_OPS) for sub_op in op.ops)
        for op in top_level
    )
    # Policies call the helper functions, so they are created before the
    # policies (but after the tables and types they use) and dropped last.
    creates_and_drops = _row_visible_function_ops(autogen_context)
    function_creates: list[migrate_ops.MigrateOperation] = [*creates_and_drops[0]]
    function_drops: list[migrate_ops.MigrateOperation] = [*creates_and_drops[1]]
    # Views of path policies likewise, but they are dropped right after the
    # policies, since they read tables the migration may drop.
    view_ops = _path_view_ops(autogen_context, upgrade_ops)
    # The views call the privilege checks, so these come first and go last.
    view_creates: list[migrate_ops.MigrateOperation] = [*view_ops[2], *view_ops[0]]
    view_drops: list[migrate_ops.MigrateOperation] = [*view_ops[1]]
    function_drops += view_ops[3]
    if not changes_schema:
        top_level[:0] = function_creates + view_creates
        top_level.extend(view_drops + function_drops)
        return
    drops: list[migrate_ops.MigrateOperation] = []
    creates: list[migrate_ops.MigrateOperation] = []
    for op in top_level:
        if not isinstance(op, migrate_ops.ModifyTableOps):
            continue
        for kind, moved in ((DropPolicyOp, drops), (CreatePolicyOp, creates)):
            matching = [sub_op for sub_op in op.ops if isinstance(sub_op, kind)]
            if matching:
                op.ops = [sub_op for sub_op in op.ops if not isinstance(sub_op, kind)]
                moved.append(
                    migrate_ops.ModifyTableOps(
                        op.table_name, matching, schema=op.schema
                    )
                )
    top_level[:] = (
        drops
        + view_drops
        + [
            op
            for op in top_level
            if not (isinstance(op, migrate_ops.ModifyTableOps) and not op.ops)
        ]
        + function_creates
        + view_creates
        + creates
        + function_drops
    )


class _PolicyOp(alembic_operations.MigrateOperation):
    """Base class of the operations that create or drop an RLS policy."""

    def __init__(
        self,
        table_name: str,
        policy_name: str,
        policy_type: str,
        cmd: str,
        expr: str,
        schemaname: str | None = None,
        check_expr: str | None = None,
        roles: typing.Sequence[str] | None = None,
    ) -> None:
        self.table_name = table_name
        self.policy_type = policy_type
        self.cmd = cmd
        self.expr = expr
        self.policy_name = policy_name
        self.schemaname = schemaname
        self.check_expr = check_expr
        self.roles = tuple(roles) if roles is not None else None

    def _kwargs(self) -> dict[str, typing.Any]:
        return {
            "table_name": self.table_name,
            "policy_name": self.policy_name,
            "policy_type": self.policy_type,
            "cmd": self.cmd,
            "expr": self.expr,
            "schemaname": self.schemaname,
            "check_expr": self.check_expr,
            "roles": self.roles,
        }

    def to_policy(self) -> policy.Policy:
        return policy.Policy(
            name=self.policy_name,
            cmd=policy.Command(self.cmd),
            expr=self.expr,
            policy_type=policy.PolicyType(self.policy_type),
            check_expr=self.check_expr,
            roles=self.roles,
        )


@alembic_operations.Operations.register_operation("create_policy")
class CreatePolicyOp(_PolicyOp):
    """Operation to create a new RLS policy."""

    @classmethod
    def create_policy(
        cls,
        operations: alembic_operations.Operations,
        table_name: str,
        policy_type: str,
        cmd: str,
        expr: str,
        **kw: typing.Any,
    ) -> None:
        op = CreatePolicyOp(
            table_name=table_name, policy_type=policy_type, cmd=cmd, expr=expr, **kw
        )
        operations.invoke(op)

    def reverse(self) -> DropPolicyOp:
        return DropPolicyOp(**self._kwargs())

    def to_diff_tuple(self) -> tuple:
        return ("create_policy", self.table_name, self.policy_name)


@alembic_operations.Operations.register_operation("drop_policy")
class DropPolicyOp(_PolicyOp):
    """Operation to drop an RLS policy."""

    @classmethod
    def drop_policy(
        cls,
        operations: alembic_operations.Operations,
        table_name: str,
        policy_name: str,
        policy_type: str,
        cmd: str,
        expr: str,
        **kw: typing.Any,
    ) -> None:
        op = DropPolicyOp(
            table_name=table_name,
            policy_name=policy_name,
            policy_type=policy_type,
            cmd=cmd,
            expr=expr,
            **kw,
        )
        operations.invoke(op)

    def reverse(self) -> CreatePolicyOp:
        return CreatePolicyOp(**self._kwargs())

    def to_diff_tuple(self) -> tuple:
        return ("drop_policy", self.table_name, self.policy_name)


@alembic_operations.Operations.implementation_for(CreatePolicyOp)
def create_policy(
    operations: alembic_operations.Operations, operation: CreatePolicyOp
) -> None:
    operations.execute(
        operation.to_policy().render_policy(
            operation.table_name, schemaname=operation.schemaname
        )
    )


@alembic_operations.Operations.implementation_for(DropPolicyOp)
def drop_policy(
    operations: alembic_operations.Operations, operation: DropPolicyOp
) -> None:
    table_name = _ddl_table_name(operation.table_name, operation.schemaname)
    policy_name = _escape_colons(policy.quote_identifier(operation.policy_name))
    operations.execute(f"DROP POLICY {policy_name} ON {table_name}")


def _render_policy_op(
    autogen_context: autogenerate_api.AutogenContext, method: str, op: _PolicyOp
) -> str:
    _add_rls_imports(autogen_context)
    # Optional arguments are only rendered when set, so migrations of
    # policies that do not use them are unchanged.
    optional = ""
    if op.check_expr is not None:
        optional += f", check_expr={op.check_expr!r}"
    if op.roles is not None:
        optional += f", roles={list(op.roles)!r}"
    return (
        f"typing.cast(alembic_ops.RLSOp, op).{method}("
        f"table_name={op.table_name!r}, policy_name={op.policy_name!r}, "
        f"cmd={op.cmd!r}, policy_type={op.policy_type!r}, expr={op.expr!r}"
        f"{optional}{_render_schemaname(op.schemaname)})"
    )


@autogenerate.renderers.dispatch_for(CreatePolicyOp)
def render_create_policy(
    autogen_context: autogenerate_api.AutogenContext, op: CreatePolicyOp
) -> str:
    return _render_policy_op(autogen_context, "create_policy", op)


@autogenerate.renderers.dispatch_for(DropPolicyOp)
def render_drop_policy(
    autogen_context: autogenerate_api.AutogenContext, op: DropPolicyOp
) -> str:
    return _render_policy_op(autogen_context, "drop_policy", op)


# The operations of this module, which do not change the schema of tables.
_RLS_OPS = (EnableRlsOp, DisableRlsOp, CreatePolicyOp, DropPolicyOp)
