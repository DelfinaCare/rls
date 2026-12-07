import os
import typing
import warnings
import weakref

import sqlalchemy as sa
from alembic import autogenerate
from alembic import operations as alembic_operations
from alembic.autogenerate import api as autogenerate_api
from alembic.operations import ops as migrate_ops
from alembic.util import DispatchPriority

from . import access_set
from . import policy

SUPPRESS_ALEMBIC_GENERATION_ENV_VAR = "RLS_SUPPRESS_ALEMBIC_GENERATION"

# The tables each autogenerate run compared, as (schema, name): what its
# include_object/include_name filters let through, as Alembic decided it.
_COMPARED: weakref.WeakKeyDictionary[
    autogenerate_api.AutogenContext, set[tuple[str | None, str]]
] = weakref.WeakKeyDictionary()
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})


class ExcludedTablePoliciesWarning(UserWarning):
    """An autogenerate run's filters (``include_name``/``include_object``)
    left out a table whose declared policies differ from the database."""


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
    """Enable RowLevelSecurity, forcing it unless ``force`` is False."""

    def __init__(
        self, tablename: str, schemaname: str | None = None, force: bool = True
    ) -> None:
        self.tablename = tablename
        self.schemaname = schemaname
        self.force = force

    @classmethod
    def enable_rls(
        cls,
        operations: alembic_operations.Operations,
        tablename: str,
        **kw: typing.Any,
    ) -> None:
        op = EnableRlsOp(tablename, **kw)
        operations.invoke(op)

    def to_diff_tuple(self) -> tuple:
        return ("enable_rls", self.schemaname, self.tablename)

    def reverse(self) -> DisableRlsOp:
        # only needed to support autogenerate
        return DisableRlsOp(self.tablename, schemaname=self.schemaname)


@alembic_operations.Operations.register_operation("disable_rls")
class DisableRlsOp(alembic_operations.MigrateOperation):
    """Disable RowLevelSecurity."""

    def __init__(self, tablename: str, schemaname: str | None = None) -> None:
        self.tablename = tablename
        self.schemaname = schemaname

    @classmethod
    def disable_rls(
        cls,
        operations: alembic_operations.Operations,
        tablename: str,
        **kw: typing.Any,
    ) -> None:
        op = DisableRlsOp(tablename, **kw)
        operations.invoke(op)

    def to_diff_tuple(self) -> tuple:
        return ("disable_rls", self.schemaname, self.tablename)

    def reverse(self) -> EnableRlsOp:
        # only needed to support autogenerate
        return EnableRlsOp(self.tablename, schemaname=self.schemaname)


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

    def to_diff_tuple(self) -> tuple:
        return (
            "create_rls_row_visible_function",
            self.schemaname,
            self.table_name,
            self.column_name,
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

    def to_diff_tuple(self) -> tuple:
        return (
            "drop_rls_row_visible_function",
            self.schemaname,
            self.table_name,
            self.column_name,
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


class _AccessSetOp(alembic_operations.MigrateOperation):
    """Base class of the operations on the database objects (functions and
    views) of access sets (see ``access_set.AccessSet``): one operation per
    kind of object, so a migration reads as what it creates or drops.

    They carry the helper's statements, so a migration does not depend on
    the declarations it was generated from.
    """

    KIND: typing.ClassVar[access_set.AccessSetKind]
    OP_NAME: typing.ClassVar[str]

    def __init__(
        self,
        name: str,
        create: typing.Sequence[str],
        drop: str,
        schemaname: str | None = None,
    ) -> None:
        self.name = name
        self.create = tuple(create)
        self.drop = drop
        self.schemaname = schemaname

    @property
    def kind(self) -> str:
        return self.KIND.value

    def _kwargs(self) -> dict[str, typing.Any]:
        return {
            "name": self.name,
            "create": self.create,
            "drop": self.drop,
            "schemaname": self.schemaname,
        }

    def to_ddl(self) -> access_set.AccessSetDDL:
        return access_set.AccessSetDDL(
            kind=self.KIND,
            name=self.name,
            schema=self.schemaname,
            create=self.create,
            drop=self.drop,
        )

    def to_diff_tuple(self) -> tuple:
        return (self.OP_NAME, self.schemaname, self.name)


class CreateAccessSetOp(_AccessSetOp):
    """Create the database object of an access set (see the subclasses)."""

    @staticmethod
    def from_ddl(ddl: access_set.AccessSetDDL) -> CreateAccessSetOp:
        return _CREATE_OPS[ddl.kind](ddl.name, ddl.create, ddl.drop, ddl.schema)

    def reverse(self) -> DropAccessSetOp:
        return _DROP_OPS[self.KIND](**self._kwargs())


class DropAccessSetOp(_AccessSetOp):
    """Drop the database object of an access set (see the subclasses)."""

    @staticmethod
    def from_ddl(ddl: access_set.AccessSetDDL) -> DropAccessSetOp:
        return _DROP_OPS[ddl.kind](ddl.name, ddl.create, ddl.drop, ddl.schema)

    def reverse(self) -> CreateAccessSetOp:
        return _CREATE_OPS[self.KIND](**self._kwargs())


@alembic_operations.Operations.register_operation("create_rls_access_set_function")
class CreateAccessSetFunctionOp(CreateAccessSetOp):
    """Create the function of an access set."""

    KIND = access_set.AccessSetKind.function
    OP_NAME = "create_rls_access_set_function"

    @classmethod
    def create_rls_access_set_function(
        cls,
        operations: alembic_operations.Operations,
        name: str,
        create: typing.Sequence[str],
        drop: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(cls(name, create, drop, **kw))


@alembic_operations.Operations.register_operation("create_rls_access_set_view")
class CreateAccessSetViewOp(CreateAccessSetOp):
    """Create the view of an access set."""

    KIND = access_set.AccessSetKind.view
    OP_NAME = "create_rls_access_set_view"

    @classmethod
    def create_rls_access_set_view(
        cls,
        operations: alembic_operations.Operations,
        name: str,
        create: typing.Sequence[str],
        drop: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(cls(name, create, drop, **kw))


@alembic_operations.Operations.register_operation("drop_rls_access_set_function")
class DropAccessSetFunctionOp(DropAccessSetOp):
    """Drop the function of an access set."""

    KIND = access_set.AccessSetKind.function
    OP_NAME = "drop_rls_access_set_function"

    @classmethod
    def drop_rls_access_set_function(
        cls,
        operations: alembic_operations.Operations,
        name: str,
        create: typing.Sequence[str],
        drop: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(cls(name, create, drop, **kw))


@alembic_operations.Operations.register_operation("drop_rls_access_set_view")
class DropAccessSetViewOp(DropAccessSetOp):
    """Drop the view of an access set."""

    KIND = access_set.AccessSetKind.view
    OP_NAME = "drop_rls_access_set_view"

    @classmethod
    def drop_rls_access_set_view(
        cls,
        operations: alembic_operations.Operations,
        name: str,
        create: typing.Sequence[str],
        drop: str,
        **kw: typing.Any,
    ) -> None:
        operations.invoke(cls(name, create, drop, **kw))


_CREATE_OPS: dict[access_set.AccessSetKind, type[CreateAccessSetOp]] = {
    access_set.AccessSetKind.function: CreateAccessSetFunctionOp,
    access_set.AccessSetKind.view: CreateAccessSetViewOp,
}
_DROP_OPS: dict[access_set.AccessSetKind, type[DropAccessSetOp]] = {
    access_set.AccessSetKind.function: DropAccessSetFunctionOp,
    access_set.AccessSetKind.view: DropAccessSetViewOp,
}


def _create_access_set(
    operations: alembic_operations.Operations,
    operation: CreateAccessSetOp,
) -> None:
    for statement in operation.to_ddl().statements:
        operations.execute(_escape_colons(statement))


def _drop_access_set(
    operations: alembic_operations.Operations,
    operation: DropAccessSetOp,
) -> None:
    operations.execute(_escape_colons(operation.drop))


for _create_op in _CREATE_OPS.values():
    alembic_operations.Operations.implementation_for(_create_op)(_create_access_set)
for _drop_op in _DROP_OPS.values():
    alembic_operations.Operations.implementation_for(_drop_op)(_drop_access_set)


@alembic_operations.Operations.register_operation("check_rls_access_set_owners")
class CheckAccessSetOwnersOp(alembic_operations.MigrateOperation):
    """Check, once the migration has run, what access sets rely on:

    - ``views``: their owners bypass the row level security of the tables
      they read (see ``access_set.check_view_owner``);
    - ``objects``: (kind, qualified name, owner or None) of the access set
      objects, which must be owned by their owner, or by an administrator or
      the migrating role (see ``access_set.check_object_owner``): their names
      are predictable, so another role could have created one first.

    Autogenerate puts it at the end of a migration that changes policies,
    row level security, access sets or foreign keys, so that it checks the
    final state.
    """

    def __init__(
        self,
        views: typing.Sequence[str],
        objects: typing.Sequence[typing.Sequence[str | None]] = (),
    ) -> None:
        self.views = tuple(views)
        self.objects = tuple(tuple(o) for o in objects)

    @classmethod
    def check_rls_access_set_owners(
        cls,
        operations: alembic_operations.Operations,
        views: typing.Sequence[str],
        objects: typing.Sequence[typing.Sequence[str | None]] = (),
    ) -> None:
        operations.invoke(CheckAccessSetOwnersOp(views, objects))

    def to_diff_tuple(self) -> tuple:
        return ("check_rls_access_set_owners", self.views, self.objects)

    def reverse(self) -> CheckAccessSetOwnersOp:
        # What a downgrade leaves is not known; it checks nothing.
        return CheckAccessSetOwnersOp(())


@alembic_operations.Operations.implementation_for(CheckAccessSetOwnersOp)
def check_rls_access_set_owners(
    operations: alembic_operations.Operations,
    operation: CheckAccessSetOwnersOp,
) -> None:
    objects = [
        (str(kind), str(name), owner)
        for kind, name, owner in operation.objects  # type: ignore[misc]
    ]
    if operations.migration_context.as_sql:
        # The script runs later, against a database this cannot see: it
        # checks the same, failing with an exception.
        for check in access_set.owner_violations(operation.views, objects):
            operations.execute(_escape_colons(_raise_if(*check)))
        return
    connection = operations.get_bind()
    access_set.check_object_owners(connection, objects)
    if operation.views:
        access_set.check_view_owners(connection, operation.views)


def _raise_if(
    query: str,
    params: dict[str, str],
    message: str,
    before: str = "",
    after: str = "",
) -> str:
    """A statement that raises ``message`` if ``query`` returns true, running
    ``before`` and ``after`` around the check."""
    sql = str(
        sa.text(query)
        .bindparams(*(sa.bindparam(k, v, type_=sa.Text()) for k, v in params.items()))
        .compile(
            dialect=policy._POSTGRES_DIALECT, compile_kwargs={"literal_binds": True}
        )
    )
    text = "'" + message.replace("'", "''").replace("%", "%%") + "'"
    body = (
        "BEGIN "
        + (f"{before}; " if before else "")
        + f"IF ({sql}) THEN RAISE EXCEPTION {text}; END IF; "
        + (f"{after}; " if after else "")
        + "END"
    )
    # A dollar-quote tag the body does not contain (a policy expression
    # could contain any given one).
    tag = "rls_check"
    while f"${tag}$" in body:
        tag += "_"
    return f"DO ${tag}$ {body} ${tag}$"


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

    def create_rls_access_set_function(
        self,
        name: str,
        create: typing.Sequence[str],
        drop: str,
        schemaname: str | None = None,
    ) -> None: ...

    def check_rls_access_set_owners(
        self,
        views: typing.Sequence[str],
        objects: typing.Sequence[typing.Sequence[str | None]] = (),
    ) -> None: ...

    def create_rls_access_set_view(
        self,
        name: str,
        create: typing.Sequence[str],
        drop: str,
        schemaname: str | None = None,
    ) -> None: ...

    def drop_rls_access_set_function(
        self,
        name: str,
        create: typing.Sequence[str],
        drop: str,
        schemaname: str | None = None,
    ) -> None: ...

    def drop_rls_access_set_view(
        self,
        name: str,
        create: typing.Sequence[str],
        drop: str,
        schemaname: str | None = None,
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


def _render_access_set_op(
    autogen_context: autogenerate_api.AutogenContext, op: _AccessSetOp
) -> str:
    _add_rls_imports(autogen_context)
    return (
        f"typing.cast(alembic_ops.RLSOp, op).{op.OP_NAME}("
        f"name={op.name!r}, create={list(op.create)!r}, drop={op.drop!r}"
        f"{_render_schemaname(op.schemaname)})"
    )


@autogenerate.renderers.dispatch_for(CheckAccessSetOwnersOp)
def render_check_rls_access_set_owners(
    autogen_context: autogenerate_api.AutogenContext, op: CheckAccessSetOwnersOp
) -> str:
    _add_rls_imports(autogen_context)
    extra = "".join(
        f", {name}={[list(item) for item in items]!r}"
        for name, items in (("objects", op.objects),)
        if items
    )
    return (
        "typing.cast(alembic_ops.RLSOp, op).check_rls_access_set_owners("
        f"{list(op.views)!r}{extra})"
    )


for _access_set_op in (*_CREATE_OPS.values(), *_DROP_OPS.values()):
    autogenerate.renderers.dispatch_for(_access_set_op)(_render_access_set_op)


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
        qual = policy_data["qual"]
        with_check = policy_data["with_check"]
        # INSERT policies only have a WITH CHECK expression; other policies
        # only have a separate one if it differs from USING.
        separate_check = (
            with_check
            if cmd in (policy.Command.all, policy.Command.update)
            and qual is not None
            and with_check != qual
            else None
        )
        p = policy.Policy(
            name=policy_data["policyname"],
            cmd=cmd,
            expr=qual or with_check or "",
            policy_type=policy.PolicyType(policy_data["permissive"]),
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
    _COMPARED.setdefault(autogen_context, set()).add((schemaname, tablename))
    if metadata_table is None:
        # The table is being dropped, which also drops its policies.  They
        # are still dropped explicitly first, since they may read other
        # tables this migration drops (see reorder_policy_operations).
        if conn_table is not None:
            modify_ops.ops.extend(
                _drop_policy_op(tablename, schemaname, policy_db)
                for policy_db in check_rls_policies(connection, schemaname, tablename)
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
        _qualified_name(tablename, schemaname), ()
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
                tablename=tablename, schemaname=schemaname, force=rls_forced_meta
            )
        )
    if rls_enabled_db and not rls_enabled_meta:
        modify_ops.ops.append(DisableRlsOp(tablename=tablename, schemaname=schemaname))

    # STEP 5. Compare policies by name. Policy names embed a hash of the
    # policy definition, so any change to a policy produces a new name.
    # Postgres rewrites stored policy expressions, so comparing expression
    # strings directly is unreliable.  External policies are managed
    # elsewhere, so they are never created, but are kept if they exist.
    db_policy_names = {p.name for p in rls_policies_db}
    all_metadata_policy_names: set[str] = set()
    create_ops: list[CreatePolicyOp] = []
    for policy_meta in rls_policies_meta:
        all_metadata_policy_names.add(policy_meta.name)
        if isinstance(policy_meta, policy.ExternalPolicy):
            continue
        if policy_meta.name in db_policy_names:
            continue
        # Policy exists in metadata but not in the database, so create it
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
        if policy_db.name not in all_metadata_policy_names:
            modify_ops.ops.append(_drop_policy_op(tablename, schemaname, policy_db))
    modify_ops.ops.extend(create_ops)


def _drop_policy_op(
    tablename: str,
    schemaname: str | None,
    policy_db: policy.Policy,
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
    return _policies_using_are_in(connection, "pg_proc", oid, metadata_tables)


def _policies_using_are_in(
    connection: sa.Connection, catalog: str, oid: int, metadata_tables: set[str]
) -> bool:
    """Whether every policy that uses the object ``oid`` of ``catalog`` is on
    a table of the metadata."""
    dependents = connection.execute(
        sa.text(
            "SELECT n.nspname, c.relname, n.nspname = current_schema() AS current "
            "FROM pg_depend d "
            "JOIN pg_policy pol ON pol.oid = d.objid "
            "JOIN pg_class c ON c.oid = pol.polrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE d.classid = 'pg_policy'::regclass "
            "AND d.refclassid = CAST(:catalog AS regclass) AND d.refobjid = :oid"
        ),
        {"catalog": catalog, "oid": oid},
    ).all()
    return all(
        f"{row.nspname}.{row.relname}" in metadata_tables
        or (row.current and row.relname in metadata_tables)
        for row in dependents
    )


def _included_ddls(
    autogen_context: autogenerate_api.AutogenContext, metadata: sa.MetaData
) -> list[access_set.AccessSetDDL]:
    """The helpers the policies of the tables this run compared use.

    A table the ``include_object``/``include_name`` filters leave out gets
    no operations, so the helpers only its policies use are not created
    here either (they could read tables that are left out too).  Which
    tables were compared is recorded as Alembic compares them, so that the
    filters are called with the arguments Alembic gives them.
    """
    compared = _COMPARED.get(autogen_context, set())
    found: dict[str, access_set.AccessSetDDL] = {}
    for fullname, policies in policy.resolved_policies(metadata).items():
        table = metadata.tables.get(fullname)
        if table is not None and (table.schema, table.name) not in compared:
            continue
        for p in policies:
            for used in getattr(p, "access_sets", ()):
                if used.ddl is not None:
                    found.setdefault(used.ddl.qualified_name, used.ddl)
    return list(found.values())


def _access_set_ops(
    autogen_context: autogenerate_api.AutogenContext,
    upgrade_ops: migrate_ops.UpgradeOps,
) -> tuple[list[CreateAccessSetOp], list[DropAccessSetOp], list[DropAccessSetOp]]:
    """Return the operations that create the database objects of the session
    access sets the policies use, and that drop the ones no longer used.

    Helper names cover their whole definition, so a helper is either
    missing, present and up to date, or no longer used.  A helper that is
    not wanted is dropped only if this migration drops every policy that
    uses it: the drops in the second list can run as soon as the policies
    are dropped, those in the third must wait for the tables whose policies
    use them to be dropped.
    """
    metadatas = [m for m in _metadatas(autogen_context) if "rls_policies" in m.info]
    ddls = [
        ddl
        for metadata in metadatas
        for ddl in _included_ddls(autogen_context, metadata)
    ]
    connection = autogen_context.connection
    assert connection is not None, "RLS autogenerate requires a database connection"
    current_schema: str = connection.execute(
        sa.text("SELECT current_schema()")
    ).scalar_one()
    wanted = {(ddl.schema or current_schema, ddl.name): ddl for ddl in ddls}
    # Every helper this package made, in any schema: one whose schema no
    # longer appears in the metadata must still be found to be dropped.
    existing = connection.execute(
        sa.text(
            "SELECT 'pg_proc' AS catalog, p.oid, n.nspname, "
            "obj_description(p.oid, 'pg_proc') AS comment "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') "
            "AND obj_description(p.oid, 'pg_proc') LIKE :marker "
            "UNION ALL "
            "SELECT 'pg_class', c.oid, n.nspname, obj_description(c.oid, 'pg_class') "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind = 'v' "
            "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
            "AND obj_description(c.oid, 'pg_class') LIKE :marker"
        ),
        {"marker": f"{access_set.ACCESS_SET_MARKER}%"},
    ).all()
    dropped_policies, dropped_tables = _scheduled_drops(upgrade_ops, current_schema)
    present = set()
    early: list[DropAccessSetOp] = []
    late: list[DropAccessSetOp] = []
    for row in existing:
        ddl = access_set.AccessSetDDL.from_comment(row.comment)
        if ddl is None:
            continue
        ddl = ddl.in_schema(row.nspname)
        key = (row.nspname, ddl.name)
        present.add(key)
        if key in wanted:
            continue
        # Alembic names the default schema None in its filters.
        schema_name = None if row.nspname == current_schema else row.nspname
        if not autogen_context.run_name_filters(schema_name, "schema", {}):
            continue
        dependents = connection.execute(
            sa.text(
                "SELECT n.nspname, c.relname, pol.polname "
                "FROM pg_depend d "
                "JOIN pg_policy pol ON pol.oid = d.objid "
                "JOIN pg_class c ON c.oid = pol.polrelid "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE d.classid = 'pg_policy'::regclass "
                "AND d.refclassid = CAST(:catalog AS regclass) AND d.refobjid = :oid"
            ),
            {"catalog": row.catalog, "oid": row.oid},
        ).all()
        if all(tuple(dep) in dropped_policies for dep in dependents):
            early.append(DropAccessSetOp.from_ddl(ddl))
        elif all(
            tuple(dep) in dropped_policies or (dep[0], dep[1]) in dropped_tables
            for dep in dependents
        ):
            late.append(DropAccessSetOp.from_ddl(ddl))
    creates = [
        CreateAccessSetOp.from_ddl(ddl)
        for key, ddl in wanted.items()
        if key not in present
    ]
    return creates, early, late


def _scheduled_drops(
    upgrade_ops: migrate_ops.UpgradeOps, current_schema: str
) -> tuple[set[tuple[str, str, str]], set[tuple[str, str]]]:
    """The policies (schema, table, policy) and tables (schema, table) the
    migration drops."""
    policies = set()
    tables = set()
    for op in upgrade_ops.ops:
        if isinstance(op, migrate_ops.DropTableOp):
            tables.add((op.schema or current_schema, op.table_name))
        elif isinstance(op, migrate_ops.ModifyTableOps):
            for sub_op in op.ops:
                if isinstance(sub_op, DropPolicyOp):
                    policies.add(
                        (
                            sub_op.schemaname or current_schema,
                            sub_op.table_name,
                            sub_op.policy_name,
                        )
                    )
    return policies, tables


def _owner_check_op(
    autogen_context: autogenerate_api.AutogenContext,
    upgrade_ops: migrate_ops.UpgradeOps,
    set_creates: typing.Sequence[CreateAccessSetOp],
    set_drops: typing.Sequence[DropAccessSetOp],
) -> list[migrate_ops.MigrateOperation]:
    """The check of what access sets rely on (see ``CheckAccessSetOwnersOp``),
    if the migration changes any of it."""
    metadatas = [m for m in _metadatas(autogen_context) if "rls_policies" in m.info]
    ddls = [ddl for m in metadatas for ddl in _included_ddls(autogen_context, m)]
    if not ddls:
        return []
    sub_ops = [
        sub_op
        for op in upgrade_ops.ops
        if isinstance(op, migrate_ops.ModifyTableOps)
        for sub_op in op.ops
    ]
    top_ops = [
        op for op in upgrade_ops.ops if not isinstance(op, migrate_ops.ModifyTableOps)
    ]
    changes = (
        set_creates
        or set_drops
        or any(isinstance(op, _RLS_OPS) for op in sub_ops)
        or any(
            isinstance(op, migrate_ops.CreateTableOp | migrate_ops.DropTableOp)
            for op in top_ops
        )
    )
    if not changes:
        return []
    return [
        CheckAccessSetOwnersOp(
            [
                ddl.qualified_name
                for ddl in ddls
                if ddl.kind is access_set.AccessSetKind.view
            ],
            [
                (ddl.kind.value, ddl.qualified_name, access_set._owner_name(ddl))
                for ddl in ddls
            ],
        )
    ]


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
    _warn_about_excluded_tables(autogen_context)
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
    # The helpers of access sets also read tables (and Postgres records
    # that), so unused ones are dropped as soon as the policies that used
    # them are, before the tables they read may be dropped; or, if some of
    # those policies go with their table, after the tables are dropped.
    set_creates, set_drops, late_set_drops = _access_set_ops(
        autogen_context, upgrade_ops
    )
    owner_check = _owner_check_op(
        autogen_context, upgrade_ops, set_creates, [*set_drops, *late_set_drops]
    )
    if not changes_schema:
        top_level[:0] = [*set_creates, *function_creates]
        top_level.extend([*set_drops, *late_set_drops, *function_drops])
        top_level.extend(owner_check)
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
        + list(set_drops)
        + [
            op
            for op in top_level
            if not (isinstance(op, migrate_ops.ModifyTableOps) and not op.ops)
        ]
        + list(late_set_drops)
        + list(set_creates)
        + function_creates
        + creates
        + function_drops
        + owner_check
    )


def _warn_about_excluded_tables(
    autogen_context: autogenerate_api.AutogenContext,
) -> None:
    """Warn about the tables of the metadata that this run's filters left
    out although their declared policies differ from the database.

    A path policy is written from the declarations of the tables its path
    reads (a table left out, or read through a view, because their policies
    prove it changes nothing), so a run that restricts one of those tables
    may also need to rewrite it; leaving its table out of the run keeps the
    old one, proven against the old declarations.  Policy names end with a
    hash of their whole definition, so a stale one shows as another name.
    """
    connection = autogen_context.connection
    if connection is None:
        return
    # Read, not popped: the helper operations read it after this.
    compared = _COMPARED.get(autogen_context, set())
    for metadata in _metadatas(autogen_context):
        if "rls_policies" not in metadata.info:
            continue
        resolved = policy.resolved_policies(metadata)
        for fullname, table in metadata.tables.items():
            # A table without declarations must have no policies, and no row
            # level security: paths leave it out on that basis.
            declared = resolved.get(fullname, ())
            if (table.schema, table.name) in compared:
                continue
            if not check_table_exists(connection, table.schema, table.name):
                continue
            external = {
                p.name for p in declared if isinstance(p, policy.ExternalPolicy)
            }
            wanted = {p.name for p in declared} - external
            installed = {
                p.name for p in check_rls_policies(connection, table.schema, table.name)
            } - external
            stray_rls = not declared and check_rls_enabled(
                connection, table.schema, table.name
            )
            if wanted == installed and not stray_rls:
                continue
            warnings.warn(
                f"Table {fullname!r} is left out of this autogenerate run by "
                "its include_object/include_name filters, but its declared RLS "
                f"policies differ from the database (missing: "
                f"{sorted(wanted - installed)}, not declared: "
                f"{sorted(installed - wanted)}"
                + (
                    "; row level security enabled without declared policies"
                    if stray_rls
                    else ""
                )
                + "). A path policy depends on the "
                "declarations of the tables its path reads, so a change to them "
                "can require rewriting it; include the table, or autogenerate "
                "without the filter.",
                ExcludedTablePoliciesWarning,
                stacklevel=2,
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
