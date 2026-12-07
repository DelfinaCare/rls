import typing

import sqlalchemy
from sqlalchemy import engine
from sqlalchemy import orm

from rls import access_set as access_set_module
from rls import policy as policy_module


def _split_table_name(
    metadata: sqlalchemy.MetaData, fullname: str
) -> tuple[str, str | None]:
    """Return the (table name, schema name) for a key of ``rls_policies``."""
    table = metadata.tables.get(fullname)
    if table is not None:
        return table.name, table.schema
    schemaname, _, tablename = fullname.rpartition(".")
    return tablename, schemaname or None


def _drop_undeclared_policies(
    connection: engine.Connection,
    tablename: str,
    schemaname: str | None,
    policies: typing.Sequence[typing.Any],
) -> None:
    """Drop the policies on a managed table that are not declared on it.

    ``create_policies_no_commit`` owns the row level security of the tables
    in the metadata (see the README's assumptions): an earlier version of a
    renamed policy, or one written by hand, would otherwise keep granting
    rows, while path proofs read only the declarations.  The names of
    ``ExternalPolicy`` declarations are kept.
    """
    declared = {p.name for p in policies}
    quoted_table = policy_module.quote_table(tablename, schemaname)
    existing = connection.execute(
        sqlalchemy.text(
            "SELECT polname FROM pg_policy WHERE polrelid = to_regclass(:table)"
        ),
        {"table": quoted_table},
    ).scalars()
    for name in existing:
        if name in declared:
            continue
        quoted = policy_module.quote_identifier(name)
        connection.execute(
            sqlalchemy.text(
                f"DROP POLICY {quoted} ON {quoted_table}".replace(":", "\\:")
            )
        )


def _disable_undeclared_rls(
    connection: engine.Connection,
    metadata: sqlalchemy.MetaData,
    all_policies: typing.Mapping[str, typing.Sequence[typing.Any]],
) -> None:
    """Drop every policy of, and disable row level security on, the tables
    of the metadata that declare no policies (any more)."""
    for fullname, table in metadata.tables.items():
        if all_policies.get(fullname):
            continue
        quoted_table = policy_module.quote_table(table.name, table.schema)
        enabled = connection.execute(
            sqlalchemy.text(
                "SELECT relrowsecurity OR relforcerowsecurity FROM pg_class "
                "WHERE oid = to_regclass(:table)"
            ),
            {"table": quoted_table},
        ).scalar()
        if enabled is None:
            # Not created (yet).
            continue
        _drop_undeclared_policies(connection, table.name, table.schema, ())
        if enabled:
            escaped = quoted_table.replace(":", "\\:")
            connection.execute(
                sqlalchemy.text(f"ALTER TABLE {escaped} NO FORCE ROW LEVEL SECURITY")
            )
            connection.execute(
                sqlalchemy.text(f"ALTER TABLE {escaped} DISABLE ROW LEVEL SECURITY")
            )


def create_policies_no_commit(
    Base: type[orm.DeclarativeMeta | orm.DeclarativeBase],
    connection: engine.Connection,
):
    """Enable RLS and create policies for `Base.metadata.create_all()`.

    ``Base`` must have been registered with ``rls.register.base_wrapper``.
    This is idempotent, so it can be called again to re-apply the policies.
    It owns the row level security of every table in ``Base.metadata``:
    policies that are not declared (other than ``ExternalPolicy`` names) are
    dropped, row level security is disabled on tables that declare none,
    and the access set helpers that no policy uses any more are dropped.
    Tables outside the metadata are left alone: a table whose model was
    deleted keeps its policies (and the helpers they use) until it is
    dropped, so drop it, or keep its class with ``__rls_policies__ = []``
    for one call (see the README's assumptions).
    Transaction control is left to the caller, e.g. wrap the call in
    ``connection.begin()``.
    """
    if "rls_policies" not in Base.metadata.info:
        raise ValueError(
            f"{Base.__name__} is not registered for RLS; call "
            "rls.register.base_wrapper(Base) before create_policies_no_commit."
        )
    all_policies = policy_module.resolved_policies(Base.metadata)
    # Policies may call these helper functions, so they are created first.
    for function in policy_module.row_visible_functions(Base.metadata):
        connection.execute(sqlalchemy.text(function.create_sql.replace(":", "\\:")))
    helpers = access_set_module.access_set_ddls(Base.metadata)
    for ddl in helpers:
        create_access_set(connection, ddl, check_owner=False)
    for table, rls_settings in all_policies.items():
        if not rls_settings:
            continue
        policy_module.check_unique_policy_names(table, rls_settings)
        tablename, schemaname = _split_table_name(Base.metadata, table)
        quoted_table = policy_module.quote_table(tablename, schemaname).replace(
            ":", "\\:"
        )
        # enable
        stmt = sqlalchemy.text(f"ALTER TABLE {quoted_table} ENABLE ROW LEVEL SECURITY")
        connection.execute(stmt)
        # force unless the table opted out (NO FORCE keeps re-runs consistent)
        mode = policy_module.RlsMode(
            Base.metadata.info.get("rls_modes", {}).get(
                table, policy_module.DEFAULT_RLS_MODE
            )
        )
        force = (
            "FORCE" if mode == policy_module.RlsMode.enable_and_force else "NO FORCE"
        )
        stmt = sqlalchemy.text(f"ALTER TABLE {quoted_table} {force} ROW LEVEL SECURITY")
        connection.execute(stmt)
        _drop_undeclared_policies(connection, tablename, schemaname, rls_settings)
        # policies (external policies are managed elsewhere)
        for policy in rls_settings:
            if isinstance(policy, policy_module.ExternalPolicy):
                continue
            quoted_policy = policy_module.quote_identifier(policy.name).replace(
                ":", "\\:"
            )
            connection.execute(
                sqlalchemy.text(
                    f"DROP POLICY IF EXISTS {quoted_policy} ON {quoted_table}"
                )
            )
            connection.execute(
                policy.render_policy(table_name=tablename, schemaname=schemaname)
            )
    _disable_undeclared_rls(connection, Base.metadata, all_policies)
    # Once every table has its final row level security settings, including
    # views that already existed.
    access_set_module.check_view_owners(
        connection,
        [
            ddl.qualified_name
            for ddl in helpers
            if ddl.kind is access_set_module.AccessSetKind.view
        ],
    )
    _drop_unused_access_sets(connection, Base.metadata, helpers)


# The helpers this package made (marked by their comment) that nothing uses:
# no policy, view or other object depends on them.
_UNUSED_ACCESS_SETS = (
    "SELECT 'FUNCTION', o.oid::regprocedure::text, n.nspname, o.proname, "
    "pg_has_role(current_user, o.proowner, 'MEMBER') "
    "FROM pg_proc o JOIN pg_namespace n ON n.oid = o.pronamespace "
    "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') "
    "AND starts_with(obj_description(o.oid, 'pg_proc'), :marker) "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.refclassid = "
    "'pg_proc'::regclass AND d.refobjid = o.oid AND d.deptype = 'n') "
    "UNION ALL "
    "SELECT 'VIEW', o.oid::regclass::text, n.nspname, o.relname, "
    "pg_has_role(current_user, o.relowner, 'MEMBER') "
    "FROM pg_class o JOIN pg_namespace n ON n.oid = o.relnamespace "
    "WHERE o.relkind = 'v' "
    "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
    "AND starts_with(obj_description(o.oid, 'pg_class'), :marker) "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.refclassid = "
    "'pg_class'::regclass AND d.refobjid = o.oid AND d.deptype = 'n')"
)


# The helpers this package made that no policy uses but other objects (a
# view reading one, say) still depend on, with those objects.
_HELD_ACCESS_SETS = (
    "SELECT kind, identity, nspname, name, dependents FROM ("
    "SELECT 'FUNCTION' AS kind, o.oid::regprocedure::text AS identity, "
    "n.nspname, o.proname AS name, "
    "(SELECT string_agg(pg_describe_object(d.classid, d.objid, d.objsubid), ', ') "
    "FROM pg_depend d WHERE d.refclassid = 'pg_proc'::regclass "
    "AND d.refobjid = o.oid AND d.deptype = 'n') AS dependents, "
    "EXISTS (SELECT 1 FROM pg_depend d WHERE d.refclassid = 'pg_proc'::regclass "
    "AND d.refobjid = o.oid AND d.deptype = 'n' "
    "AND d.classid = 'pg_policy'::regclass) AS used "
    "FROM pg_proc o JOIN pg_namespace n ON n.oid = o.pronamespace "
    "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') "
    "AND starts_with(obj_description(o.oid, 'pg_proc'), :marker) "
    "UNION ALL "
    "SELECT 'VIEW', o.oid::regclass::text, n.nspname, o.relname, "
    "(SELECT string_agg(pg_describe_object(d.classid, d.objid, d.objsubid), ', ') "
    "FROM pg_depend d WHERE d.refclassid = 'pg_class'::regclass "
    "AND d.refobjid = o.oid AND d.deptype = 'n'), "
    "EXISTS (SELECT 1 FROM pg_depend d WHERE d.refclassid = 'pg_class'::regclass "
    "AND d.refobjid = o.oid AND d.deptype = 'n' "
    "AND d.classid = 'pg_policy'::regclass) "
    "FROM pg_class o JOIN pg_namespace n ON n.oid = o.relnamespace "
    "WHERE o.relkind = 'v' "
    "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
    "AND starts_with(obj_description(o.oid, 'pg_class'), :marker)"
    ") helpers WHERE dependents IS NOT NULL AND NOT used"
)


def _drop_unused_access_sets(
    connection: engine.Connection,
    metadata: sqlalchemy.MetaData,
    helpers: typing.Sequence[access_set_module.AccessSetDDL],
) -> None:
    """Drop the helpers no policy uses any more, in every schema (one a
    retired helper was created in may no longer be declared anywhere).

    A helper stays valid after the policy that used it changes (another
    strategy chosen, another path): a view would still be granted, read
    the tables with its owner's privileges and return the keys it was made
    for.  Alembic autogenerate drops them too.
    """
    current_schema: str = connection.execute(
        sqlalchemy.text("SELECT current_schema()")
    ).scalar_one()
    wanted = {(ddl.schema or current_schema, ddl.name) for ddl in helpers}
    dropped = True
    while dropped:
        # Again after dropping: a helper may have been used only by another.
        dropped = False
        unused = connection.execute(
            sqlalchemy.text(_UNUSED_ACCESS_SETS),
            {"marker": access_set_module.ACCESS_SET_MARKER},
        ).all()
        for kind, identity, schema, name, droppable in unused:
            if (schema, name) in wanted:
                continue
            if not droppable:
                raise access_set_module.AccessSetOwnerError(
                    f"The access set object {identity} is no longer used, but "
                    "the current role cannot drop it, and it could still return "
                    "keys to the roles granted it. Drop it as its owner or an "
                    "administrator."
                )
            connection.execute(
                sqlalchemy.text(f"DROP {kind} {identity}".replace(":", "\\:"))
            )
            dropped = True
    # Kept only by other objects (a report view reading it, say): still
    # callable, though no policy uses it any more.
    for _, identity, schema, name, dependents in connection.execute(
        sqlalchemy.text(_HELD_ACCESS_SETS),
        {"marker": access_set_module.ACCESS_SET_MARKER},
    ):
        if (schema, name) in wanted:
            continue
        raise access_set_module.AccessSetOwnerError(
            f"The access set object {identity} is no longer used by any policy, "
            f"but {dependents} depend on it, so it stays callable. Drop them (or have them read "
            "the tables), so that it can be dropped."
        )


def create_access_set(
    connection: engine.Connection,
    ddl: access_set_module.AccessSetDDL,
    check_owner: bool = True,
) -> None:
    """Create an access set's database object unless it already exists.

    Its name covers its whole definition, so an existing object of that name
    is already up to date.  Helpers that are no longer used are not dropped
    here (``create_policies_no_commit`` drops them).
    With ``check_owner``, a view is checked with ``access_set.check_view_owner``
    (pass False to check later, once the tables' row level security is set).
    """
    # A helper without a schema is created in the current schema; one of
    # the same name elsewhere on the search_path reads other tables.
    catalog, namespace, extra = (
        ("pg_proc", "pronamespace", "proname = :name AND pronargs = 0")
        if ddl.kind is access_set_module.AccessSetKind.function
        else ("pg_class", "relnamespace", "relname = :name AND relkind = 'v'")
    )
    schema = "current_schema()" if ddl.schema is None else ":schema"
    exists = connection.execute(
        sqlalchemy.text(
            f"SELECT EXISTS (SELECT 1 FROM {catalog} o "
            f"JOIN pg_namespace n ON n.oid = o.{namespace} "
            f"WHERE n.nspname = {schema} AND {extra})"
        ),
        {"name": ddl.name, "schema": ddl.schema},
    ).scalar_one()
    if not exists:
        for statement in ddl.statements:
            connection.execute(sqlalchemy.text(statement.replace(":", "\\:")))
    else:
        # The name is predictable: an object another role created under it
        # would be trusted to return the right keys.
        access_set_module.check_object_owner(connection, ddl)
    if check_owner:
        access_set_module.check_view_owner(connection, ddl)
