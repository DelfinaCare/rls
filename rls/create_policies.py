import re
import typing

import sqlalchemy
from sqlalchemy import engine
from sqlalchemy import orm

from rls import access_set as access_set_module
from rls import paths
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


# The comment create_policies_no_commit marks the other policies it creates
# with (path policies get ``paths.PATH_POLICY_COMMENT`` and their
# assumptions), so that only its own earlier versions are dropped.
POLICY_COMMENT = "rls_policy"


def _created_here(comment: str | None) -> bool:
    return comment is not None and (
        comment == POLICY_COMMENT or comment.startswith(f"{paths.PATH_POLICY_COMMENT} ")
    )


def _drop_earlier_versions(
    connection: engine.Connection,
    tablename: str,
    schemaname: str | None,
    policies: typing.Sequence[typing.Any],
) -> None:
    hash_pattern = (
        f"[{policy_module._POLICY_HASH_ALPHABET}]"
        f"{{{policy_module._POLICY_HASH_LENGTH}}}"
    )
    current = {p.name for p in policies}
    # Only names that end with the hash of their own definition have
    # versions: a name given as is ("tenant_access") would make an unrelated
    # policy ("tenant_12345678") look like an earlier version of it.
    versions = [
        re.compile(re.escape(p.name.rsplit("_", 1)[0]) + "_" + hash_pattern)
        for p in policies
        if isinstance(p, policy_module.Policy) and policy_module._is_hashed_name(p)
    ]
    existing = connection.execute(
        sqlalchemy.text(
            "SELECT polname, obj_description(oid, 'pg_policy') FROM pg_policy "
            "WHERE polrelid = to_regclass(:table)"
        ),
        {"table": policy_module.quote_table(tablename, schemaname)},
    ).all()
    quoted_table = policy_module.quote_table(tablename, schemaname).replace(":", "\\:")
    for name, comment in existing:
        # Only versions this function created (marked by their comment): a
        # hand-written "tenant_internal" fits the shape of "tenant_<hash>".
        if (
            name in current
            or not _created_here(comment)
            or not any(v.fullmatch(name) for v in versions)
        ):
            continue
        quoted = policy_module.quote_identifier(name).replace(":", "\\:")
        connection.execute(sqlalchemy.text(f"DROP POLICY {quoted} ON {quoted_table}"))


def create_policies_no_commit(
    Base: type[orm.DeclarativeMeta | orm.DeclarativeBase],
    connection: engine.Connection,
):
    """Enable RLS and create policies for `Base.metadata.create_all()`.

    ``Base`` must have been registered with ``rls.register.base_wrapper``.
    This is idempotent: each policy is dropped (if it exists) before it is
    created, so it can be called again to re-apply the policies.  Earlier
    versions of the declared policies (the same name with another hash of
    the definition) are dropped, then the access set helpers that no policy
    uses any more; other policies that are no longer declared are not.  Transaction control is
    left to the caller, e.g. wrap the call in ``connection.begin()``.
    """
    if "rls_policies" not in Base.metadata.info:
        raise ValueError(
            f"{Base.__name__} is not registered for RLS; call "
            "rls.register.base_wrapper(Base) before create_policies_no_commit."
        )
    all_policies = policy_module.resolved_policies(Base.metadata)
    # What each path policy assumes, proven again against the declarations.
    assumed = paths.policy_assumptions(Base.metadata)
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
        # Earlier versions of the declared policies: the same base name with
        # another hash of the definition.  Left in place, an older, wider
        # version would keep granting what the new one no longer does.
        _drop_earlier_versions(connection, tablename, schemaname, rls_settings)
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
            comment = (
                paths.assumptions_comment(assumed[table, policy.name])
                if (table, policy.name) in assumed
                else POLICY_COMMENT
            )
            literal = "'" + comment.replace("'", "''") + "'"
            connection.execute(
                sqlalchemy.text(
                    f"COMMENT ON POLICY {quoted_policy} ON {quoted_table} "
                    f"IS {literal.replace(':', chr(92) + ':')}"
                )
            )
    _drop_undeclared_path_policies(connection, Base.metadata, all_policies)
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
    # Policies no longer declared are not dropped here, nor row level
    # security disabled on tables that no longer declare any, so what path
    # policies relied on is checked against the database.
    paths.check_path_assumptions(connection, paths.path_assumptions(Base.metadata))
    paths.check_installed_path_policies(connection)


def _drop_undeclared_path_policies(
    connection: engine.Connection,
    metadata: sqlalchemy.MetaData,
    all_policies: dict[str, list[typing.Any]],
) -> None:
    """Drop the permissive path policies this package created (marked by
    their comment) that are no longer declared, e.g. after a rename.

    Other policies that are no longer declared are kept, but a path policy
    relied on its proof (tables left out, a view chosen), and keeping it
    would only make ``check_installed_path_policies`` refuse a later
    restriction on a table of its path.  Restrictive ones only restrict,
    and stay (and are checked).
    """
    for fullname, table in metadata.tables.items():
        quoted_table = policy_module.quote_table(table.name, table.schema)
        current = {p.name for p in all_policies.get(fullname, [])}
        leftovers = connection.execute(
            sqlalchemy.text(
                "SELECT p.polname FROM pg_policy p "
                "WHERE p.polrelid = to_regclass(:table) AND p.polpermissive "
                "AND starts_with(obj_description(p.oid, 'pg_policy'), :marker)"
            ),
            {"table": quoted_table, "marker": paths.PATH_POLICY_COMMENT},
        ).scalars()
        for name in leftovers:
            if name in current:
                continue
            quoted = policy_module.quote_identifier(name)
            connection.execute(
                sqlalchemy.text(
                    f"DROP POLICY {quoted} ON {quoted_table}".replace(":", "\\:")
                )
            )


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
    # callable, but no policy's assumptions cover it any more.
    for _, identity, schema, name, dependents in connection.execute(
        sqlalchemy.text(_HELD_ACCESS_SETS),
        {"marker": access_set_module.ACCESS_SET_MARKER},
    ):
        if (schema, name) in wanted:
            continue
        raise access_set_module.AccessSetOwnerError(
            f"The access set object {identity} is no longer used by any policy, "
            f"but {dependents} depend on it, so it stays callable without "
            "anything checking what it relied on. Drop them (or have them read "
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
