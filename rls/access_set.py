"""Access sets: cross-table policy subqueries scoped to the session.

A policy such as "providers can see the rows of their practices' patients" reads
other tables, and Postgres applies those tables' own policies inside the
policy's subquery, recursively.  Every statement on the table then plans that
whole tree, which can take far longer than running the statement.

A ``AccessSet`` declares such a subquery once, as the set of keys the
session identity (its context values) gives access to, and lets the policy
test membership with ``access_set.contains(column)``.  Its ``strategy`` decides
how that is written:

``Strategy.inline``
    A correlated ``EXISTS`` in the policy itself, as a hand-written policy
    would be.  No database object.
``Strategy.function``
    ``column IN (SELECT <function>())``: the set is computed by a
    ``STABLE`` SQL function, planned separately from the statement and run
    once per statement.  Cheap to plan; it materializes the whole set.
``Strategy.view``
    ``EXISTS (SELECT 1 FROM <view> WHERE <view>.set_key = column)``: a
    ``security_barrier`` view the planner inlines, so the access set remains an
    index probe per row.  The view reads the tables with its owner's
    privileges, so it only avoids the nested policies if its owner is not
    subject to them.

See the README ("Access sets") for when to use which.
"""

import dataclasses
import enum
import hashlib
import json
import re
import typing
from collections import abc

import sqlalchemy
from sqlalchemy import sql
from sqlalchemy.ext import compiler as sa_compiler
from sqlalchemy.sql import elements
from sqlalchemy.sql import selectable
from sqlalchemy.sql import visitors

from rls import policy

ACCESS_SET_MARKER = "rls_access_set "
_OBJECT_PREFIX = "rls_access_set_"
_HASH_LENGTH = 8
_NAME_PATTERN = re.compile(r"[a-z_][a-z0-9_]*")
# The name of the view's single column.  It never meets a column of the
# policy's table: the policy compares it with a table-qualified column.
VIEW_KEY_COLUMN = "set_key"


class AccessSetOwnerError(RuntimeError):
    """A view helper's owner is subject to the row level security of a table
    the view reads."""


# The tables a view reads whose policies its owner is subject to: the owner
# is not a superuser, has no BYPASSRLS, and does not own the table, directly
# or through an inherited role membership (or owns it with FORCE ROW LEVEL
# SECURITY).
_VIEW_OWNER_CHECK = (
    "SELECT DISTINCT c.oid::regclass::text FROM pg_class v "
    "JOIN pg_rewrite r ON r.ev_class = v.oid "
    "JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid "
    "AND d.refclassid = 'pg_class'::regclass "
    "JOIN pg_class c ON c.oid = d.refobjid AND c.oid <> v.oid "
    "JOIN pg_roles o ON o.oid = v.relowner "
    "WHERE v.oid = CAST(:view AS regclass) AND c.relrowsecurity "
    "AND NOT (o.rolsuper OR o.rolbypassrls "
    "OR (pg_has_role(o.oid, c.relowner, 'USAGE') AND NOT c.relforcerowsecurity)) "
    "ORDER BY 1"
)


def check_object_owner(connection: sqlalchemy.Connection, ddl: AccessSetDDL) -> None:
    """Raise ``AccessSetOwnerError`` unless the existing object ``ddl``
    creates is owned by its ``owner``, or, without one, by an administrator
    (a superuser or a role with BYPASSRLS) or the current role, which would
    have created it.

    Object names are predictable, so another role allowed to create objects
    in the schema could otherwise create one first, returning any keys.
    """
    check_object_owners(
        connection, [(ddl.kind.value, ddl.qualified_name, _owner_name(ddl))]
    )


def check_object_owners(
    connection: sqlalchemy.Connection,
    objects: abc.Sequence[tuple[str, str, str | None]],
) -> None:
    """``check_object_owner`` for existing objects given as (kind, qualified
    name, owner as rendered in ``OWNER TO``, or None); objects that do not
    exist are skipped."""
    for kind, qualified_name, expected in objects:
        name, sql, params = _object_owner_query(kind, qualified_name, expected)
        row = connection.execute(sqlalchemy.text(sql), params).one_or_none()
        if row is None:
            continue
        owner, ok = row
        if ok:
            continue
        raise AccessSetOwnerError(
            f"The existing access set object {name} is owned by {owner!r}, "
            + (
                f"not {expected}"
                if expected is not None
                else "which is neither an administrator nor the current role"
            )
            + ", so this package did not create it. Drop it as an administrator."
        )


def _object_owner_query(
    kind: str, qualified_name: str, expected: str | None
) -> tuple[str, str, dict[str, str]]:
    """The object's name as Postgres resolves it, and a query of its owner
    and whether that owner is trusted (no row if it does not exist)."""
    if AccessSetKind(kind) is AccessSetKind.function:
        catalog, column, cast = "pg_proc", "proowner", "regprocedure"
        name = f"{qualified_name}()"
    else:
        catalog, column, cast = "pg_class", "relowner", "regclass"
        name = qualified_name
    params = {"name": name}
    if expected is None:
        trusted = "r.rolsuper OR r.rolbypassrls OR r.rolname = current_user"
    elif expected.upper() in ("CURRENT_USER", "CURRENT_ROLE", "SESSION_USER"):
        # A keyword, resolved by Postgres as in OWNER TO.
        trusted = f"r.rolname = {expected.lower()}"
    else:
        trusted = "r.rolname = :expected"
        params["expected"] = (
            expected[1:-1].replace('""', '"') if expected.startswith('"') else expected
        )
    sql = (
        f"SELECT r.rolname, {trusted} "
        f"FROM {catalog} o JOIN pg_roles r ON r.oid = o.{column} "
        f"WHERE o.oid = to_{cast}(:name)"
    )
    return name, sql, params


def owner_violations(
    views: abc.Sequence[str],
    objects: abc.Sequence[tuple[str, str, str | None]],
) -> list[tuple[str, dict[str, str], str]]:
    """What ``check_object_owners`` and ``check_view_owners`` check, as
    (query returning true if the check fails, its parameters, message), for
    migrations rendered as SQL, which cannot run them."""
    checks = []
    for kind, qualified_name, expected in objects:
        name, sql, params = _object_owner_query(kind, qualified_name, expected)
        checks.append(
            (
                (
                    f"SELECT EXISTS (SELECT 1 FROM ({sql}) q (owner, trusted) "
                    "WHERE NOT q.trusted)"
                ),
                params,
                (
                    f"The access set object {name} is owned by a role this package "
                    "does not trust (see rls.access_set.check_object_owner)."
                ),
            )
        )
    for view in views:
        checks.append(
            (
                f"SELECT EXISTS ({_VIEW_OWNER_CHECK})",
                {"view": view},
                (
                    f"The owner of access set view {view} is subject to the row "
                    "level security of a table it reads (see "
                    "rls.access_set.check_view_owner)."
                ),
            )
        )
    return checks


def _owner_name(ddl: AccessSetDDL) -> str | None:
    """The role ``ddl``'s ``ALTER ... OWNER TO`` statement names, as rendered
    there (quoted if needed, or a keyword such as CURRENT_USER): what follows
    the known prefix, whatever the (quoted) role name contains."""
    prefix = f"ALTER {ddl.comment_target} OWNER TO "
    for statement in ddl.create:
        if statement.startswith(prefix):
            return statement[len(prefix) :]
    return None


def check_view_owner(connection: sqlalchemy.Connection, ddl: AccessSetDDL) -> None:
    """Raise ``AccessSetOwnerError`` if the view ``ddl`` created is owned by a
    role subject to the policies of the tables it reads.

    Run it once the tables have their final row level security settings.

    Such a view gives no planning benefit (Postgres plans those policies
    again) and evaluates them as its owner rather than as the session's
    role.  This package assumes migrations run as an administrator, or that
    ``owner`` names a role with BYPASSRLS.
    """
    if ddl.kind is AccessSetKind.view:
        check_view_owners(connection, [ddl.qualified_name])


def check_view_owners(
    connection: sqlalchemy.Connection, views: abc.Sequence[str]
) -> None:
    """``check_view_owner`` for the views named (qualified, quoted)."""
    for view in views:
        tables = (
            connection.execute(sqlalchemy.text(_VIEW_OWNER_CHECK), {"view": view})
            .scalars()
            .all()
        )
        if not tables:
            continue
        raise AccessSetOwnerError(
            f"The owner of access set view {view} is subject "
            f"to the row level security of {tables}. Create it as an "
            "administrator (a superuser or a role with BYPASSRLS), or pass an "
            "owner that bypasses row level security."
        )


class Strategy(str, enum.Enum):
    inline = "INLINE"
    function = "FUNCTION"
    view = "VIEW"


class AccessSetKind(str, enum.Enum):
    function = "FUNCTION"
    view = "VIEW"


def _quote_schema(schema: str) -> str:
    return policy._IDENTIFIER_PREPARER.quote_schema(schema)


def _sql_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


@dataclasses.dataclass(frozen=True)
class AccessSetDDL:
    """The statements that create and drop an access set's database object.

    ``create`` does not include the ``COMMENT`` that marks the object as
    managed by this package; ``statements`` does.  The comment stores
    ``create`` and ``drop``, so a helper found in the database can be dropped
    and recreated (e.g. by a migration's downgrade) without its declaration.
    """

    kind: AccessSetKind
    name: str
    schema: str | None
    create: tuple[str, ...]
    drop: str

    @property
    def qualified_name(self) -> str:
        quoted = policy.quote_identifier(self.name)
        if self.schema is None:
            return quoted
        return f"{_quote_schema(self.schema)}.{quoted}"

    @property
    def comment_target(self) -> str:
        if self.kind is AccessSetKind.function:
            return f"FUNCTION {self.qualified_name}()"
        return f"VIEW {self.qualified_name}"

    @property
    def comment(self) -> str:
        return ACCESS_SET_MARKER + json.dumps(
            {
                "kind": self.kind.value,
                "name": self.name,
                "schema": self.schema,
                "create": list(self.create),
                "drop": self.drop,
            },
            sort_keys=True,
        )

    @property
    def statements(self) -> tuple[str, ...]:
        comment = f"COMMENT ON {self.comment_target} IS {_sql_string(self.comment)}"
        return (self.create[0], comment, *self.create[1:])

    def in_schema(self, schema: str) -> AccessSetDDL:
        """The same helper, qualified with the schema it was found in.

        A helper declared without a schema is created in, and named in its
        statements by, the connection's current schema; replaying them from
        another search_path would target another schema.
        """
        if self.schema is not None:
            return self
        unqualified = policy.quote_identifier(self.name)
        qualified = AccessSetDDL(self.kind, self.name, schema, ("",), "").qualified_name
        # The name also appears in string literals ('name()'::regprocedure),
        # where the schema's quotes must be escaped; placeholders keep the
        # identifier replacement out of them.
        literals = {
            "\x00rls_function\x00": (f"{unqualified}()", f"{qualified}()"),
            "\x00rls_relation\x00": (unqualified, qualified),
        }

        def qualify(statement: str) -> str:
            for marker, (old, _) in literals.items():
                statement = statement.replace(_sql_string(old), marker)
            statement = statement.replace(unqualified, qualified)
            for marker, (_, new) in literals.items():
                statement = statement.replace(marker, _sql_string(new))
            return statement

        return AccessSetDDL(
            self.kind,
            self.name,
            schema,
            tuple(qualify(statement) for statement in self.create),
            qualify(self.drop),
        )

    @classmethod
    def from_comment(cls, comment: str | None) -> AccessSetDDL | None:
        """Read the helper described by a comment written by ``comment``."""
        if comment is None or not comment.startswith(ACCESS_SET_MARKER):
            return None
        try:
            data = json.loads(comment[len(ACCESS_SET_MARKER) :])
            return cls(
                kind=AccessSetKind(data["kind"]),
                name=data["name"],
                schema=data["schema"],
                create=tuple(data["create"]),
                drop=data["drop"],
            )
        except ValueError, KeyError, TypeError:
            return None


@dataclasses.dataclass(frozen=True)
class AccessSet:
    """A set of keys that the session's context values give access to.

    Build it with ``AccessSet.from_sqla`` and use it in a policy
    expression with ``contains``.
    """

    name: str
    strategy: Strategy
    query_sql: str
    key_type: str
    comparator_names: tuple[str, ...]
    security_definer: bool = False
    owner: str | None = None
    grant_to: tuple[str, ...] = ("PUBLIC",)
    schema: str | None = None
    parallel_safe: bool = False
    # The query (its key labeled VIEW_KEY_COLUMN), to build the EXISTS of the
    # inline strategy.
    # Excluded from comparisons: ``==`` on SQL expressions builds SQL.
    query: selectable.Select = dataclasses.field(
        compare=False, repr=False, kw_only=True
    )
    condition_args: tuple[policy.ConditionArg, ...] = dataclasses.field(
        default=(), compare=False, repr=False, kw_only=True
    )
    # For a view, the check that the session may read every table it reads
    # (None if it reads none), which the policy also makes (see _membership).
    privilege_check: elements.ColumnElement | None = dataclasses.field(
        default=None, compare=False, repr=False, kw_only=True
    )

    @classmethod
    def from_sqla(
        cls,
        name: str,
        query: abc.Callable[..., selectable.Select],
        condition_args: abc.Sequence[policy.ConditionArg],
        strategy: Strategy | str = Strategy.function,
        *,
        security_definer: bool = False,
        owner: str | None = None,
        grant_to: abc.Sequence[str] = ("PUBLIC",),
        schema: str | None = None,
        parallel_safe: bool = False,
        _generated: bool = False,
    ) -> AccessSet:
        """Declare an access set.

        ``query`` receives the context values of ``condition_args`` (in
        order) and returns a ``SELECT`` of exactly one column: the keys the
        session can access, e.g. the ids of the patients of the current
        provider's practices.  It must filter on the context values, and
        should return only what the policies of the tables it reads would
        let the session see (see the README).  An access set returns no keys
        while any of its context values is unset (``contains`` is then false).

        ``name`` is a lowercase identifier.  The database object is named
        ``rls_access_set_<name>_<hash>``, where the hash covers its whole
        definition, so changing the access set renames it and the policies that
        use it.

        ``security_definer`` (function strategy only) runs the function with
        its owner's privileges.  ``owner`` (function and view strategies)
        makes the given role the helper's owner; the role running the DDL
        must be a member of it.  ``grant_to`` lists the roles that may
        execute the function or select from the view: every role that
        queries a table whose policies use the access set needs it.  ``schema``
        is the schema of the helper; by default it is created in, and its
        tables resolved from, the connection's ``search_path``, like the
        policies.

        ``parallel_safe`` (function strategy only) declares the function
        ``PARALLEL SAFE``, so that parallel workers may call it; only set it
        if every function the query calls is parallel safe, and so is every
        function the policies of the tables it reads call (unless
        ``security_definer`` bypasses them): Postgres does not check.  By default it is ``PARALLEL RESTRICTED``: queries using
        it can still be parallel, but it runs in the leader.
        """
        strategy = Strategy(strategy)
        if not _NAME_PATTERN.fullmatch(name):
            raise ValueError(
                f"Access set name {name!r} must be a lowercase identifier "
                "(letters, digits and underscores)"
            )
        if not condition_args:
            raise ValueError(
                f"Access set {name!r} has no condition_args: a session "
                "access set must be scoped to the session's context values"
            )
        if isinstance(grant_to, str):
            raise TypeError("grant_to must be a sequence of role names, not a string")
        if not grant_to:
            raise ValueError(
                "grant_to must not be empty: every role that queries a table "
                "whose policies use the access set needs access to it"
            )
        if security_definer and strategy is not Strategy.function:
            raise ValueError("security_definer is only supported by Strategy.function")
        if parallel_safe and strategy is not Strategy.function:
            raise ValueError("parallel_safe is only supported by Strategy.function")
        if owner is not None and strategy is Strategy.inline:
            raise ValueError("owner is not supported by Strategy.inline")
        values = [
            policy._wrap_rls_value_setting(arg.comparator_name, arg.type)
            for arg in condition_args
        ]
        select = query(*values)
        if not isinstance(select, selectable.Select):
            raise TypeError(
                f"The query of access set {name!r} must return a "
                f"sqlalchemy Select, not {type(select).__name__}"
            )
        if len(select.selected_columns) != 1:
            raise ValueError(
                f"The query of access set {name!r} must select exactly one "
                f"column (the key), not {len(select.selected_columns)}"
            )
        key = select.selected_columns[0]
        key_type = key.type
        if isinstance(key_type, sqlalchemy.types.NullType):
            raise TypeError(
                f"The key column of access set {name!r} has no type; "
                "select a typed column or cast it"
            )
        select = select.with_only_columns(
            key.label(VIEW_KEY_COLUMN), maintain_column_froms=True
        )
        if access_sets_in(select):
            raise ValueError(
                f"The query of access set {name!r} uses another session "
                "access set; nested access sets are not supported. Write the inner "
                "condition into the query instead."
            )
        # The database object returns no keys while a context value is
        # unset, so that a role selecting from it directly gets nothing even
        # from a query that is not strict in the value (e.g. one using
        # coalesce()).  The check references the key: a condition without
        # column references in a query that joins several tables makes
        # Postgres plan the joins far longer (20x for 8 tables), while this
        # one costs nothing, and Postgres still flattens the derived table.
        # A NULL key never matches a membership test, so dropping NULL keys
        # changes nothing else.  Only NULL itself: a composite key with NULL
        # fields, such as (1, NULL), is not NULL to IS DISTINCT FROM (though
        # IS NOT NULL is false for it), and it equals itself as a record.
        #
        # A view reads its tables with its owner's privileges, so it raises
        # an error for a role that may not select from all of them,
        # table-wide, as the inline subquery would (see _view_privileges);
        # returning no keys would let NOT contains() grant every row.  The
        # check is outside the CASE, which would only drop the keys.  The
        # tables are cast to regclass
        # when the view is created, so the caller's search_path cannot
        # substitute others.  (A SECURITY DEFINER function cannot check: in
        # it, the current role is its owner; only grant_to limits callers.)
        conditions: list[typing.Any] = [value.is_not(None) for value in values]
        privilege_check: typing.Any = None
        if strategy is Strategy.view:
            privileges = _view_privileges(name, select)
            if privileges:
                # In a scalar subquery, evaluated once per statement.
                privilege_check = sqlalchemy.select(
                    sql.and_(*privileges)
                ).scalar_subquery()
        if not (
            _generated
            and isinstance(key, sqlalchemy.ColumnClause)
            and isinstance(key.table, sqlalchemy.TableClause)
            and _is_plain(select)
        ):
            # A query's conditions, or a key computed from its rows, could
            # fail on rows an unset value lets through (WHERE 1 / coalesce(
            # value, 0) > 0, max(...)): those are checked before them.  Only
            # the plain joins Policy.from_path writes, which compare columns
            # with the value and nothing else, keep the cheaper check on the
            # key (``_generated``).
            select = select.where(*conditions)
        keys = select.subquery(f"{_OBJECT_PREFIX}keys")
        guarded = sqlalchemy.select(keys.c[VIEW_KEY_COLUMN]).where(
            sql.case((sql.and_(*conditions), keys.c[VIEW_KEY_COLUMN])).is_distinct_from(
                None
            )
        )
        if privilege_check is not None:
            # Without column references, a One-Time Filter: Postgres checks
            # it before reading any row, so it raises even when the query
            # returns none (an unset context value).
            guarded = guarded.where(
                _or_raise(
                    privilege_check,
                    f"permission denied for the tables access set {name} reads",
                )
            )
        query_sql = str(
            guarded.compile(
                dialect=policy._POSTGRES_DIALECT,
                compile_kwargs={"literal_binds": True},
            )
        )
        comparator_names = tuple(
            dict.fromkeys(arg.comparator_name for arg in condition_args)
        )
        return cls(
            name=name,
            strategy=strategy,
            query_sql=query_sql,
            key_type=key_type.compile(dialect=policy._POSTGRES_DIALECT),
            comparator_names=comparator_names,
            security_definer=security_definer,
            owner=owner,
            grant_to=tuple(grant_to),
            schema=schema,
            parallel_safe=parallel_safe,
            query=select,
            condition_args=tuple(condition_args),
            privilege_check=privilege_check,
        )

    @property
    def object_name(self) -> str | None:
        """The name of the database object, or None for ``Strategy.inline``."""
        if self.strategy is Strategy.inline:
            return None
        definition = json.dumps(
            [
                self.strategy.value,
                self.query_sql,
                self.key_type,
                self.security_definer,
                self.owner,
                sorted(self.grant_to),
                self.schema,
                self.parallel_safe,
            ]
        )
        digest = hashlib.sha256(definition.encode()).hexdigest()[:_HASH_LENGTH]
        keep = policy._MAX_IDENTIFIER_BYTES - _HASH_LENGTH - 1
        base = f"{_OBJECT_PREFIX}{self.name}".encode()[:keep].decode(errors="ignore")
        return f"{base}_{digest}"

    @property
    def ddl(self) -> AccessSetDDL | None:
        """The statements that create and drop the database object."""
        name = self.object_name
        if name is None:
            return None
        kind = (
            AccessSetKind.function
            if self.strategy is Strategy.function
            else AccessSetKind.view
        )
        skeleton = AccessSetDDL(kind, name, self.schema, ("",), "")
        target = skeleton.comment_target
        roles = ", ".join(policy.render_role(role) for role in self.grant_to)
        if kind is AccessSetKind.function:
            # A SQL-standard body (BEGIN ATOMIC) is parsed when the function
            # is created, so its tables and functions are resolved then, as
            # in views and policies, and not on the caller's search_path.
            # The search_path is pinned all the same.
            security = " SECURITY DEFINER" if self.security_definer else ""
            # Postgres trusts the label: a query calling a function that is
            # not parallel safe must not run in a worker.
            parallel = "SAFE" if self.parallel_safe else "RESTRICTED"
            create = [
                (
                    f"CREATE FUNCTION {skeleton.qualified_name}() "
                    f"RETURNS SETOF {self.key_type} LANGUAGE sql STABLE "
                    f"PARALLEL {parallel}{security} "
                    "SET search_path = pg_catalog, pg_temp\n"
                    f"BEGIN ATOMIC\n{self.query_sql};\nEND"
                ),
                f"REVOKE ALL ON {target} FROM PUBLIC",
                _revoke_inherited(kind, skeleton.qualified_name),
                f"GRANT EXECUTE ON {target} TO {roles}",
            ]
            drop = f"DROP FUNCTION IF EXISTS {skeleton.qualified_name}()"
        else:
            create = [
                (
                    f"CREATE VIEW {skeleton.qualified_name} "
                    f"({policy.quote_identifier(VIEW_KEY_COLUMN)}) "
                    f"WITH (security_barrier) AS\n{self.query_sql}"
                ),
                _revoke_inherited(kind, skeleton.qualified_name),
                f"GRANT SELECT ON {skeleton.qualified_name} TO {roles}",
            ]
            drop = f"DROP VIEW IF EXISTS {skeleton.qualified_name}"
        if self.owner is not None:
            create.append(f"ALTER {target} OWNER TO {policy.render_role(self.owner)}")
        return AccessSetDDL(kind, name, self.schema, tuple(create), drop)

    def contains(self, column: elements.ColumnElement) -> elements.ColumnElement:
        """Whether ``column`` (of the policy's table) is one of the keys.

        ``column`` must be bound to the table the policy is on, so that it is
        rendered qualified with the table's name, e.g.
        ``sqlalchemy.table("notes", sqlalchemy.column("account_id")).c.account_id``
        or ``Note.__table__.c.account_id``.  The policy is compiled before it
        is attached to a table, so an unbound column would not be correlated
        with the policy's row.
        """
        table = getattr(column, "table", None)
        column_name = getattr(column, "name", None)
        if not isinstance(table, sqlalchemy.TableClause) or column_name is None:
            raise ValueError(
                f"Access set {self.name!r}: contains() needs a column bound "
                "to the policy's table, e.g. sqlalchemy.table('notes', "
                "sqlalchemy.column('account_id')).c.account_id"
            )
        # The access set matches nothing while a context value is unset.  The
        # check comes first in an AND, so Postgres skips the access set when it
        # fails, and index scans in it never see the NULL (GIN rejects some
        # array searches containing NULLs); it also covers queries that
        # return rows from no input rows (an aggregate without GROUP BY).
        # It is part of the policy rather than of the access set's query: a
        # condition without column references in a query that joins several
        # tables makes Postgres plan the joins far longer (20x for 8 tables).
        #
        # Not for a view: it checks the session's privileges before the
        # unset value (see from_sqla), and this check, failing first, would
        # skip that and let NOT contains() grant every row to a role the
        # inline subquery refuses.  The view checks the value itself.
        guards = (
            []
            if self.strategy is Strategy.view
            else [
                policy._wrap_rls_value_setting(arg.comparator_name, arg.type).is_not(
                    None
                )
                for arg in self.condition_args
            ]
        )
        membership = self._membership(table, column_name, column.type)
        return _Membership(sql.and_(*guards, membership), self)

    def _membership(
        self,
        table: sqlalchemy.TableClause,
        column_name: str,
        column_type: typing.Any,
    ) -> elements.ColumnElement:
        outer = sql.literal_column(
            f"{policy.quote_table(table.name, table.schema)}."
            f"{policy.quote_identifier(column_name)}",
            type_=column_type,
        )
        match self.strategy:
            case Strategy.inline:
                key = self.query.selected_columns[0]
                key = getattr(key, "element", key)
                # The policy's column is qualified with its table's name only,
                # so any table or alias of that name in the query, whatever
                # its schema, would capture the reference.
                names = _from_names(self.query)
                if (
                    isinstance(key, sqlalchemy.ColumnClause)
                    and isinstance(key.table, sqlalchemy.TableClause)
                    and names is not None
                    and _truncated(table.name) not in names
                    and _is_plain(self.query)
                ):
                    # The correlated EXISTS a policy would be written with.
                    return (
                        self.query.with_only_columns(
                            sql.literal_column("1"), maintain_column_froms=True
                        )
                        .where(key == outer)
                        .exists()
                    )
                # Otherwise a derived table, which costs more to plan: the
                # policy's column cannot resolve to a table the query reads,
                # a set-returning key (e.g. unnest()) stays out of WHERE, and
                # the comparison applies after LIMIT, GROUP BY, DISTINCT...
                # The alias must not be the policy table's name either.
                # Postgres truncates both names to the same length, so
                # they are compared truncated.
                alias = _truncated(f"{_OBJECT_PREFIX}{self.name}")
                if alias == _truncated(table.name):
                    alias = _truncated(f"{_OBJECT_PREFIX}q_{self.name}")
                if alias == _truncated(table.name):
                    alias = _truncated(f"{_OBJECT_PREFIX}r_{self.name}")
                derived = self.query.subquery(alias)
                return (
                    sqlalchemy.select(sql.literal_column("1"))
                    .select_from(derived)
                    .where(derived.c[VIEW_KEY_COLUMN] == outer)
                    .exists()
                )
            case Strategy.function:
                ddl = typing.cast(AccessSetDDL, self.ddl)
                # IN is NULL rather than false when the set or the column
                # holds NULLs; EXISTS (the other strategies) is false.  The
                # same answer keeps a negated access set equivalent.
                return sql.func.coalesce(
                    outer.in_(
                        sqlalchemy.select(
                            sql.literal_column(
                                f"{ddl.qualified_name}()", type_=column_type
                            )
                        )
                    ),
                    sql.false(),
                    type_=sqlalchemy.Boolean,
                )
            case Strategy.view:
                ddl = typing.cast(AccessSetDDL, self.ddl)
                view = sqlalchemy.table(
                    ddl.name,
                    sqlalchemy.column(VIEW_KEY_COLUMN, column_type),
                    schema=ddl.schema,
                )
                member = (
                    sqlalchemy.select(sql.literal_column("1"))
                    .select_from(view)
                    .where(view.c[VIEW_KEY_COLUMN] == outer)
                    .exists()
                )
                if self.privilege_check is None:
                    return member
                # The view checks too, but Postgres skips a view whose query
                # it proves empty (WHERE false, an empty IN), and the view
                # then returns no keys, which NOT contains() turns into every
                # row.  So the policy checks first, in a CASE (whose order
                # Postgres keeps), and raises as the inline subquery would.
                return _or_raise(
                    self.privilege_check,
                    f"permission denied for the tables access set {self.name} reads",
                    then=member,
                )
        raise AssertionError(self.strategy)


def _or_raise(
    check: elements.ColumnElement,
    message: str,
    then: elements.ColumnElement | None = None,
) -> elements.ColumnElement:
    """``then`` (true by default) if ``check`` is true; raises an error (an
    invalid integer that reads ``message`` and the current role) if it is
    false.

    Plain SQL has no RAISE.  The cast reads ``current_user``, so Postgres
    cannot fold it at plan time, and CASE only evaluates it when ``check``
    is false (a session setting, which any role can SET, could not be
    relied on to fail).
    """
    failure = sql.cast(
        sql.literal(f"{message}: ", sqlalchemy.Text())
        + sql.cast(sql.func.current_user(), sqlalchemy.Text()),
        sqlalchemy.Integer(),
    )
    return sql.case(
        (check, then if then is not None else sql.true()), else_=failure == 0
    )


def _truncated(name: str) -> str:
    """``name`` as Postgres stores it: at most NAMEDATALEN - 1 bytes."""
    return name.encode()[: policy._MAX_IDENTIFIER_BYTES].decode(errors="ignore")


def _from_names(query: selectable.Select) -> set[str] | None:
    """The names of every table, alias, subquery and CTE the query uses, at
    any depth, as Postgres reads them: a reference qualified with one of
    them resolves to it.  None if they cannot all be told: one is anonymous
    (``alias()`` without a name), whose rendered name (``members_1``) is
    only known once compiled, or the query holds literal SQL (``text``,
    ``literal_column`` other than a context value or a number), which can
    name any table or alias."""
    names = set()
    for element in visitors.iterate(query):
        if isinstance(element, elements.TextClause | selectable.TextualSelect):
            return None
        if (
            isinstance(element, elements.ColumnClause)
            and element.is_literal
            and not (
                getattr(element, "_rls_setting", False)
                or _NUMBER.fullmatch(element.name)
            )
        ):
            return None
        if isinstance(element, selectable.NamedFromClause):
            if isinstance(element.name, elements._anonymous_label):
                return None
            names.add(_truncated(element.name))
    return names


class _RegClass(sqlalchemy.types.UserDefinedType):
    cache_ok = True

    def get_col_spec(self, **kw: typing.Any) -> str:
        return "regclass"


_REGCLASS = _RegClass()

_PG_CLASS = sqlalchemy.table(
    "pg_class",
    sqlalchemy.column("oid"),
    sqlalchemy.column("relnamespace"),
    schema="pg_catalog",
)

# A number as Postgres reads one (str.isdigit also accepts "²", which
# Postgres reads as an identifier).
_NUMBER = re.compile(r"[0-9]+")


def _source(selectable_: typing.Any) -> typing.Any:
    """What an alias, table sample or subquery reads from."""
    while isinstance(selectable_, selectable.AliasedReturnsRows):
        selectable_ = selectable_.element
    return selectable_


def _view_privileges(
    name: str, query: selectable.Select
) -> list[elements.ColumnElement]:
    """Checks that the current role may select from every table a view's
    query reads (table-wide: a column grant is not enough), and use its
    schema.

    The view reads them with its owner's privileges, so these checks stand
    in for the ones Postgres would make on the inline subquery.  To keep
    them complete, the query may only read tables (directly, or through
    aliases, joins and subqueries); anything whose reads cannot be told is
    refused: literal SQL other than a context value or a number,
    ``order_by``/``group_by`` by name, and other sources (a function,
    ``VALUES``) in its ``FROM``.
    """

    def refuse(what: str) -> ValueError:
        return ValueError(
            f"The query of view access set {name!r} uses {what}, whose reads "
            "cannot be checked against the session's privileges (the view "
            "reads with its owner's). Read tables and their columns only, or "
            "use Strategy.function or inline."
        )

    tables: set[tuple[str | None, str]] = set()
    for element in visitors.iterate(query):
        if isinstance(element, elements.TextClause):
            raise refuse("literal SQL (text)")
        if isinstance(element, elements._textual_label_reference):
            raise refuse("order_by or group_by by name")
        if isinstance(element, elements.TableValuedColumn):
            source = _source(element.scalar_alias)
            if not isinstance(source, sqlalchemy.TableClause):
                raise refuse(f"a whole row of {type(source).__name__}")
            tables.add((source.schema, source.name))
            continue
        if isinstance(element, sqlalchemy.ColumnClause):
            if element.is_literal and not (
                getattr(element, "_rls_setting", False)
                or _NUMBER.fullmatch(element.name)
            ):
                raise refuse(f"literal SQL ({element.name!r})")
            source = _source(element.table)
            if isinstance(source, sqlalchemy.TableClause):
                tables.add((source.schema, source.name))
            continue
        if isinstance(element, sqlalchemy.TableClause):
            tables.add((element.schema, element.name))
            continue
        if isinstance(element, selectable.AliasedReturnsRows):
            source = _source(element)
            if not isinstance(source, sqlalchemy.TableClause | selectable.SelectBase):
                raise refuse(f"a {type(source).__name__} in FROM")
            continue
        if isinstance(element, selectable.FromClause) and not isinstance(
            element,
            selectable.Join | selectable.SelectBase | sql.functions.FunctionElement,
        ):
            raise refuse(f"a {type(element).__name__} in FROM")
    checks: list[elements.ColumnElement] = []
    for schema, table in sorted(tables, key=lambda t: (t[0] or "", t[1])):
        if schema == "pg_catalog":
            # The system catalogs (a privilege check's own lookups), which
            # every role may read.
            continue
        relation = sql.cast(
            sql.literal(policy.quote_table(table, schema), sqlalchemy.Text()),
            _REGCLASS,
        )
        checks.append(
            sql.func.pg_catalog.has_table_privilege(
                relation, sql.literal("SELECT", sqlalchemy.Text())
            )
        )
        # The inline subquery also needs USAGE on the table's schema, which
        # has_table_privilege does not check (and the view's owner has).
        checks.append(
            sql.func.pg_catalog.has_schema_privilege(
                sqlalchemy.select(_PG_CLASS.c.relnamespace)
                .where(_PG_CLASS.c.oid == relation)
                .scalar_subquery(),
                sql.literal("USAGE", sqlalchemy.Text()),
            )
        )
    return checks


def _is_plain(query: selectable.Select) -> bool:
    """Whether a condition added to ``query``'s WHERE clause selects the same
    rows as one applied to its result."""
    return (
        query._limit_clause is None
        and query._offset_clause is None
        and query._fetch_clause is None
        and not query._group_by_clauses
        and query._having_criteria == ()
        and not query._distinct
        and not query._distinct_on
    )


def _revoke_inherited(kind: AccessSetKind, qualified_name: str) -> str:
    """Revoke what the helper got from default privileges (ALTER DEFAULT
    PRIVILEGES), so that only ``grant_to`` can use it."""
    if kind is AccessSetKind.function:
        catalog, acl, owner, cast, object_kind = (
            "pg_proc",
            "proacl",
            "proowner",
            "regprocedure",
            "FUNCTION",
        )
        literal = _sql_string(f"{qualified_name}()")
    else:
        catalog, acl, owner, cast, object_kind = (
            "pg_class",
            "relacl",
            "relowner",
            "regclass",
            "TABLE",
        )
        literal = _sql_string(qualified_name)
    return (
        "DO $rls_revoke$ DECLARE r record; BEGIN "
        f"FOR r IN SELECT DISTINCT a.grantee FROM {catalog} o, aclexplode(o.{acl}) a "
        f"WHERE o.oid = {literal}::{cast} AND a.grantee <> o.{owner} LOOP "
        f"EXECUTE format('REVOKE ALL ON {object_kind} %s FROM %s', "
        f"{literal}::{cast}, CASE WHEN r.grantee = 0 THEN 'PUBLIC' "
        "ELSE quote_ident(pg_get_userbyid(r.grantee)) END); "
        "END LOOP; END $rls_revoke$"
    )


class _Membership(elements.ColumnElement[bool]):
    """The expression ``AccessSet.contains`` returns: it renders as the
    access set's membership test and records the access set, so that a policy using
    it (even when built outside the policy's lambda) creates its helper."""

    __visit_name__ = "rls_access_set_membership"
    inherit_cache = False
    _traverse_internals: visitors._TraverseInternalsType = [  # noqa: RUF012
        ("element", visitors.InternalTraversal.dp_clauseelement)
    ]

    def __init__(self, element: elements.ColumnElement, access_set: AccessSet) -> None:
        self.element = element.self_group()
        self.access_set = access_set
        self.type = sqlalchemy.Boolean()


@sa_compiler.compiles(_Membership)
def _compile_membership(
    element: _Membership, compiler: typing.Any, **kw: typing.Any
) -> str:
    return compiler.process(element.element, **kw)


def access_sets_in(clause: elements.ClauseElement) -> tuple[AccessSet, ...]:
    """The access sets an expression uses, in order, once each."""
    return tuple(
        dict.fromkeys(
            element.access_set
            for element in visitors.iterate(clause)
            if isinstance(element, _Membership)
        )
    )


def used_access_sets(metadata: sqlalchemy.MetaData) -> list[AccessSet]:
    """The access sets with a database object used by the policies of ``metadata``."""
    found: dict[str, AccessSet] = {}
    for policies in policy.resolved_policies(metadata).values():
        for p in policies:
            for used in getattr(p, "access_sets", ()):
                ddl = used.ddl
                if ddl is not None:
                    found.setdefault(ddl.qualified_name, used)
    return list(found.values())


def access_set_ddls(metadata: sqlalchemy.MetaData) -> list[AccessSetDDL]:
    return [typing.cast(AccessSetDDL, used.ddl) for used in used_access_sets(metadata)]
