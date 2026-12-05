"""Policies that follow a path of relationships to a context value.

``Policy.from_path`` (and ``Policy.from_primary_key``) declare *what* a
policy means in terms of the model's relationships, which lets the library
choose *how* to write it. A path is turned into a chain of equalities from
the policy's row to the context value, and tables that only pass a key
through (entered and left by their primary key, which a foreign key on one
side guarantees exists, and whose rows the session provably sees) are left
out, so the policy grants exactly what the subquery over every table of the
path, each read under its own policies, would. Then:

- **no table left**: the policy compares a column of the row itself
  (``account_id = <context value>``);
- **at most one key per session** (every table left is joined toward the
  context value on a unique column, e.g. a patient's guide, a linked
  account's patient): a ``SECURITY INVOKER`` function (``Strategy.function``),
  which removes the planning cost;
- **possibly many keys** (e.g. the patients of a provider's practices): a
  ``security_barrier`` view (``Strategy.view``), whose cost does not grow
  with the set.

Either only if the path is provably exact (every role the policy applies to
sees every row of it, see ``_unprovable``): a function runs as the session's
role, while Postgres evaluates the inline subquery as the owner of a view
the table is read through, and a view reads the tables with its owner's
privileges.  Otherwise the inline subquery and a ``PathPolicyWarning``.

Views read the tables with their owner's privileges, which this package
assumes bypass row level security (migrations run as an administrator;
creating a view whose owner does not raises ``rls.access_set.AccessSetOwnerError``).
"""

import dataclasses
import hashlib
import itertools
import json
import re
import typing
import warnings
from collections import abc

import sqlalchemy
from sqlalchemy import orm
from sqlalchemy import sql

from rls import access_set
from rls import policy

ACCESS_SET_OWNER_KEY = "rls_access_set_owner"
# ``MetaData.info`` key: the policies declared on mapped tables, as declared.
DECLARED_POLICIES_KEY = "rls_declared_policies"
# ``MetaData.info`` key: what each path policy assumes of the database, by
# (table, id(policy)): the tables it left out or chose a view over, whose row
# level security must not hide rows beyond what the models declare, and the
# foreign keys it left tables out by (see ``path_assumptions``).
ASSUMPTIONS_KEY = "rls_path_assumptions"
# ``MetaData.info`` key: the mapper whose class declared each table's
# policies (None if several did), whose relationships those policies follow.
DECLARING_MAPPERS_KEY = "rls_declaring_mappers"


@dataclasses.dataclass(frozen=True)
class _Assumptions:
    policy: typing.Any
    tables: frozenset[str]
    keys: frozenset[tuple[str, str, str, str]]
    # What the proof decided, to be proven again against the declarations
    # as they are when the database is checked: the mapper the policy was
    # resolved with, the steps it left out and whether auto chose a view or
    # function, which need every table of the path proven.
    mapper: typing.Any = None
    skipped: frozenset[int] = frozenset()
    view: bool = False


class PathAssumptionError(ValueError):
    """The database applies row level security that path policies relied
    on it not applying: a restrictive policy, or row level security on a
    table without policies, which the models no longer declare."""


_RELIED_TABLE_STATE = (
    "SELECT c.relrowsecurity, ARRAY(SELECT p.polname FROM pg_policy p "
    "WHERE p.polrelid = c.oid AND NOT p.polpermissive "
    "AND p.polcmd IN ('r', '*') ORDER BY 1) "
    "FROM pg_class c WHERE c.oid = to_regclass(:table)"
)


def proof_check_name(policy_name: str) -> str:
    """The name the expected version of the proving policy ``policy_name``
    is created under, to be compared with the installed one as Postgres
    stores both; derived from it, so it never is ``policy_name`` itself."""
    digest = hashlib.sha256(policy_name.encode()).hexdigest()[:16]
    name = f"rls_proof_check_{digest}"
    return name if name != policy_name else f"{name}_"


# Whether the installed policy :name is the one created as :check
# the same type, command, roles and (deparsed) expression.
_PROVING_POLICY = (
    "SELECT EXISTS (SELECT 1 FROM pg_policy a JOIN pg_policy b "
    "ON b.polrelid = a.polrelid AND b.polname = :check "
    "WHERE a.polrelid = to_regclass(:table) AND a.polname = :name "
    "AND a.polpermissive = b.polpermissive AND a.polcmd = b.polcmd "
    "AND a.polroles = b.polroles AND pg_get_expr(a.polqual, a.polrelid) "
    "IS NOT DISTINCT FROM pg_get_expr(b.polqual, b.polrelid))"
)


_RELIED_KEY = (
    "SELECT EXISTS (SELECT 1 FROM pg_constraint k "
    "JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = k.conkey[1] "
    "JOIN pg_attribute t ON t.attrelid = k.confrelid AND t.attnum = k.confkey[1] "
    "WHERE k.contype = 'f' AND k.conrelid = to_regclass(:table) "
    "AND k.confrelid = to_regclass(:target) AND cardinality(k.conkey) = 1 "
    "AND a.attname = :column AND t.attname = :target_column "
    "AND k.convalidated AND NOT k.condeferrable "
    # Its RI triggers (on both tables) fire in ordinary sessions: not
    # disabled, nor enabled only for replication.
    "AND NOT EXISTS (SELECT 1 FROM pg_trigger tg WHERE tg.tgconstraint = k.oid "
    "AND tg.tgenabled NOT IN ('O', 'A')) "
    # Rows of the table's (traditional) inheritance children, which a query
    # of the table returns, are not checked by its key (a partitioned
    # table's partitions get the key).
    "AND NOT (EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhparent = k.conrelid) "
    "AND (SELECT c.relkind FROM pg_class c WHERE c.oid = k.conrelid) <> 'p'))"
)


@dataclasses.dataclass(frozen=True)
class PathAssumptions:
    """What the path policies of a metadata assume of the database.

    ``tables``: (quoted table, whether it declares policies) for the tables
    left out of a path, or read by a view chosen for one; the database must
    not have a restrictive ``SELECT`` or ``ALL`` policy on them, nor row
    level security on those without policies.  ``keys``: (quoted table,
    column, quoted referenced table, referenced column) for the foreign keys
    tables were left out by; the database must have them, validated and not
    deferrable.  ``policies``: (quoted table, policy name, statement creating
    it as ``proof_check_name(policy name)``) for the permissive policies that prove the
    session sees the rows of those tables; the database must have them as
    declared (type, command, roles and expression, compared as Postgres
    stores them).
    """

    tables: tuple[tuple[str, bool], ...] = ()
    keys: tuple[tuple[str, str, str, str], ...] = ()
    policies: tuple[tuple[str, str, str], ...] = ()


def path_assumptions(metadata: sqlalchemy.MetaData) -> PathAssumptions:
    """The ``PathAssumptions`` of the path policies currently declared on
    ``metadata`` (resolving them first)."""
    parts = list(policy_assumptions(metadata).values())
    return PathAssumptions(
        tables=tuple(sorted({t for part in parts for t in part.tables})),
        keys=tuple(sorted({k for part in parts for k in part.keys})),
        policies=tuple(sorted({p for part in parts for p in part.policies})),
    )


def policy_assumptions(
    metadata: sqlalchemy.MetaData,
) -> dict[tuple[str, str], PathAssumptions]:
    """The ``PathAssumptions`` of each path policy installed for
    ``metadata``, by (table, policy name), each proven again against the
    current declarations (raising ``PathAssumptionError`` if one no longer
    holds)."""
    resolved = policy.resolved_policies(metadata)
    declarations = metadata.info.get(DECLARED_POLICIES_KEY, {})
    snapshots = metadata.info.get(policy.RESOLVED_DECLARATIONS_KEY, {})

    def quoted(fullname: str) -> str | None:
        table = metadata.tables.get(fullname)
        return None if table is None else policy.quote_table(table.name, table.schema)

    result: dict[tuple[str, str], PathAssumptions] = {}
    for (owner, _), assumed in metadata.info.get(ASSUMPTIONS_KEY, {}).items():
        # Only the policies installed: those the table was last resolved
        # with (resolving again replaces them), whatever was declared since.
        installed = snapshots.get(owner, declarations.get(owner, ()))
        index = next((i for i, p in enumerate(installed) if p is assumed.policy), None)
        owner_policies = resolved.get(owner, [])
        if index is None or index >= len(owner_policies):
            continue
        # The path policy itself as it was resolved: one changed in place
        # since (its context value's type, say) would be proven again for
        # what it says now, not for what is installed.
        fingerprints = metadata.info.get(policy.RESOLVED_FINGERPRINTS_KEY, {}).get(
            owner
        )
        if fingerprints is not None and (
            index >= len(fingerprints)
            or fingerprints[index] != policy.declaration_fingerprint(assumed.policy)
        ):
            raise PathAssumptionError(
                f"The path policy {list(assumed.policy.path)} on {owner!r} was "
                "changed after its policies were resolved; what is installed "
                "is what it was then. Declare every policy before the "
                "policies are first resolved (with the mappers)."
            )
        proving: dict[tuple[str, str], policy.Policy] = {}
        for table, proof in assumed.policy._recheck(assumed):
            installed_policy = _installed(metadata, resolved, table, proof)
            if installed_policy is None:
                raise PathAssumptionError(
                    f"The policy proving that sessions see the rows of "
                    f"{table!r} a path relies on is not installed, or was "
                    "changed after it was resolved."
                )
            proving[(table, installed_policy.name)] = installed_policy
        result[(owner, owner_policies[index].name)] = PathAssumptions(
            tables=tuple(
                sorted(
                    (name, bool(resolved.get(fullname)))
                    for fullname in assumed.tables
                    if (name := quoted(fullname)) is not None
                )
            ),
            keys=tuple(
                sorted(
                    (source, column, target, target_column)
                    for table, column, referenced, target_column in assumed.keys
                    if (source := quoted(table)) is not None
                    and (target := quoted(referenced)) is not None
                )
            ),
            policies=tuple(
                sorted(
                    (name, policy_name, _expected_sql(metadata.tables[fullname], p))
                    for (fullname, policy_name), p in proving.items()
                    if (name := quoted(fullname)) is not None
                )
            ),
        )
    return result


def assumptions_comment(assumptions: PathAssumptions) -> str:
    """The comment ``create_policies_no_commit`` puts on a path policy: what
    it assumes of the database, so that it can be checked for as long as
    the policy is installed, declared or not (see ``installed_assumptions``)."""
    return f"{PATH_POLICY_COMMENT} " + json.dumps(
        {
            "tables": [list(t) for t in assumptions.tables],
            "keys": [list(k) for k in assumptions.keys],
            "policies": [list(p) for p in assumptions.policies],
        },
        sort_keys=True,
    )


def installed_assumptions(comment: str | None) -> PathAssumptions | None:
    """What a path policy's comment says it assumes; None if it has none."""
    if comment is None or not comment.startswith(f"{PATH_POLICY_COMMENT} "):
        return None
    try:
        data = json.loads(comment[len(PATH_POLICY_COMMENT) + 1 :])
        return PathAssumptions(
            tables=tuple((str(t), bool(d)) for t, d in data["tables"]),
            keys=tuple((str(a), str(b), str(c), str(d)) for a, b, c, d in data["keys"]),
            policies=tuple((str(a), str(b), str(c)) for a, b, c in data["policies"]),
        )
    except (ValueError, KeyError, TypeError) as error:
        raise PathAssumptionError(
            f"A path policy's comment cannot be read: {comment!r}"
        ) from error


def _expected_sql(table: sqlalchemy.Table, installed: policy.Policy) -> str:
    """The statement creating ``installed`` as ``proof_check_name``."""
    renamed = installed.model_copy(update={"name": proof_check_name(installed.name)})
    clause = renamed.render_policy(table_name=table.name, schemaname=table.schema)
    return clause.text.replace("\\:", ":")


def _installed(
    metadata: sqlalchemy.MetaData,
    resolved: dict[str, list[typing.Any]],
    table: str,
    declared: typing.Any,
) -> policy.Policy | None:
    """The policy installed for ``declared``, a policy declared on ``table``
    (resolving makes one policy of each declared one)."""
    snapshot = metadata.info.get(policy.RESOLVED_DECLARATIONS_KEY, {}).get(table)
    if snapshot is None:
        # Not resolved: the declarations are what is installed.
        return declared if isinstance(declared, policy.Policy) else None
    fingerprints = metadata.info.get(policy.INSTALLED_FINGERPRINTS_KEY, {}).get(
        table, ()
    )
    for index, p in enumerate(snapshot):
        if p is declared:
            installed = resolved[table][index]
            # The policy resolving made of it, neither replaced nor edited
            # since (its name may be given as is, or a hash of another
            # definition).
            if (
                isinstance(installed, policy.Policy)
                and index < len(fingerprints)
                and fingerprints[index] == policy.declaration_fingerprint(installed)
            ):
                return installed
            return None
    return None


def check_path_assumptions(
    connection: sqlalchemy.Connection, assumptions: PathAssumptions
) -> None:
    """Raise ``PathAssumptionError`` if the database does not hold what the
    path policies assume (see ``PathAssumptions``).

    Alembic autogenerate drops policies that are no longer declared and
    disables row level security on tables without policies, but not
    everything is generated, and it does not validate foreign keys; both
    ``create_policies_no_commit`` and the end of a migration check.
    """
    for source, column, target, target_column in assumptions.keys:
        if not connection.execute(
            sqlalchemy.text(_RELIED_KEY),
            {
                "table": source,
                "target": target,
                "column": column,
                "target_column": target_column,
            },
        ).scalar_one():
            raise PathAssumptionError(
                f"Path policies leave {target} out because {source}.{column} "
                f"references it, but the database has no validated, "
                "non-deferrable foreign key on that column with its triggers "
                "enabled (and no inheritance children without it), so a row "
                "could reference a missing one. Add, VALIDATE or ENABLE the "
                "constraint."
            )
    for name, policy_name, expected in assumptions.policies:
        # Postgres stores expressions rewritten: create the expected policy
        # and compare the two as stored, then undo it.
        savepoint = connection.begin_nested()
        try:
            connection.exec_driver_sql(expected)
            same = connection.execute(
                sqlalchemy.text(_PROVING_POLICY),
                {
                    "table": name,
                    "name": policy_name,
                    "check": proof_check_name(policy_name),
                },
            ).scalar_one()
        finally:
            savepoint.rollback()
        if not same:
            raise PathAssumptionError(
                f"Path policies rely on the policy {policy_name!r} of {name} "
                "to show the session the rows they leave out or read through "
                "a view, but the database does not have it as declared (e.g. "
                "a migration excluded the table, or it was altered). Create "
                "the table's policies as declared."
            )
    for name, declared in assumptions.tables:
        row = connection.execute(
            sqlalchemy.text(_RELIED_TABLE_STATE), {"table": name}
        ).one_or_none()
        if row is None:
            continue
        enabled, restrictive = row
        if restrictive:
            raise PathAssumptionError(
                f"Table {name} has restrictive policies the models do not "
                f"declare: {list(restrictive)}. Path policies leave it out or "
                "read it through a view, which would bypass them. Drop or "
                "declare them."
            )
        if enabled and not declared:
            raise PathAssumptionError(
                f"Table {name} has row level security enabled but no declared "
                "policies. Path policies leave it out or read it through a "
                "view, assuming the session sees all of its rows. Disable row "
                "level security on it, or declare its policies."
            )


def assumption_violations(
    assumptions: PathAssumptions,
) -> list[tuple[typing.Any, ...]]:
    """What ``check_path_assumptions`` checks, as (query returning true if
    the check fails, its parameters, message[, statement to run before it,
    statement to run after it]), for migrations rendered as SQL, which
    cannot run it."""
    checks: list[tuple[typing.Any, ...]] = []
    for source, column, target, target_column in assumptions.keys:
        checks.append(
            (
                f"SELECT NOT ({_RELIED_KEY})",
                {
                    "table": source,
                    "target": target,
                    "column": column,
                    "target_column": target_column,
                },
                (
                    f"Path policies leave {target} out because {source}.{column} "
                    "references it, but the database has no validated, "
                    "non-deferrable foreign key on that column."
                ),
            )
        )
    for name, policy_name, expected in assumptions.policies:
        checks.append(
            (
                f"SELECT NOT ({_PROVING_POLICY})",
                {
                    "table": name,
                    "name": policy_name,
                    "check": proof_check_name(policy_name),
                },
                (
                    f"Path policies rely on the policy {policy_name} of {name}, "
                    "which the database does not have as declared."
                ),
                # Created before the check, dropped after it.
                expected,
                f"DROP POLICY {proof_check_name(policy_name)} ON {name}",
            )
        )
    for name, declared in assumptions.tables:
        checks.append(
            (
                (
                    "SELECT EXISTS (SELECT 1 FROM pg_policy p "
                    "WHERE p.polrelid = to_regclass(:table) AND NOT p.polpermissive "
                    "AND p.polcmd IN ('r', '*'))"
                ),
                {"table": name},
                (
                    f"Table {name} has restrictive policies the models do not "
                    "declare, which path policies would bypass."
                ),
            )
        )
        if not declared:
            checks.append(
                (
                    (
                        "SELECT coalesce((SELECT c.relrowsecurity FROM pg_class c "
                        "WHERE c.oid = to_regclass(:table)), false)"
                    ),
                    {"table": name},
                    (
                        f"Table {name} has row level security enabled but no "
                        "declared policies; path policies assume the session sees "
                        "all of its rows."
                    ),
                )
            )
    return checks


# The comment ``create_policies_no_commit`` marks the path policies it creates
# with, followed by what each assumes of the database (``assumptions_comment``),
# so that those no longer declared can be found, dropped or checked.
PATH_POLICY_COMMENT = "rls_path_policy"


def check_installed_path_policies(connection: sqlalchemy.Connection) -> None:
    """Check what every path policy this package created assumes (stored
    in its comment), in any schema, declared or not: one kept (restrictive,
    or on a table no longer in the models, or of another base) still relies
    on its proof, and its helper stays callable."""
    rows = connection.execute(
        sqlalchemy.text(
            "SELECT c.oid::regclass::text, p.polname, "
            "obj_description(p.oid, 'pg_policy') "
            "FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') "
            "AND starts_with(obj_description(p.oid, 'pg_policy'), :marker)"
        ),
        {"marker": PATH_POLICY_COMMENT},
    ).all()
    for table, name, comment in rows:
        assumptions = installed_assumptions(comment)
        if assumptions is None:
            continue
        try:
            check_path_assumptions(connection, assumptions)
        except PathAssumptionError as error:
            raise PathAssumptionError(
                f"The path policy {name!r} on {table} relies on what no longer "
                f"holds: {error} Declare it again (with the tables it reads) "
                "or drop it."
            ) from error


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
        # INITIALLY DEFERRED makes the constraint deferrable in Postgres,
        # with or without DEFERRABLE.
        and not fk.constraint.deferrable
        and (fk.constraint.initially or "").upper() != "DEFERRED"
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


def _own_mapper(table: sqlalchemy.Table) -> orm.Mapper | None:
    """The mapper whose relationships ``table``'s path policies follow: the
    one whose class declared them; None if several classes declared policies
    for the table (in any registry), or its registry maps it more than once."""
    declaring = table.metadata.info.get(DECLARING_MAPPERS_KEY, {}).get(table.fullname)
    if declaring is None or _mappers(declaring).get(table) is None:
        return None
    return declaring


def _mappers(mapper: orm.Mapper) -> dict[typing.Any, orm.Mapper | None]:
    """The mappers of ``mapper``'s registry, by table; None for a table
    several classes map, whose relationships (read to prove a policy of the
    table) could differ from those it was declared with."""
    found: dict[typing.Any, orm.Mapper | None] = {}
    for m in mapper.registry.mappers:
        if m.local_table is None:
            continue
        found[m.local_table] = None if m.local_table in found else m
    return found


def _declared(
    table: sqlalchemy.Table,
) -> list[policy.Policy | policy.ExternalPolicy | policy.RelationshipPolicy] | None:
    """The policies declared on ``table``, as declared; None if policies were
    generated for it (for the association table of a relationship with
    ``link_policies=True``), which are not declarations, or if they changed
    after the table's policies were resolved (the installed policies are
    the ones resolved then)."""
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
    snapshot = info.get(policy.RESOLVED_DECLARATIONS_KEY, {}).get(table.fullname)
    fingerprints = info.get(policy.RESOLVED_FINGERPRINTS_KEY, {}).get(table.fullname)
    if snapshot is not None and (
        len(snapshot) != len(declared)
        or any(a is not b for a, b in zip(snapshot, declared, strict=True))
        # The same objects, changed in place.
        or fingerprints != tuple(policy.declaration_fingerprint(p) for p in declared)
    ):
        # Changed since the table's policies were resolved: what is
        # installed is the snapshot, not these.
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
    own = _own_mapper(table)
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
        return self._chains(mapper)[1]

    def _chains(
        self, mapper: orm.Mapper
    ) -> tuple[_Chain, _Chain, dict[int, sqlalchemy.Column]]:
        """The path as equalities: every table, and without the pass-through
        tables that can be left out (see ``_skipped``), and the foreign key
        column each left-out step was left out by."""
        raw = self._raw_chain(mapper)
        skipped = self._skipped(mapper, raw)
        chain = _Chain(
            raw.start,
            tuple(step for i, step in enumerate(raw.steps) if i not in skipped),
        )
        table = typing.cast(sqlalchemy.Table, mapper.local_table)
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
        return raw, chain, skipped

    def _raw_chain(self, mapper: orm.Mapper) -> _Chain:
        """The path as equalities, every table included."""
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
                if remote.table is not target_table:
                    raise self._error(
                        mapper,
                        f"{name!r} must join on a column of {target_table.fullname!r}",
                    )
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
                if (
                    pairs[0][1].table is not secondary
                    or secondary_pairs[0][1].table is not secondary
                    or secondary_pairs[0][0].table is not target_table
                ):
                    raise self._error(
                        mapper,
                        f"{name!r} must join {secondary.fullname!r} to "
                        f"{target_table.fullname!r} on their own columns",
                    )
                leave(typing.cast(sqlalchemy.Column, pairs[0][0]))
                steps.append([secondary, pairs[0][1], secondary_pairs[0][1]])
                steps.append([target_table, secondary_pairs[0][0], None])
            current_mapper, current_table = target, target_table
        steps[-1][2] = self._end(mapper, current_table)
        assert start is not None
        return _Chain(
            start,
            tuple(_Step(*step) for step in steps),  # type: ignore[arg-type]
        )

    def _skipped(self, mapper: orm.Mapper, raw: _Chain) -> dict[int, sqlalchemy.Column]:
        """The steps of ``raw`` that can be left out, by index, with the
        foreign key column they are left out by: tables entered and left by
        their primary key, whose row a foreign key guarantees exists and the
        session provably sees (``_hidden``), so that reading them would
        change nothing."""
        skipped: dict[int, sqlalchemy.Column] = {}
        changed = True
        while changed:
            changed = False
            kept = [i for i in range(len(raw.steps)) if i not in skipped]
            for position, index in enumerate(kept):
                step = raw.steps[index]
                pk = _single_pk(step.table)
                if pk is None or step.in_col is not pk or step.out_col is not pk:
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
                if _references(previous, pk):
                    key = previous
                elif following is not None and _references(following, pk):
                    key = following
                else:
                    continue
                if self._hidden(mapper, raw, index) is not None:
                    continue
                skipped[index] = key
                changed = True
                break
        return skipped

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
        raw, chain, skipped = self._chains(mapper)
        own_table = typing.cast(sqlalchemy.Table, mapper.local_table)
        # Left out: the database must not hide their rows after all, and must
        # have the foreign keys they were left out by.
        relied = {raw.steps[index].table.fullname for index in skipped}
        keys = {
            (
                typing.cast(sqlalchemy.Table, key.table).fullname,
                key.name,
                raw.steps[index].table.fullname,
                key_target.name,
            )
            for index, key in skipped.items()
            if (key_target := _single_pk(raw.steps[index].table)) is not None
        }
        # The inline subquery would need SELECT on the columns of the tables
        # left out (their primary key): so does the policy.
        privileges = [
            sql.func.pg_catalog.has_column_privilege(
                sql.cast(
                    sql.literal(
                        policy.quote_table(step.table.name, step.table.schema),
                        sqlalchemy.Text(),
                    ),
                    access_set._REGCLASS,
                ),
                sql.literal(
                    typing.cast(sqlalchemy.Column, _single_pk(step.table)).name,
                    sqlalchemy.Text(),
                ),
                sql.literal("SELECT", sqlalchemy.Text()),
            )
            for index, step in sorted((index, raw.steps[index]) for index in skipped)
        ]

        def allowed(condition: typing.Any) -> typing.Any:
            if not privileges:
                return condition
            # Evaluated once per statement.
            return sql.and_(
                sqlalchemy.select(sql.and_(*privileges)).scalar_subquery(), condition
            )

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
            self._assume(own_table, relied, keys, mapper, skipped, view=False)
            column = policy._policy_table_column(chain.start)
            return policy.Policy.from_sqla(
                expr=lambda value: allowed(column == value),
                condition_args=[arg],
                **common,
            )
        strategy = self.strategy
        owner = typing.cast(sqlalchemy.Table, mapper.local_table).metadata.info.get(
            ACCESS_SET_OWNER_KEY
        )
        proven = False
        if strategy is None:
            strategy = self._auto_strategy(mapper, raw, chain)
            if strategy in (access_set.Strategy.view, access_set.Strategy.function):
                # Chosen because every role the policy applies to sees every
                # row of the path: a view reads the tables without their
                # policies, a function as the session rather than as the
                # owner of a view the table is read through.
                relied |= {step.table.fullname for step in chain.steps}
                proven = True
        self._assume(own_table, relied, keys, mapper, skipped, view=proven)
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
            selected = (
                sqlalchemy.select(steps[0].in_col)
                .select_from(joined)
                .where(steps[-1].out_col == value)
            )
            if privileges:
                # The tables left out, in the helper itself: a role granted
                # it can read it directly, without the policy's check.
                selected = selected.where(
                    sqlalchemy.select(sql.and_(*privileges)).scalar_subquery()
                )
            return selected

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
        start = chain.start
        return policy.Policy.from_sqla(
            expr=lambda: allowed(used.contains(start)), condition_args=[], **common
        )

    def _assume(
        self,
        table: sqlalchemy.Table,
        tables: set[str],
        keys: set[tuple[str, str, str, str]],
        mapper: orm.Mapper,
        skipped: abc.Iterable[int],
        view: bool,
    ) -> None:
        """Record what this policy assumes of the database, replacing what
        an earlier resolution of it assumed."""
        table.metadata.info.setdefault(ASSUMPTIONS_KEY, {})[
            (table.fullname, id(self))
        ] = _Assumptions(
            self, frozenset(tables), frozenset(keys), mapper, frozenset(skipped), view
        )

    def _recheck(self, assumed: _Assumptions) -> list[tuple[str, typing.Any]]:
        """Raise ``PathAssumptionError`` if, under the current declarations,
        a table this policy left out, or a view it chose, is no longer
        proven exact.  Declarations can change after the policies were
        resolved (``register.table_policies`` called later, a policy
        appended to a declared list, a link policy generated for a model
        mapped later), and resolving only happens once."""
        mapper = assumed.mapper
        raw = self._raw_chain(mapper)
        # A view reads every table of the path without its policies.
        indexes = range(len(raw.steps)) if assumed.view else sorted(assumed.skipped)
        reasons = []
        proofs = []
        for index in indexes:
            reason, proof = self._proof(mapper, raw, index)
            if reason is not None:
                reasons.append(reason)
            elif proof is not None:
                proofs.append((raw.steps[index].table.fullname, proof))
        if reasons:
            raise PathAssumptionError(
                f"The path policy {list(self.path)} on "
                f"{mapper.local_table.description!r} was resolved leaving tables "
                "out or reading them through a view, but the declarations it "
                f"relied on changed since: {'; '.join(reasons)}. Declare every "
                "policy before the policies are first resolved (with the "
                "mappers)."
            )
        return proofs

    def _auto_strategy(
        self, mapper: orm.Mapper, raw: _Chain, chain: _Chain
    ) -> access_set.Strategy:
        if len(chain.steps) == 1 and _compares_only(mapper, chain.steps[0].table):
            # Inline, the one table's policies add a comparison each to the
            # plan, which is cheaper than calling a function or planning a
            # view (0.16 against 0.23 ms in the load test).
            return access_set.Strategy.inline
        # A function runs as the session's role, but Postgres evaluates the
        # inline subquery as the owner of a view the table is read through,
        # so a function is only as exact as a view: when every role the
        # policy applies to sees every row of the path, whichever of them
        # Postgres evaluates it as.
        reason = self._unprovable(mapper, raw)
        if reason is None:
            if all(_is_unique(step.out_col) for step in chain.steps):
                return access_set.Strategy.function
            return access_set.Strategy.view
        warnings.warn(
            f"RLS path policy {list(self.path)} on "
            f"{mapper.local_table.description!r} is written inline (no planning "
            f"benefit): a function or view could return rows the session may "
            f"not see, because {reason}. Declare the policies of the tables it "
            "reads with Policy.from_path, or pass strategy explicitly.",
            PathPolicyWarning,
            stacklevel=2,
        )
        return access_set.Strategy.inline

    def _unprovable(self, mapper: orm.Mapper, raw: _Chain) -> str | None:
        """Why a view, which ignores the policies of the tables it reads,
        could return rows those policies hide from the session; None if it
        cannot (every table of the path passes ``_hidden``; the ones left
        out already did)."""
        for index in range(len(raw.steps)):
            reason = self._hidden(mapper, raw, index)
            if reason is not None:
                return reason
        return None

    def _covers(self, roles: abc.Sequence[str] | None) -> bool:
        """Whether a policy for ``roles`` applies to every role this one
        applies to.  CURRENT_USER and the like name the role that created
        the policy, which may differ between policies (and migrations), so
        they cover nothing."""
        if roles is None:
            return True
        if any(role.upper() in _CONTEXT_ROLES for role in roles):
            return False
        return self.roles is not None and set(self.roles) <= set(roles)

    def _hidden(self, mapper: orm.Mapper, raw: _Chain, index: int) -> str | None:
        """Why the session might not see a row of ``raw.steps[index]``'s
        table on the path; None if it sees every such row (see ``_proof``)."""
        return self._proof(mapper, raw, index)[0]

    def _proof(
        self, mapper: orm.Mapper, raw: _Chain, index: int
    ) -> tuple[str | None, typing.Any]:
        """Why the session might not see a row of ``raw.steps[index]``'s
        table on the path (one the rest of the path leads from to the
        context value, every row of which the session sees); None if it
        sees every such row, with the declared policy that proves it (None
        for a table without policies).

        It does if the table has no policies, or if it has no restrictive
        policy that could hide the row and a permissive one (applying to every
        role this policy applies to) that grants every row (``true``) or
        follows the same rest of the path to the same context value.  The proof looks only at shorter
        paths, so it ends: the last table's policy compares its own column.
        """
        metadata = typing.cast(sqlalchemy.Table, mapper.local_table).metadata
        step = raw.steps[index]
        name = step.table.fullname
        arg = typing.cast(policy.ConditionArg, self.condition_arg)
        if step.table.metadata is not metadata:
            # Its policies are declared on another base, out of sight.
            return f"{name!r} belongs to another metadata", None
        table_policies = _declared(step.table)
        if table_policies is None:
            return (
                f"{name!r} has policies generated for a relationship "
                "(link_policies=True), or declared after its policies were "
                "resolved"
            ), None
        if not table_policies:
            # No row level security: Alembic disables it on tables without
            # policies; path_assumptions records the assumption for checking.
            return None, None
        applies = (policy.Command.select, policy.Command.all)
        if any(isinstance(p, policy.ExternalPolicy) for p in table_policies):
            return (
                f"{name!r} has policies managed elsewhere (ExternalPolicy), which "
                "could be restrictive"
            ), None
        if any(
            getattr(p, "policy_type", None) is policy.PolicyType.restrictive
            and getattr(p, "cmd", None) in applies
            for p in table_policies
        ):
            return f"{name!r} has restrictive policies", None
        own = _own_mapper(step.table)
        suffix = _Chain(step.out_col, raw.steps[index + 1 :])
        for other in table_policies:
            if (
                isinstance(other, policy.Policy)
                and other.cmd in applies
                and other.policy_type is policy.PolicyType.permissive
                and other.expr.strip().lower() == "true"
                and self._covers(other.roles)
            ):
                # Every row, e.g. a reference table everyone reads.
                return None, other
            if (
                not isinstance(other, PathPolicy)
                or other.cmd not in applies
                or other.policy_type is not policy.PolicyType.permissive
                or other.condition_arg is None
                or not _same_context_value(other.condition_arg, arg)
                or own is None
            ):
                continue
            if not self._covers(other.roles):
                continue
            try:
                other_raw = other._raw_chain(own)
            except ValueError:
                continue
            # The same tables and joins: the other policy grants at least
            # what the inline subquery over them would (leaving tables out
            # only drops conditions, and its views are proven the same way).
            if other_raw.same_as(suffix):
                return None, other
        return (
            f"{name!r} has no Policy.from_path policy granting the same rest of "
            "the path"
        ), None


_CONTEXT_ROLES = frozenset({"CURRENT_USER", "CURRENT_ROLE", "SESSION_USER"})


def _same_context_value(a: policy.ConditionArg, b: policy.ConditionArg) -> bool:
    """Whether two condition arguments read the same setting with the same
    cast (a DATE and a TIMESTAMP of the same setting filter differently)."""

    def render(arg: policy.ConditionArg) -> str:
        value = policy._wrap_rls_value_setting(arg.comparator_name, arg.type)
        return str(value.compile(dialect=policy._POSTGRES_DIALECT))

    return render(a) == render(b)
