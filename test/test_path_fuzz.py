"""Differential fuzz test of ``Policy.from_path`` against hand-written policies.

Each case is a random schema (tables with foreign keys of every kind,
association tables, other schemas, names that need quoting), random policies
(paths, ``true``, comparisons, other expressions; permissive and
restrictive; for every role or for some; often a path's tables have policies
along the rest of it, which lets ``auto`` choose views and leave tables out),
random rows (including foreign key values without a referenced row,
persisted under ``NOT VALID`` or dropped keys, or inserted earlier in the
transaction under deferred ones), roles with full and partial grants, and
sometimes policies or row level security left in the database by hand
("leftovers"), which ``create_policies_no_commit`` must remove (it owns the
tables of the metadata, see the README's assumptions).  It is created twice
in a throwaway Postgres:

- ``lib``: by the library, with the strategy it chooses (``auto``), or
  ``inline`` or ``function`` for every path policy;
- ``ref``: with hand-written ``CREATE POLICY`` statements, the subquery over
  every table of each path, without the library.

Every session (role, context values, ``bypass_rls``, deferred dangling rows)
must read, update and insert exactly the same rows of every table in both,
with exceptions that never let ``lib`` do more:

- where ``ref`` fails (a role without ``SELECT`` on a table a policy reads),
  ``lib`` may fail, or do exactly what a third database, ``ref_r3``, does:
  the hand-written policies with each path the role may not read replaced
  by ``false`` (helpers give nothing to roles without the privileges the
  subquery over every table would need).

Half the cases then deploy a later version of the policies to ``lib`` (some
added, removed, renamed or restricting a path's tables) and compare it with
fresh references again: nothing the first deploy created may outlive it.

``RLS_FUZZ_CASES`` (default 40) sets the number of cases, ``RLS_FUZZ_SEED``
(default 0) the first seed; a failure names the seed and the case.
"""

import dataclasses
import os
import random
import re
import typing
import unittest
import warnings

import sqlalchemy as sa
import testing.postgresql
from sqlalchemy import orm
from sqlalchemy import pool

from rls import access_set
from rls import create_policies
from rls import paths
from rls import policy
from rls import register

CASES = int(os.environ.get("RLS_FUZZ_CASES", "40"))
# The SQLSTATE of a view refusing a role that may not read its tables.
VIEW_DENIED = "22P02"
FIRST_SEED = int(os.environ.get("RLS_FUZZ_SEED", "0"))

ARGS = {
    name: policy.ConditionArg(comparator_name=name, type=sa.Integer)
    for name in ("a", "b")
}
SCHEMA = "fz"
GROUP = "fz_grp"
# fz_r1 is a member of fz_grp; fz_r2 and fz_r3 have the same policies, and
# fz_r3 only some grants.
ROLES = ("fz_r1", "fz_r2", "fz_r3")
ROLE_SETS: list[tuple[str, ...] | None] = [
    None,
    None,
    None,
    None,
    ("fz_r1",),
    (GROUP,),
    ("fz_r1", GROUP),
]
DANGLING = 99
VALUES: list[int | None] = [None, 1, 2, 3, 4, DANGLING]
STRATEGIES = {
    "auto": None,
    "inline": access_set.Strategy.inline,
    "function": access_set.Strategy.function,
}
# "view": a select through a plain view owned by VIEW_OWNER, which Postgres
# evaluates the table's policies (and the inline subqueries in them) as.
OPERATIONS = ("select", "update", "insert", "view")
VIEW_OWNER = "fz_owner"
INSERTED = (("inserted",),)

Key = tuple[int, str, str, str]
Result = tuple[tuple[typing.Any, ...], ...] | str


@dataclasses.dataclass(frozen=True)
class Fk:
    name: str
    child: str
    column: str
    parent: str
    nullable: bool
    unique: bool
    # immediate | not_valid | deferrable | deferred
    mode: str


@dataclasses.dataclass(frozen=True)
class Link:
    name: str
    left: str
    right: str


@dataclasses.dataclass(frozen=True)
class Hop:
    """A relationship from ``source`` to ``target``: leaves ``source`` on
    ``leave`` and reads ``steps`` (table, column entered on, column left on,
    None for the last)."""

    relationship: str
    source: str
    target: str
    leave: str
    steps: tuple[tuple[str, str, str | None], ...]


@dataclasses.dataclass(frozen=True)
class PolicySpec:
    # path | true | parity
    kind: str
    hops: tuple[Hop, ...] = ()
    column: str | None = None
    arg: str = "a"
    cmd: policy.Command = policy.Command.select
    restrictive: bool = False
    roles: tuple[str, ...] | None = None
    bypass: bool = False
    # The policy's name is the label and its index.
    label: str = "p"

    def describe(self) -> str:
        what = (
            f"path {[h.relationship for h in self.hops]} column={self.column} "
            f"arg={self.arg}"
            if self.kind == "path"
            else self.kind
        )
        return (
            f"{what} {self.cmd.value} "
            f"{'restrictive' if self.restrictive else 'permissive'} "
            f"roles={self.roles} bypass={self.bypass} label={self.label}"
        )


@dataclasses.dataclass
class Case:
    seed: int
    entities: list[str]
    links: list[Link]
    fks: list[Fk]
    schemas: dict[str, str | None]
    policies: dict[str, list[PolicySpec]] = dataclasses.field(default_factory=dict)
    rows: dict[str, list[dict[str, int | None]]] = dataclasses.field(
        default_factory=dict
    )
    # fz_r3's grants: "all", "none" or the columns it may select
    grants: dict[str, typing.Any] = dataclasses.field(default_factory=dict)
    # (kind, table) of what is left in lib's database by hand, or None
    leftover: tuple[str, str] | None = None
    strategy: str = "auto"
    sessions: list[dict[str, typing.Any]] = dataclasses.field(default_factory=list)
    # The policies of a later migration: the same, plus some (None: none).
    mutated: dict[str, list[PolicySpec]] | None = None

    @property
    def tables(self) -> list[str]:
        return self.entities + [link.name for link in self.links]

    def sql(self, table: str) -> str:
        schema = self.schemas.get(table)
        return f"{_q(schema)}.{_q(table)}" if schema else _q(table)

    def columns(self, table: str) -> list[str]:
        own = ["id", "owner"] if table in self.entities else []
        return own + [fk.column for fk in self.fks if fk.child == table]

    def key(self, table: str) -> list[str]:
        return ["id"] if table in self.entities else ["left_id", "right_id"]

    def deferrable(self, fk: Fk) -> bool:
        return fk.mode in ("deferrable", "deferred")

    def describe(self) -> str:
        lines = [
            f"seed={self.seed} strategy={self.strategy} leftover={self.leftover}",
            f"  schemas={self.schemas}",
            f"  links={[(link.name, link.left, link.right) for link in self.links]}",
        ]
        for fk in self.fks:
            lines.append(
                f"  fk {fk.name}: {fk.child}.{fk.column} -> {fk.parent}.id "
                f"nullable={fk.nullable} unique={fk.unique} mode={fk.mode}"
            )
        for table, specs in self.policies.items():
            for index, spec in enumerate(specs):
                lines.append(f"  {table} p{index}: {spec.describe()}")
        lines.append(f"  fz_r3 grants: {self.grants}")
        for table, specs in (self.mutated or {}).items():
            for index, spec in enumerate(specs):
                lines.append(f"  then {table} p{index}: {spec.describe()}")
        return "\n".join(lines)


def _q(name: str) -> str:
    return f'"{name}"'


def _hops(case: Case, table: str) -> list[Hop]:
    hops = []
    for fk in case.fks:
        if fk.child == table:
            hops.append(
                Hop(
                    f"up_{fk.column}",
                    table,
                    fk.parent,
                    fk.column,
                    ((fk.parent, "id", None),),
                )
            )
        if fk.parent == table:
            hops.append(
                Hop(
                    f"down_{fk.child}_{fk.column}",
                    table,
                    fk.child,
                    "id",
                    ((fk.child, fk.column, None),),
                )
            )
    for link in case.links:
        if link.left == table:
            hops.append(
                Hop(
                    f"via_{link.name}",
                    table,
                    link.right,
                    "id",
                    ((link.name, "left_id", "right_id"), (link.right, "id", None)),
                )
            )
        if link.right == table:
            hops.append(
                Hop(
                    f"rev_{link.name}",
                    table,
                    link.left,
                    "id",
                    ((link.name, "right_id", "left_id"), (link.left, "id", None)),
                )
            )
    return hops


def _reads(spec: PolicySpec) -> set[str]:
    return {step[0] for hop in spec.hops for step in hop.steps}


def _cyclic(policies: dict[str, list[PolicySpec]]) -> bool:
    """Whether a table's policies read, through other tables' policies, the
    table itself (Postgres rejects it as infinite recursion)."""
    edges = {
        table: set().union(*map(_reads, specs)) for table, specs in policies.items()
    }

    def reaches(start: str) -> bool:
        seen: set[str] = set()
        todo = list(edges.get(start, ()))
        while todo:
            table = todo.pop()
            if table == start:
                return True
            if table not in seen:
                seen.add(table)
                todo.extend(edges.get(table, ()))
        return False

    return any(reaches(table) for table in edges)


def _add(case: Case, table: str, spec: PolicySpec) -> bool:
    """Declare ``spec`` on ``table`` unless it makes the policies recursive."""
    specs = case.policies.setdefault(table, [])
    specs.append(spec)
    if _cyclic(case.policies):
        specs.pop()
        if not specs:
            del case.policies[table]
        return False
    return True


def _common(rng: random.Random) -> dict[str, typing.Any]:
    return {
        "cmd": rng.choice(
            [policy.Command.all] * 5
            + [policy.Command.select] * 4
            + [policy.Command.update]
        ),
        "restrictive": rng.random() < 0.12,
        "roles": rng.choice(ROLE_SETS),
        "arg": rng.choice(["a", "a", "b"]),
    }


def _policy(rng: random.Random, case: Case, table: str) -> PolicySpec:
    common = _common(rng)
    kind = rng.random()
    if kind < 0.1:
        return PolicySpec("true", bypass=rng.random() < 0.2, **common)
    if kind < 0.18:
        return PolicySpec("parity", bypass=rng.random() < 0.5, **common)
    bypass = rng.random() < 0.5
    if kind < 0.33:
        column = rng.choice(case.columns(table) or case.key(table))
        if table in case.entities and rng.random() < 0.5:
            column = "id"
        return PolicySpec("path", column=column, bypass=bypass, **common)
    for _ in range(20):
        hops: list[Hop] = []
        seen = {table}
        current = table
        for _ in range(rng.choice([1, 1, 2, 2, 3])):
            options = [
                h for h in _hops(case, current) if not seen & {s[0] for s in h.steps}
            ]
            if not options:
                break
            hop = rng.choice(options)
            hops.append(hop)
            seen |= {s[0] for s in hop.steps}
            current = hop.target
        if not hops:
            continue
        end = hops[-1].target
        if end in case.entities:
            end_column: str | None = rng.choice(
                [None, None, None, "owner"]
                + [fk.column for fk in case.fks if fk.child == end]
            )
        else:
            end_column = rng.choice(case.key(end))
        return PolicySpec("path", tuple(hops), end_column, bypass=bypass, **common)
    return PolicySpec("parity", bypass=bypass, **common)


def _suffixes(spec: PolicySpec) -> list[tuple[str, tuple[Hop, ...]]]:
    """For each table a path reads, the rest of the path from it."""
    result = []
    for i, hop in enumerate(spec.hops):
        rest = spec.hops[i + 1 :]
        if len(hop.steps) == 2:
            # The association table: on to the hop's target by its key.
            link, _, out = hop.steps[0]
            assert out is not None
            up = Hop(f"up_{out}", link, hop.target, out, ((hop.target, "id", None),))
            result.append((link, (up, *rest)))
        result.append((hop.target, rest))
    return result


def _mirror(rng: random.Random, case: Case) -> None:
    """Give tables on paths policies along the rest of the path, as real
    schemas do (a provider sees their practices' patients, and the notes of
    those patients), so that views can be proven exact."""
    for table, specs in list(case.policies.items()):
        for spec in list(specs):
            if spec.kind != "path" or spec.restrictive:
                continue
            for target, rest in _suffixes(spec):
                if rng.random() < 0.4:
                    _add(
                        case,
                        target,
                        dataclasses.replace(
                            spec,
                            hops=rest,
                            column=spec.column
                            if rest or target in case.links
                            else spec.column or "id",
                            cmd=rng.choice([policy.Command.all, policy.Command.select]),
                            roles=rng.choice([None, None, spec.roles, ("fz_r1",)]),
                            bypass=rng.random() < 0.5,
                        ),
                    )


def generate(seed: int) -> Case:
    rng = random.Random(seed)
    count = rng.randint(3, 5)
    entities = [rng.choice([f"t{i}", f"T{i}x"]) for i in range(count)]
    in_schema = rng.random() < 0.3
    schemas: dict[str, str | None] = {
        t: SCHEMA if in_schema and rng.random() < 0.5 else None for t in entities
    }
    fks: list[Fk] = []
    for i, child in enumerate(entities[1:], 1):
        for parent in rng.sample(entities[:i], k=rng.randint(0, min(2, i))):
            mode = rng.choice(
                ["immediate"] * 6 + ["not_valid", "deferrable", "deferred"]
            )
            unique = rng.random() < 0.25
            fks.append(
                Fk(
                    f"fk_{child}_{parent}",
                    child,
                    f"{parent}_id",
                    parent,
                    nullable=unique or rng.random() < 0.5,
                    unique=unique,
                    mode=mode,
                )
            )
    links = []
    pairs = [(a, b) for i, a in enumerate(entities) for b in entities[i + 1 :]]
    for left, right in rng.sample(pairs, k=rng.randint(0, 2)):
        link = Link(f"l_{left}_{right}", left, right)
        links.append(link)
        schemas[link.name] = None
        for side, target in (("left_id", left), ("right_id", right)):
            fks.append(
                Fk(
                    f"fk_{link.name}_{side}",
                    link.name,
                    side,
                    target,
                    False,
                    False,
                    "immediate",
                )
            )
    case = Case(seed, entities, links, fks, schemas)
    case.strategy = rng.choice(["auto"] * 6 + ["inline", "function"])
    for table in case.tables:
        wanted = rng.choice([0, 1, 1, 1, 2, 2, 3])
        if table not in entities:
            wanted = max(wanted, 1)  # paths through links need their policies
        for _ in range(wanted):
            for _ in range(10):
                if _add(case, table, _policy(rng, case, table)):
                    break
    _mirror(rng, case)

    sizes = {t: rng.randint(2, 6) for t in entities}
    for table in entities:
        rows = []
        unique_pools = {
            fk.column: rng.sample(range(1, sizes[fk.parent] + 1), sizes[fk.parent])
            for fk in fks
            if fk.child == table and fk.unique
        }
        for row_id in range(1, sizes[table] + 1):
            row: dict[str, int | None] = {
                "id": row_id,
                "owner": rng.choice([None, 1, 2, 3, 4]),
            }
            for fk in fks:
                if fk.child != table:
                    continue
                if fk.unique:
                    available = unique_pools[fk.column]
                    row[fk.column] = (
                        available.pop() if available and rng.random() < 0.7 else None
                    )
                elif fk.nullable and rng.random() < 0.3:
                    row[fk.column] = None
                else:
                    row[fk.column] = rng.randint(1, sizes[fk.parent])
            rows.append(row)
        case.rows[table] = rows
    for link in links:
        all_pairs = [
            (a, b)
            for a in range(1, sizes[link.left] + 1)
            for b in range(1, sizes[link.right] + 1)
        ]
        case.rows[link.name] = [
            {"left_id": a, "right_id": b}
            for a, b in rng.sample(all_pairs, k=rng.randint(0, min(8, len(all_pairs))))
        ]

    for table in case.tables:
        choice = rng.random()
        if choice < 0.5:
            case.grants[table] = "all"
        elif choice < 0.62:
            case.grants[table] = "none"
        else:
            columns = sorted(set(case.key(table) + case.columns(table)))
            case.grants[table] = tuple(
                sorted(rng.sample(columns, rng.randint(1, len(columns))))
            )

    if rng.random() < 0.2:
        options: list[tuple[str, str]] = []
        options += [("restrictive", t) for t in case.tables]
        options += [("permissive", t) for t in case.tables]
        options += [
            ("rls_no_policies", t) for t in case.tables if t not in case.policies
        ]
        case.leftover = rng.choice(options)

    for _ in range(6):
        dangle = rng.random() < 0.5
        inserts: dict[str, dict[str, int | None]] = {}
        for table in entities:
            row = {"id": 80, "owner": rng.choice([None, 1, 2, 3, 4])}
            for fk in fks:
                if fk.child == table:
                    choices: list[int | None] = [rng.randint(1, sizes[fk.parent])] * 3
                    if fk.nullable:
                        choices.append(None)
                    if dangle and case.deferrable(fk):
                        choices += [DANGLING] * 2
                    row[fk.column] = rng.choice(choices)
            inserts[table] = row
        for link in links:
            inserts[link.name] = {
                "left_id": rng.randint(1, sizes[link.left]),
                "right_id": rng.randint(1, sizes[link.right]),
            }
        case.sessions.append(
            {
                "a": rng.choice(VALUES),
                "b": rng.choice(VALUES),
                "bypass": rng.random() < 0.1,
                "dangle": dangle,
                "inserts": inserts,
            }
        )
    # A later deploy of other policies to the same database: what the first
    # one created (helpers, policies since renamed or removed) must not
    # outlive what the second one declares.
    extra = random.Random(seed + 1_000_003)
    if extra.random() < 0.5:
        first = {table: list(specs) for table, specs in case.policies.items()}
        for _ in range(extra.randint(0, 3)):
            table = extra.choice(case.tables)
            for _ in range(10):
                if _add(case, table, _policy(extra, case, table)):
                    break
        if extra.random() < 0.5:
            _mirror(extra, case)
        declared = [t for t, specs in case.policies.items() if specs]
        if declared and extra.random() < 0.4:
            # Removed (the indexes after it shift: renamed too).
            table = extra.choice(declared)
            case.policies[table].pop(extra.randrange(len(case.policies[table])))
            if not case.policies[table]:
                del case.policies[table]
        declared = [t for t, specs in case.policies.items() if specs]
        if declared and extra.random() < 0.4:
            table = extra.choice(declared)
            index = extra.randrange(len(case.policies[table]))
            case.policies[table][index] = dataclasses.replace(
                case.policies[table][index], label="r"
            )
        read = sorted(
            {
                t
                for specs in case.policies.values()
                for spec in specs
                for t in _reads(spec)
            }
        )
        if read and extra.random() < 0.4:
            # A restriction on a table paths read (left out, or by a view).
            _add(
                case,
                extra.choice(read),
                PolicySpec(
                    "parity",
                    cmd=extra.choice([policy.Command.all, policy.Command.select]),
                    restrictive=True,
                    roles=extra.choice([None, ("fz_r1",)]),
                ),
            )
        case.mutated, case.policies = case.policies, first
    return case


def _setting(name: str, cast: str = "INTEGER") -> str:
    return f"(SELECT CAST(nullif(current_setting('rls.{name}', true), '') AS {cast}))"


def _steps(spec: PolicySpec) -> list[tuple[str, str, str]]:
    """The tables a path reads, with the columns it joins them on."""
    steps: list[tuple[str, str, str]] = []
    for i, hop in enumerate(spec.hops):
        for step_table, in_col, out_col in hop.steps:
            if out_col is None:
                out_col = (
                    spec.hops[i + 1].leave
                    if i + 1 < len(spec.hops)
                    else spec.column or "id"
                )
            steps.append((step_table, in_col, out_col))
    return steps


def _readable(case: Case, spec: PolicySpec) -> bool:
    """Whether fz_r3 may select every column the path's subquery reads."""
    for table, in_col, out_col in _steps(spec):
        grant = case.grants[table]
        if grant == "none" or (grant != "all" and not {in_col, out_col} <= set(grant)):
            return False
    return True


_TABLE_WIDE = re.compile(r"has_table_privilege\(CAST\('([^']+)' AS regclass\)")


def table_wide(base: type[orm.DeclarativeBase]) -> dict[tuple[str, int], set[str]]:
    """For each library policy (table, index) that reads a view, the tables
    the view requires table-wide ``SELECT`` on (it returns nothing to roles
    without it, where the subquery needs only the columns it reads)."""
    result: dict[tuple[str, int], set[str]] = {}
    for fullname, policies in policy.resolved_policies(base.metadata).items():
        for p in policies:
            tables = {
                found.replace('"', "").rsplit(".", 1)[-1]
                for used in getattr(p, "access_sets", ())
                for found in _TABLE_WIDE.findall(used.query_sql)
                # pg_class, read by the schema checks: every role may.
                if not found.startswith("pg_catalog.")
            }
            if tables:
                index = int(p.name.rsplit("_", 1)[0][1:])
                result[fullname.rsplit(".", 1)[-1], index] = tables
    return result


def reference_sql(
    case: Case,
    table: str,
    index: int,
    spec: PolicySpec,
    for_r3: bool = False,
    wide: typing.Mapping[tuple[str, int], set[str]] | None = None,
) -> str:
    """The policy written by hand: the subquery over every table of the path.

    Columns of the policy's own table are unqualified: the subquery's tables
    have aliases.  ``for_r3``: what the library promises fz_r3 instead of
    the error Postgres raises: a path it may not read grants nothing, and
    neither does a view (``wide``, see ``table_wide``) over a table it may
    only read some columns of."""
    narrow = any(case.grants[t] != "all" for t in (wide or {}).get((table, index), ()))
    if for_r3 and ((spec.hops and not _readable(case, spec)) or narrow):
        expr = "false"
    elif spec.kind == "true":
        expr = "true"
    elif spec.kind == "parity":
        expr = f"{_q(case.key(table)[0])} >= 3"
    elif not spec.hops:
        expr = f"{_q(spec.column or 'id')} = {_setting(spec.arg)}"
    else:
        steps = _steps(spec)
        joins = f"{case.sql(steps[0][0])} AS s0"
        for k in range(1, len(steps)):
            joins += (
                f" JOIN {case.sql(steps[k][0])} AS s{k} "
                f"ON s{k - 1}.{_q(steps[k - 1][2])} = s{k}.{_q(steps[k][1])}"
            )
        last = len(steps) - 1
        expr = (
            f"{_q(spec.hops[0].leave)} IN (SELECT s0.{_q(steps[0][1])} "
            f"FROM {joins} WHERE s{last}.{_q(steps[last][2])} = {_setting(spec.arg)})"
        )
    if spec.bypass:
        expr = f"{_setting('bypass_rls', 'BOOLEAN')} OR ({expr})"
    roles = ", ".join(spec.roles) if spec.roles else "PUBLIC"
    return (
        f"CREATE POLICY p{index} ON {case.sql(table)} AS "
        f"{'RESTRICTIVE' if spec.restrictive else 'PERMISSIVE'} "
        f"FOR {spec.cmd.value} TO {roles} USING ({expr})"
    )


def _parity(key: sa.Column) -> typing.Callable[[], sa.ColumnElement]:
    return lambda: key >= 3


def build_models(case: Case) -> type[orm.DeclarativeBase]:
    """The case's models, with its policies declared with the library."""

    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base)
    tables: dict[str, sa.Table] = {}
    for table in case.tables:
        columns: list[typing.Any] = []
        if table in case.entities:
            columns += [
                sa.Column("id", sa.Integer, primary_key=True, autoincrement=False),
                sa.Column("owner", sa.Integer),
            ]
        for fk in case.fks:
            if fk.child != table:
                continue
            columns.append(
                sa.Column(
                    fk.column,
                    sa.Integer,
                    nullable=fk.nullable,
                    unique=fk.unique,
                    primary_key=table not in case.entities,
                    autoincrement=False,
                )
            )
            schema = case.schemas[fk.parent]
            columns.append(
                sa.ForeignKeyConstraint(
                    [fk.column],
                    [f"{schema}.{fk.parent}.id" if schema else f"{fk.parent}.id"],
                    name=fk.name,
                    deferrable=True if fk.mode == "deferrable" else None,
                    initially="DEFERRED" if fk.mode == "deferred" else None,
                    postgresql_not_valid=fk.mode == "not_valid",
                )
            )
        tables[table] = sa.Table(
            table, Base.metadata, *columns, schema=case.schemas[table]
        )

    classes: dict[str, typing.Any] = {}

    def target(name: str) -> typing.Callable[[], typing.Any]:
        return lambda: classes[name]

    for table in case.tables:
        attributes: dict[str, typing.Any] = {"__table__": tables[table]}
        for fk in case.fks:
            child, parent = tables[fk.child], tables[fk.parent]
            join = child.c[fk.column] == parent.c.id
            if fk.child == table:
                attributes[f"up_{fk.column}"] = orm.relationship(
                    target(fk.parent),
                    primaryjoin=join,
                    foreign_keys=[child.c[fk.column]],
                    viewonly=True,
                )
            if fk.parent == table:
                attributes[f"down_{fk.child}_{fk.column}"] = orm.relationship(
                    target(fk.child),
                    primaryjoin=join,
                    foreign_keys=[child.c[fk.column]],
                    viewonly=True,
                )
        for link in case.links:
            secondary = tables[link.name]
            left, right = tables[link.left], tables[link.right]
            if link.left == table:
                attributes[f"via_{link.name}"] = orm.relationship(
                    target(link.right),
                    secondary=secondary,
                    primaryjoin=left.c.id == secondary.c.left_id,
                    secondaryjoin=secondary.c.right_id == right.c.id,
                    viewonly=True,
                )
            if link.right == table:
                attributes[f"rev_{link.name}"] = orm.relationship(
                    target(link.left),
                    secondary=secondary,
                    primaryjoin=right.c.id == secondary.c.right_id,
                    secondaryjoin=secondary.c.left_id == left.c.id,
                    viewonly=True,
                )
        declared: list[typing.Any] = []
        for index, spec in enumerate(case.policies.get(table, [])):
            common: dict[str, typing.Any] = {
                "cmd": spec.cmd,
                "name": f"{spec.label}{index}",
                "allow_bypass_rls": spec.bypass,
                "policy_type": policy.PolicyType.restrictive
                if spec.restrictive
                else policy.PolicyType.permissive,
                "roles": spec.roles,
            }
            if spec.kind == "true":
                declared.append(
                    policy.Policy.from_sqla(expr=sa.true, condition_args=[], **common)
                )
            elif spec.kind == "parity":
                declared.append(
                    policy.Policy.from_sqla(
                        expr=_parity(tables[table].c[case.key(table)[0]]),
                        condition_args=[],
                        **common,
                    )
                )
            else:
                declared.append(
                    policy.Policy.from_path(
                        *(hop.relationship for hop in spec.hops),
                        condition_arg=ARGS[spec.arg],
                        column=spec.column,
                        strategy=STRATEGIES[case.strategy],
                        **common,
                    )
                )
        attributes["__rls_policies__"] = declared
        classes[table] = type(f"M_{table}", (Base,), attributes)
    return Base


def _insert(connection: sa.Connection, case: Case, table: str, row: dict) -> None:
    names = list(row)
    connection.execute(
        sa.text(
            f"INSERT INTO {case.sql(table)} ({', '.join(map(_q, names))}) "
            f"VALUES ({', '.join(f':p{i}' for i in range(len(names)))})"
        ),
        {f"p{i}": row[name] for i, name in enumerate(names)},
    )


def _dangle(connection: sa.Connection, case: Case, fk: Fk) -> None:
    """Point a row of ``fk.child`` at a missing row, as rows written before
    a ``NOT VALID`` key, or without one, can."""
    rows = case.rows[fk.child]
    if rows:
        # Without foreign key triggers (other keys of the row may dangle).
        connection.execute(sa.text("SET LOCAL session_replication_role = replica"))
        connection.execute(
            sa.text(
                f"UPDATE {case.sql(fk.child)} SET {_q(fk.column)} = {DANGLING} "
                f"WHERE id = {rows[0]['id']}"
            )
        )
        connection.execute(sa.text("SET LOCAL session_replication_role = DEFAULT"))


def _add_not_valid(connection: sa.Connection, case: Case, fk: Fk) -> None:
    connection.execute(
        sa.text(
            f"ALTER TABLE {case.sql(fk.child)} ADD CONSTRAINT {_q(fk.name)} "
            f"FOREIGN KEY ({_q(fk.column)}) REFERENCES {case.sql(fk.parent)} (id) "
            "NOT VALID"
        )
    )


def _drop(connection: sa.Connection, case: Case, fk: Fk) -> None:
    connection.execute(
        sa.text(f"ALTER TABLE {case.sql(fk.child)} DROP CONSTRAINT {_q(fk.name)}")
    )


def _prepare(
    connection: sa.Connection, case: Case, base: type[orm.DeclarativeBase]
) -> None:
    """Tables, rows, grants and drift, the same in both databases."""
    connection.execute(sa.text(f"CREATE SCHEMA {SCHEMA}"))
    connection.execute(sa.text(f"GRANT USAGE ON SCHEMA {SCHEMA} TO PUBLIC"))
    base.metadata.create_all(connection)
    for fk in case.fks:
        if fk.mode == "not_valid":
            _drop(connection, case, fk)
    for table in case.tables:
        for row in case.rows[table]:
            _insert(connection, case, table, row)
    # Check the deferred keys now: ALTER TABLE refuses pending checks.
    connection.execute(sa.text("SET CONSTRAINTS ALL IMMEDIATE"))
    for fk in case.fks:
        if fk.mode == "not_valid":
            # Rows already in the table are not checked.
            _dangle(connection, case, fk)
            _add_not_valid(connection, case, fk)
    for table in case.tables:
        quoted = case.sql(table)
        connection.execute(
            sa.text(
                f"GRANT SELECT, INSERT, UPDATE ON {quoted} TO fz_r1, fz_r2, "
                f"{VIEW_OWNER}"
            )
        )
        view = _q(f"fzv_{table}")
        connection.execute(sa.text(f"CREATE VIEW {view} AS SELECT * FROM {quoted}"))
        connection.execute(sa.text(f"ALTER VIEW {view} OWNER TO {VIEW_OWNER}"))
        connection.execute(sa.text(f"GRANT SELECT ON {view} TO {', '.join(ROLES)}"))
        grant = case.grants[table]
        if grant == "all":
            connection.execute(
                sa.text(f"GRANT SELECT, INSERT, UPDATE ON {quoted} TO fz_r3")
            )
        elif grant != "none":
            connection.execute(
                sa.text(
                    f"GRANT SELECT ({', '.join(map(_q, grant))}) ON {quoted} TO fz_r3"
                )
            )


def _leave(connection: sa.Connection, case: Case) -> None:
    """What is left in lib's database by hand, before the library runs."""
    if case.leftover is None:
        return
    kind, name = case.leftover
    quoted = case.sql(name)
    connection.execute(sa.text(f"ALTER TABLE {quoted} ENABLE ROW LEVEL SECURITY"))
    connection.execute(sa.text(f"ALTER TABLE {quoted} FORCE ROW LEVEL SECURITY"))
    key = _q(case.key(name)[0])
    if kind == "restrictive":
        connection.execute(
            sa.text(
                f"CREATE POLICY leftover ON {quoted} AS RESTRICTIVE FOR SELECT "
                f"USING ({key} <> 2)"
            )
        )
    elif kind == "permissive":
        connection.execute(
            sa.text(
                f"CREATE POLICY leftover ON {quoted} AS PERMISSIVE FOR SELECT "
                f"USING ({key} = 2)"
            )
        )


def _create_reference(
    connection: sa.Connection,
    case: Case,
    for_r3: bool = False,
    wide: typing.Mapping[tuple[str, int], set[str]] | None = None,
) -> None:
    for table, specs in case.policies.items():
        quoted = case.sql(table)
        connection.execute(sa.text(f"ALTER TABLE {quoted} ENABLE ROW LEVEL SECURITY"))
        connection.execute(sa.text(f"ALTER TABLE {quoted} FORCE ROW LEVEL SECURITY"))
        for index, spec in enumerate(specs):
            connection.execute(
                sa.text(reference_sql(case, table, index, spec, for_r3, wide))
            )


def _run(
    connection: sa.Connection,
    case: Case,
    session: dict[str, typing.Any],
    table: str,
    operation: str,
) -> Result:
    quoted = case.sql(table)
    key = ", ".join(map(_q, case.key(table)))
    if operation == "insert":
        _insert(connection, case, table, session["inserts"][table])
        return INSERTED
    if operation == "update":
        column = _q("owner" if table in case.entities else "left_id")
        statement = f"UPDATE {quoted} SET {column} = {column} RETURNING {key}"
    elif operation == "view":
        statement = f"SELECT {key} FROM {_q(f'fzv_{table}')}"
    else:
        statement = f"SELECT {key} FROM {quoted}"
    return tuple(sorted(tuple(row) for row in connection.execute(sa.text(statement))))


def _attempt(
    connection: sa.Connection,
    case: Case,
    session: dict[str, typing.Any],
    table: str,
    operation: str,
) -> Result:
    """The keys of the rows ``operation`` reads, updates or inserts, or the
    SQLSTATE of its error; undone either way."""
    nested = connection.begin_nested()
    try:
        return _run(connection, case, session, table, operation)
    except sa.exc.DBAPIError as error:
        return str(getattr(error.orig, "sqlstate", "error"))
    finally:
        nested.rollback()


def _session(
    connection: sa.Connection, case: Case, session: dict[str, typing.Any], role: str
) -> None:
    if session["dangle"]:
        # Rows the transaction inserted under deferred keys, pointing at
        # missing rows until it commits.
        connection.execute(sa.text("SET CONSTRAINTS ALL DEFERRED"))
        for number, fk in enumerate(case.fks):
            if fk.child in case.entities and case.deferrable(fk):
                row: dict[str, int | None] = {
                    other.column: (
                        DANGLING if other is fk else None if other.nullable else 1
                    )
                    for other in case.fks
                    if other.child == fk.child
                }
                row["id"] = 50 + number
                # A unique column may already hold the missing key: the
                # same in both databases, so skipping it changes nothing.
                nested = connection.begin_nested()
                try:
                    _insert(connection, case, fk.child, row)
                    nested.commit()
                except sa.exc.IntegrityError:
                    nested.rollback()
    connection.execute(sa.text(f"SET LOCAL ROLE {role}"))
    for name in ("a", "b"):
        if session[name] is not None:
            connection.execute(
                sa.text("SELECT set_config(:k, :v, true)"),
                {"k": f"rls.{name}", "v": str(session[name])},
            )
    if session["bypass"]:
        connection.execute(sa.text("SELECT set_config('rls.bypass_rls', 'true', true)"))


def _observe(
    engine: sa.Engine, case: Case, roles: tuple[str, ...] = ROLES
) -> dict[Key, Result]:
    """What every session reads, updates (``SET <column> = <column>``) and
    inserts (one row per table) of every table: the keys of the rows, or the
    SQLSTATE of the error."""
    results: dict[Key, Result] = {}
    with engine.connect() as connection:
        for index, session in enumerate(case.sessions):
            for role in roles:
                transaction = connection.begin()
                try:
                    _session(connection, case, session, role)
                    for table in case.tables:
                        for operation in OPERATIONS:
                            results[index, role, table, operation] = _attempt(
                                connection, case, session, table, operation
                            )
                finally:
                    transaction.rollback()
    return results


def compare(
    case: Case,
    ref: dict[Key, Result],
    lib: dict[Key, Result],
    ref_r3: dict[Key, Result],
) -> list[str]:
    """Where ``lib`` lets a session do more than ``ref`` (or differs where
    it must not).  fz_r3 may fail wherever ``ref`` does; where it does not,
    ``ref_r3`` says what it must get."""
    problems = []
    for (index, role, table, operation), expected in ref.items():
        got = lib[index, role, table, operation]
        session = {k: v for k, v in case.sessions[index].items() if k != "inserts"}
        if operation == "insert":
            session["row"] = case.sessions[index]["inserts"][table]
        where = f"{operation} {table} as {role} in {session}"
        if operation == "view":
            # Read as VIEW_OWNER, who has every grant; the library checks
            # privileges as the session, so it may give less (or fail),
            # never more.  An explicit function runs as the session by
            # design (documented), so only the library's choices count.
            if (
                case.strategy != "function"
                and not isinstance(got, str)
                and not isinstance(expected, str)
                and not set(got) <= set(expected)
            ):
                problems.append(f"{where}: lib got {got}, ref only {expected}")
            continue
        if isinstance(got, str):
            # fz_r3 may also fail where ref_r3 does: a view over a table it
            # may only read some columns of gives it no keys, so a check
            # fails (a row level security violation is also 42501).
            if not isinstance(expected, str) and not (
                role == "fz_r3"
                and (
                    isinstance(ref_r3[index, role, table, operation], str)
                    # A view raises for a role without table-wide SELECT on
                    # its tables (an invalid integer that reads "permission
                    # denied ...", see access_set._or_raise), where the
                    # inline subquery only needs its columns.
                    or got == VIEW_DENIED
                )
            ):
                problems.append(f"{where}: lib failed ({got}), ref got {expected}")
            continue
        if role == "fz_r3":
            expected = ref_r3[index, role, table, operation]
        if isinstance(expected, str):
            problems.append(f"{where}: ref failed ({expected}), lib got {got}")
            continue
        if got != expected:
            problems.append(f"{where}: lib got {got}, ref {expected}")
    return problems


@dataclasses.dataclass
class Stats:
    cases: int = 0
    skipped_cases: int = 0
    leftovers: int = 0
    strategies: dict[str, int] = dataclasses.field(default_factory=dict)
    left_out: int = 0
    lib_errors: int = 0
    ref_errors: int = 0
    rows: int = 0
    inserted: int = 0
    reruns: int = 0


class PathFuzzTests(unittest.TestCase):
    postgresql: testing.postgresql.Postgresql
    admin: sa.Engine
    url: sa.URL

    @classmethod
    def setUpClass(cls) -> None:
        cls.postgresql = testing.postgresql.Postgresql(
            postgres_args="-h 127.0.0.1 -F -c logging_collector=off"
        )
        cls.url = sa.make_url(cls.postgresql.url()).set(drivername="postgresql+psycopg")
        cls.admin = sa.create_engine(
            cls.url, isolation_level="AUTOCOMMIT", poolclass=pool.NullPool
        )
        with cls.admin.connect() as connection:
            connection.execute(sa.text(f"CREATE ROLE {GROUP}"))
            connection.execute(sa.text(f"CREATE ROLE fz_r1 IN ROLE {GROUP}"))
            connection.execute(sa.text("CREATE ROLE fz_r2"))
            connection.execute(sa.text("CREATE ROLE fz_r3"))
            connection.execute(sa.text(f"CREATE ROLE {VIEW_OWNER}"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.admin.dispose()
        cls.postgresql.stop()

    def _database(self, name: str) -> sa.Engine:
        with self.admin.connect() as connection:
            connection.execute(sa.text(f"DROP DATABASE IF EXISTS {name}"))
            connection.execute(sa.text(f"CREATE DATABASE {name}"))
        return sa.create_engine(self.url.set(database=name), poolclass=pool.NullPool)

    def _resolve(self, case: Case) -> type[orm.DeclarativeBase] | None:
        """The case's models, resolved; None if the library rejects a path
        outright (e.g. one that reads a table twice once pass-through tables
        are left out)."""
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", paths.PathPolicyWarning)
            base = build_models(case)
            try:
                orm.configure_mappers()
                policy.resolved_policies(base.metadata)
            except ValueError:
                return None
        return base

    def _apply_and_compare(
        self,
        case: Case,
        base: type[orm.DeclarativeBase],
        lib_engine: sa.Engine,
        stats: Stats,
    ) -> list[str]:
        """Create the policies in ``lib`` and compare it with fresh
        references."""
        for policies in policy.resolved_policies(base.metadata).values():
            for p in policies:
                for used in getattr(p, "access_sets", ()):
                    stats.strategies[used.strategy.value] = (
                        stats.strategies.get(used.strategy.value, 0) + 1
                    )
                    # A table left out needs SELECT on its key.
                    if "has_column_privilege" in used.query_sql:
                        stats.left_out += 1
                if "has_column_privilege" in getattr(p, "expr", ""):
                    stats.left_out += 1
        with lib_engine.begin() as connection:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", paths.PathPolicyWarning)
                create_policies.create_policies_no_commit(base, connection)
            unused = connection.execute(
                sa.text(create_policies._UNUSED_ACCESS_SETS),
                {"marker": access_set.ACCESS_SET_MARKER},
            ).all()
        problems = [
            f"helper no policy uses left in the database: {row[1]}" for row in unused
        ]
        ref_engine = self._database("fz_ref")
        r3_engine = self._database("fz_ref_r3")
        try:
            with ref_engine.begin() as connection:
                _prepare(connection, case, base)
                _create_reference(connection, case)
            with r3_engine.begin() as connection:
                _prepare(connection, case, base)
                _create_reference(connection, case, True, table_wide(base))
            ref = _observe(ref_engine, case)
            lib = _observe(lib_engine, case)
            ref_r3 = _observe(r3_engine, case, ("fz_r3",))
        finally:
            ref_engine.dispose()
            r3_engine.dispose()
        stats.ref_errors += sum(isinstance(v, str) for v in ref.values())
        stats.lib_errors += sum(isinstance(v, str) for v in lib.values())
        stats.rows += sum(
            len(v)
            for k, v in lib.items()
            if k[3] != "insert" and not isinstance(v, str)
        )
        stats.inserted += sum(v == INSERTED for v in lib.values())
        problems += compare(case, ref, lib, ref_r3)
        if problems:
            return [case.describe(), *problems[:10]]
        return []

    def run_case(self, seed: int, stats: Stats) -> list[str]:
        case = generate(seed)
        base = self._resolve(case)
        if base is None:
            stats.skipped_cases += 1
            return []
        stats.cases += 1
        lib_engine = self._database("fz_lib")
        try:
            with lib_engine.begin() as connection:
                _prepare(connection, case, base)
                _leave(connection, case)
            stats.leftovers += case.leftover is not None
            problems = self._apply_and_compare(case, base, lib_engine, stats)
            if problems or case.mutated is None:
                return problems
            second = dataclasses.replace(
                case, policies=case.mutated, mutated=None, leftover=None
            )
            later = self._resolve(second)
            if later is None:
                return []
            stats.reruns += 1
            problems = self._apply_and_compare(second, later, lib_engine, stats)
            return ["after a later migration:", *problems] if problems else []
        finally:
            lib_engine.dispose()

    def test_paths_never_allow_more_than_the_hand_written_policies(self) -> None:
        stats = Stats()
        failures = []
        for seed in range(FIRST_SEED, FIRST_SEED + CASES):
            problems = self.run_case(seed, stats)
            if problems:
                failures.append("\n".join(problems))
        print(f"\npath fuzz: {stats}")
        self.assertEqual(failures, [], "\n\n".join(failures))
        # The cases must exercise what they are meant to.
        self.assertGreaterEqual(stats.cases, CASES * 3 // 4)
        if CASES >= 40:
            for strategy in access_set.Strategy:
                self.assertGreater(stats.strategies.get(strategy.value, 0), 0)
            self.assertGreater(stats.left_out, 0)
            self.assertGreater(stats.ref_errors, 0)
            self.assertGreater(stats.inserted, 0)
            self.assertGreater(stats.reruns, 0)
            self.assertGreater(stats.leftovers, 0)


if __name__ == "__main__":
    unittest.main()
