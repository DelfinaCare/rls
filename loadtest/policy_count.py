"""Load test for the *number* of policies: per table, along a chain of
relationships, and across many tables.

``relationship_policies.py`` measures what one policy of each kind costs.
This test measures how the cost grows, for a regular session and for one
with ``bypass_rls``, in three parts:

``policies``
    One table with N policies.  ``permissive``: N policies of the form
    ``owner_<i> = <context>``, of which a visible row passes the first and a
    hidden row fails all N.  ``restrictive``: one such permissive policy and
    N - 1 restrictive ones that every row passes, so each row a session can
    see is checked against all N.
``chain``
    Tables ``level_0`` ... ``level_D``.  ``level_0`` has an owner policy and
    every other table a ``Policy.from_relationship`` policy that follows its
    parent, so reading ``level_D`` applies D + 1 policies on D + 1 tables.
``tables``
    T small tables with three policies each: what the library spends
    declaring and creating the policies and comparing them in an Alembic
    autogenerate run, and what a new connection spends on its first query
    of each table (Postgres loads a table's policies when it first opens
    it).

The first two parts compare two ways of writing the same policies:

``legacy``
    ``<expression> OR <bypass_rls>``, with each context value read by a bare
    ``current_setting`` call.  The library generated this before.
``generated``
    What the library generates: ``<bypass_rls> OR <expression>``, with each
    context value in a scalar subquery, which Postgres evaluates once per
    statement instead of once per row.

Times are the server's execution time from ``EXPLAIN (ANALYZE, TIMING
OFF)``, with JIT off unless ``--jit`` is given.  Run with::

    python -m loadtest.policy_count

It starts a throwaway Postgres with ``testing.postgresql`` unless ``--url``
is given (the database must be empty and the user a superuser).
"""

import argparse
import contextlib
import statistics
import sys
import time
import typing
from collections import abc

import sqlalchemy
from alembic import autogenerate
from alembic import migration
from sqlalchemy import orm
from sqlalchemy import sql

from rls import access_set
from rls import alembic_ops  # noqa: F401  (registers the comparators)
from rls import create_policies
from rls import policy
from rls import register

ROLE = "loadtest_user"
ACCOUNT_ID = policy.ConditionArg(comparator_name="account_id", type=sqlalchemy.Integer)
STYLES = ("legacy", "generated")
# The chain also runs with the policies declared with Policy.from_path,
# which follow the chain to level_0's account_id in one access set per level.
CHAIN_STYLES = (*STYLES, "path", "path_inline")

# The settings as the library renders them, and as it did before.
_SETTING = "CAST(nullif(current_setting('rls.{name}', true), '') AS {type})"
_BYPASS = f"(SELECT {_SETTING.format(name='bypass_rls', type='BOOLEAN')})"
_CONTEXT = f"(SELECT {_SETTING.format(name='account_id', type='INTEGER')})"
_LEGACY_BYPASS = _SETTING.format(name="bypass_rls", type="BOOLEAN") + " = true"
_LEGACY_CONTEXT = _SETTING.format(name="account_id", type="INTEGER")


def legacy(expr: str) -> str:
    """Rewrite a generated policy expression the way the library wrote it
    before: bypass_rls last, and the settings read for every row."""
    prefix = f"{_BYPASS} OR "
    if not expr.startswith(prefix):
        raise ValueError(f"Not a generated policy expression: {expr}")
    body = expr.removeprefix(prefix).replace(_CONTEXT, _LEGACY_CONTEXT)
    return f"{body} OR {_LEGACY_BYPASS}"


@contextlib.contextmanager
def database(url: str | None) -> abc.Iterator[sqlalchemy.engine.URL]:
    if url is not None:
        yield sqlalchemy.engine.make_url(url)
        return
    import testing.postgresql

    postgresql = testing.postgresql.Postgresql(
        postgres_args="-h 127.0.0.1 -F -c logging_collector=off"
    )
    try:
        yield sqlalchemy.engine.make_url(postgresql.url()).set(
            drivername="postgresql+psycopg"
        )
    finally:
        postgresql.stop()


def _execute(connection: sqlalchemy.Connection, statement: str) -> None:
    connection.execute(sqlalchemy.text(statement))


def _replace_policies(
    connection: sqlalchemy.Connection,
    table: str,
    policies: abc.Iterable[policy.Policy],
    style: str,
) -> None:
    """Drop the policies of ``table`` and create ``policies`` in ``style``."""
    names: list[str] = list(
        connection.execute(
            sqlalchemy.text("SELECT policyname FROM pg_policies WHERE tablename = :t"),
            {"t": table},
        ).scalars()
    )
    for name in names:
        _execute(connection, f'DROP POLICY "{name}" ON {table}')
    for index, p in enumerate(policies):
        expr = p.expr if style == "generated" else legacy(p.expr)
        _execute(
            connection,
            f"CREATE POLICY p{index} ON {table} AS {p.policy_type.value} "
            f"FOR ALL USING ({expr})",
        )


class Timer:
    """Runs statements as the non-owner role, as one account."""

    def __init__(
        self, engine: sqlalchemy.Engine, account: int, repeats: int, jit: bool
    ) -> None:
        self._engine = engine
        self._account = account
        self._repeats = repeats
        self._jit = jit

    def run(self, statement: str, bypass: bool = False) -> tuple[float, float]:
        """The median execution and planning times of ``statement`` in ms.
        Writes are rolled back."""
        with self._engine.connect() as connection:
            _execute(connection, f"SET jit = {'on' if self._jit else 'off'}")
            for name, value in (
                ("account_id", str(self._account)),
                ("bypass_rls", "true" if bypass else ""),
            ):
                connection.execute(
                    sqlalchemy.text("SELECT set_config(:name, :value, false)"),
                    {"name": f"rls.{name}", "value": value},
                )
            execution, planning = [], []
            # One more run than reported: the first fills the caches.
            for _ in range(self._repeats + 1):
                savepoint = connection.begin_nested()
                plan: dict[str, typing.Any]
                (plan,) = connection.execute(
                    sqlalchemy.text(
                        f"EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) {statement}"
                    )
                ).scalar_one()
                savepoint.rollback()
                execution.append(plan["Execution Time"])
                planning.append(plan["Planning Time"])
        return statistics.median(execution[1:]), statistics.median(planning[1:])


def _table(header: list[str], rows: abc.Iterable[list[str]]) -> None:
    print("| " + " | ".join(header) + " |")
    print("|" + "---|" * len(header))
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def _ms(value: float) -> str:
    return f"{value:.2f}" if value < 100 else f"{value:.0f}"


def _progress(text: str) -> None:
    print(text, file=sys.stderr)


# --- Part 1: policies per table -------------------------------------------


def _item_policies(kind: str, count: int) -> list[policy.Policy]:
    def owner(index: int) -> typing.Any:
        # A comparison on the row's own column.
        return policy.Policy.from_path(
            condition_arg=ACCOUNT_ID, column=f"owner_{index}", name=f"owner_{index}"
        )

    def passing(index: int) -> policy.Policy:
        # Every row passes: no owner column holds a negative number.
        return policy.Policy.from_sqla(
            expr=lambda x: sql.column(f"owner_{index}") != -x,
            condition_args=[ACCOUNT_ID],
            cmd=policy.Command.all,
            name=f"passing_{index}",
            policy_type=policy.PolicyType.restrictive,
        )

    if kind == "permissive":
        declared = [owner(index) for index in range(1, count + 1)]
    else:
        declared = [owner(1), *(passing(index) for index in range(2, count + 1))]

    # Path policies are resolved against the mapped table.
    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base)
    namespace: dict[str, typing.Any] = {
        "__tablename__": "items",
        "id": orm.mapped_column(sqlalchemy.Integer, primary_key=True),
        "__rls_policies__": declared,
    }
    for index in range(1, count + 1):
        namespace[f"owner_{index}"] = orm.mapped_column(sqlalchemy.Integer)
    type("Items", (Base,), namespace)
    return typing.cast(
        list[policy.Policy], policy.resolved_policies(Base.metadata)["items"]
    )


def run_policies(
    admin: sqlalchemy.Engine, timer: Timer, args: argparse.Namespace
) -> None:
    columns = max(args.policies)
    with admin.begin() as connection:
        _execute(
            connection,
            "CREATE TABLE items (id integer PRIMARY KEY, "
            + ", ".join(f"owner_{i} integer NOT NULL" for i in range(1, columns + 1))
            + ", title text NOT NULL)",
        )
        # Rows belong to an account through owner_1 only.
        _execute(
            connection,
            "INSERT INTO items SELECT i, "
            f"1 + floor(random() * {args.accounts})::int, "
            + "0, " * (columns - 1)
            + f"'item ' || i FROM generate_series(1, {args.rows}) i",
        )
        _execute(connection, "CREATE INDEX ON items (owner_1)")
        _execute(connection, "ALTER TABLE items ENABLE ROW LEVEL SECURITY")
        _execute(connection, f"GRANT ALL ON items TO {ROLE}")
    with admin.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        _execute(connection, "VACUUM ANALYZE items")
        visible: int = connection.execute(
            sqlalchemy.text(f"SELECT min(id) FROM items WHERE owner_1 = {args.account}")
        ).scalar_one()

    new_rows = (
        f"INSERT INTO items SELECT {args.rows} + i, {args.account}, "
        + "0, " * (columns - 1)
        + "'new' FROM generate_series(1, 1000) i"
    )
    queries = (
        ("count", "SELECT count(*) FROM items", False),
        ("count, bypass_rls", "SELECT count(*) FROM items", True),
        ("point", f"SELECT * FROM items WHERE id = {visible}", False),
        ("insert 1,000", new_rows, False),
        ("insert 1,000, bypass_rls", new_rows, True),
    )
    rows = []
    with admin.begin() as connection:
        _replace_policies(connection, "items", [], "generated")
        _execute(connection, "CREATE POLICY everything ON items USING (true)")
    rows.append(
        ["no filter", "1"]
        + [
            cell
            for _, statement, bypass in queries
            for cell in (_ms(timer.run(statement, bypass)[0]), "")
        ]
    )
    for kind in ("permissive", "restrictive"):
        for count in args.policies:
            if kind == "restrictive" and count == 1:
                continue
            cells = [kind, str(count)]
            results: dict[str, list[float]] = {style: [] for style in STYLES}
            for style in STYLES:
                _progress(f"policies  {kind} {count} {style}")
                with admin.begin() as connection:
                    _replace_policies(
                        connection, "items", _item_policies(kind, count), style
                    )
                for _, statement, bypass in queries:
                    results[style].append(timer.run(statement, bypass)[0])
            for old, new in zip(results["legacy"], results["generated"], strict=True):
                cells += [_ms(old), _ms(new)]
            rows.append(cells)
    print(
        f"### Policies per table\n\n{args.rows:,} rows, of which the account "
        f"sees 1/{args.accounts:,}. Median execution time in ms: `legacy` / "
        "`generated`.\n"
    )
    _table(
        ["policies", "n"]
        + [f"{name}: {style}" for name, _, _ in queries for style in STYLES],
        rows,
    )


# --- Part 2: a chain of relationship policies ------------------------------


def _chain_models(
    depth: int, paths: bool = False, strategy: access_set.Strategy | None = None
) -> type[orm.DeclarativeBase]:
    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base)
    parent: type | None = None
    for level in range(depth + 1):
        namespace: dict[str, typing.Any] = {
            "__tablename__": f"level_{level}",
            "id": orm.mapped_column(sqlalchemy.Integer, primary_key=True),
        }
        if parent is None:
            namespace["account_id"] = orm.mapped_column(sqlalchemy.Integer, index=True)
            namespace["__rls_policies__"] = [
                policy.Policy.from_path(condition_arg=ACCOUNT_ID, column="account_id")
                if paths
                else policy.Policy.from_sqla(
                    expr=lambda x: sql.column("account_id") == x,
                    condition_args=[ACCOUNT_ID],
                    cmd=policy.Command.all,
                )
            ]
        else:
            namespace["parent_id"] = orm.mapped_column(
                sqlalchemy.ForeignKey(f"level_{level - 1}.id"), index=True
            )
            namespace["parent"] = orm.relationship(parent)
            namespace["__rls_policies__"] = [
                policy.Policy.from_path(
                    *["parent"] * level,
                    condition_arg=ACCOUNT_ID,
                    column="account_id",
                    strategy=strategy,
                )
                if paths
                else policy.Policy.from_relationship("parent")
            ]
        parent = type(f"Level{level}", (Base,), namespace)
    return Base


def run_chain(admin: sqlalchemy.Engine, timer: Timer, args: argparse.Namespace) -> None:
    depth = max(args.depths)
    Base = _chain_models(depth)
    resolved = typing.cast(
        dict[str, list[policy.Policy]], policy.resolved_policies(Base.metadata)
    )
    with admin.begin() as connection:
        Base.metadata.create_all(connection)
        _execute(
            connection,
            "INSERT INTO level_0 SELECT i, "
            f"1 + floor(random() * {args.accounts})::int "
            f"FROM generate_series(1, {args.rows // 10}) i",
        )
        for level in range(1, depth + 1):
            parents = args.rows // 10 if level == 1 else args.rows
            _execute(
                connection,
                f"INSERT INTO level_{level} SELECT i, "
                f"1 + floor(random() * {parents})::int "
                f"FROM generate_series(1, {args.rows}) i",
            )
        for table in resolved:
            _execute(connection, f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            _execute(connection, f"GRANT ALL ON {table} TO {ROLE}")
    with admin.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        _execute(connection, "VACUUM ANALYZE")
        # A row of each level that the account can see.
        visible = {0: f"SELECT id FROM level_0 WHERE account_id = {args.account}"}
        for level in range(1, depth + 1):
            visible[level] = (
                f"SELECT id FROM level_{level} "
                f"WHERE parent_id IN ({visible[level - 1]})"
            )
        points: dict[int, int] = {
            level: connection.execute(
                sqlalchemy.text(f"SELECT min(id) FROM ({visible[level]}) v")
            ).scalar_one()
            for level in args.depths
        }

    path_bases = {
        "path": _chain_models(depth, paths=True),
        "path_inline": _chain_models(
            depth, paths=True, strategy=access_set.Strategy.inline
        ),
    }
    results: dict[tuple[int, str], list[float]] = {}
    for style in CHAIN_STYLES:
        with admin.begin() as connection:
            if style in path_bases:
                path_base = path_bases[style]
                path_resolved = typing.cast(
                    dict[str, list[policy.Policy]],
                    policy.resolved_policies(path_base.metadata),
                )
                for ddl in access_set.access_set_ddls(path_base.metadata):
                    create_policies.create_access_set(connection, ddl)
                for table, policies in path_resolved.items():
                    _replace_policies(connection, table, policies, "generated")
            else:
                for table, policies in resolved.items():
                    _replace_policies(connection, table, policies, style)
        for level in args.depths:
            _progress(f"chain     depth {level} {style}")
            count = f"SELECT count(*) FROM level_{level}"
            point = f"SELECT * FROM level_{level} WHERE id = {points[level]}"
            point_ms, planning_ms = timer.run(point)
            results[level, style] = [
                timer.run(count)[0],
                timer.run(count, bypass=True)[0],
                point_ms,
                planning_ms,
            ]
    print(
        f"### Chain of relationship policies\n\n{args.rows:,} rows per table "
        f"({args.rows // 10:,} in `level_0`), of which the account sees "
        f"1/{args.accounts:,}. Reading `level_<depth>` applies depth + 1 "
        "policies. Median ms: `legacy` / `generated` / `path` (Policy.from_path, "
        "automatic strategy: one view per level) / `path_inline` (the same "
        "paths with strategy=inline).\n"
    )
    names = ("count", "count, bypass_rls", "point", "point, planning")
    _table(
        ["depth"] + [f"{name}: {style}" for name in names for style in CHAIN_STYLES],
        [
            [str(level)]
            + [
                _ms(results[level, style][index])
                for index in range(len(names))
                for style in CHAIN_STYLES
            ]
            for level in args.depths
        ],
    )


# --- Part 3: many tables ----------------------------------------------------


def _wide_models(tables: int, prefix: str) -> type[orm.DeclarativeBase]:
    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base)
    for index in range(tables):
        type(
            f"{prefix.title()}{index}",
            (Base,),
            {
                "__tablename__": f"{prefix}_{index}",
                "id": orm.mapped_column(sqlalchemy.Integer, primary_key=True),
                "account_id": orm.mapped_column(sqlalchemy.Integer, index=True),
                "__rls_policies__": [
                    policy.Policy.from_path(
                        condition_arg=ACCOUNT_ID, column="account_id", cmd=cmd
                    )
                    for cmd in (
                        policy.Command.select,
                        policy.Command.insert,
                        policy.Command.update,
                    )
                ],
            },
        )
    return Base


def _only_tables(
    prefix: str,
) -> abc.Callable[[str | None, str, abc.Mapping[str, str | None]], bool]:
    """An Alembic ``include_name`` filter that leaves out the tables of the
    other parts and table counts."""

    def include(
        name: str | None, type_: str, parent_names: abc.Mapping[str, str | None]
    ) -> bool:
        return type_ != "table" or (name or "").startswith(prefix)

    return include


def _first_queries(engine: sqlalchemy.Engine, tables: list[str]) -> tuple[float, float]:
    """Total ms a new connection spends on its first query of each table,
    and on the second."""
    # Close the pooled connections so that this one is a new backend, with
    # cold relation and policy caches.
    engine.dispose()
    with engine.connect() as connection:
        _execute(connection, "SELECT 1")
        passes = []
        for _ in range(2):
            started = time.perf_counter()
            for table in tables:
                _execute(connection, f"SELECT count(*) FROM {table}")
            passes.append((time.perf_counter() - started) * 1000)
    return passes[0], passes[1]


def run_tables(
    admin: sqlalchemy.Engine, user: sqlalchemy.Engine, args: argparse.Namespace
) -> None:
    rows = []
    for count in args.tables:
        _progress(f"tables    {count}")
        prefix = f"wide{count}x"
        started = time.perf_counter()
        Base = _wide_models(count, prefix)
        resolved = policy.resolved_policies(Base.metadata)
        declare_ms = (time.perf_counter() - started) * 1000
        tables = list(resolved)
        with admin.begin() as connection:
            Base.metadata.create_all(connection)
            _execute(
                connection,
                f"GRANT SELECT ON ALL TABLES IN SCHEMA public TO {ROLE}",
            )
        # Before the policies exist, as a baseline.
        without = statistics.median(
            _first_queries(user, tables)[0] for _ in range(args.repeats)
        )
        with admin.begin() as connection:
            started = time.perf_counter()
            create_policies.create_policies_no_commit(Base, connection)
            create_ms = (time.perf_counter() - started) * 1000
        with admin.connect() as connection:
            context = migration.MigrationContext.configure(
                connection, opts={"include_name": _only_tables(prefix)}
            )
            started = time.perf_counter()
            script = autogenerate.produce_migrations(context, Base.metadata)
            compare_ms = (time.perf_counter() - started) * 1000
            assert script.upgrade_ops is not None
            if not script.upgrade_ops.is_empty():
                raise RuntimeError("autogenerate found differences")
        passes = [_first_queries(user, tables) for _ in range(args.repeats)]
        first = statistics.median(first for first, _ in passes)
        second = statistics.median(second for _, second in passes)
        rows.append(
            [
                str(count),
                str(sum(len(policies) for policies in resolved.values())),
                _ms(declare_ms),
                _ms(create_ms),
                _ms(compare_ms),
                f"{without / count:.3f}",
                f"{first / count:.3f}",
                f"{second / count:.3f}",
            ]
        )
    print(
        "### Many tables\n\nThree policies per table. The first three times "
        "are totals in ms, the last three ms per table.\n"
    )
    _table(
        [
            "tables",
            "policies",
            "declare and resolve",
            "create_policies_no_commit",
            "autogenerate (no changes)",
            "first query, no RLS",
            "first query",
            "second query",
        ],
        rows,
    )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--parts", nargs="+", default=["policies", "chain", "tables"], metavar="PART"
    )
    parser.add_argument("--rows", type=int, default=200_000, help="rows per table")
    parser.add_argument("--accounts", type=int, default=1_000)
    parser.add_argument("--account", type=int, default=1, help="the account to run as")
    parser.add_argument(
        "--policies", type=int, nargs="+", default=[1, 2, 5, 10, 20, 50], metavar="N"
    )
    parser.add_argument(
        "--depths", type=int, nargs="+", default=[0, 1, 2, 4, 6, 8], metavar="DEPTH"
    )
    parser.add_argument(
        "--tables", type=int, nargs="+", default=[10, 100, 500], metavar="TABLES"
    )
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--jit", action="store_true", help="leave JIT on")
    parser.add_argument("--url", help="use this (empty) database")
    args = parser.parse_args(argv)

    with database(args.url) as url:
        admin = sqlalchemy.create_engine(url)
        with admin.begin() as connection:
            _execute(connection, f"CREATE ROLE {ROLE} LOGIN PASSWORD '{ROLE}'")
            version: str = connection.execute(
                sqlalchemy.text("SHOW server_version")
            ).scalar_one()
        user = sqlalchemy.create_engine(url.set(username=ROLE, password=ROLE))
        timer = Timer(user, args.account, args.repeats, args.jit)
        print(f"PostgreSQL {version}, JIT {'on' if args.jit else 'off'}.\n")
        if "policies" in args.parts:
            run_policies(admin, timer, args)
        if "chain" in args.parts:
            run_chain(admin, timer, args)
        if "tables" in args.parts:
            run_tables(admin, user, args)


if __name__ == "__main__":
    main()
