"""Load test for access sets: planning cost of nested cross-table policies.

Policies whose subqueries read other tables with policies of their own make
Postgres plan a tree of subqueries for every statement.  This measures, on
the schema of ``loadtest/access_set_scenario.py`` (see its docstring for the
tables, policies and variants), how long statements take to plan and to run
with the policies written by hand (``baseline``) and with each session
access set strategy.

For every scale, variant, session type and query it runs ``EXPLAIN
(ANALYZE, SUMMARY, TIMING OFF, FORMAT JSON)`` as the non-owner application
role, ``--repeats`` times in one transaction (writes in a savepoint that is
rolled back), drops the first run (cold caches) and reports the medians of
the planning and execution times, and the number of subplans (SubPlans and
InitPlans) in the plan.

Before measuring a variant it compares what each session type can read,
update and insert with ``baseline`` (counts and hashes of the rows), and
marks a variant that differs with ``≠``.

    python -m loadtest.access_sets
    python -m loadtest.access_sets --accounts 100000 --variants baseline function view
    python -m loadtest.access_sets --accounts 10000 --explain account.update_point provider function

It starts a throwaway Postgres (``testing.postgresql``) unless ``--url`` is
given (an empty database and a superuser; never a shared database).
"""

import argparse
import dataclasses
import json
import statistics
import sys
import time
import typing

import sqlalchemy as sa

from loadtest import access_set_scenario as scenario

SESSIONS = (
    "bypass",
    "admin",
    "provider",
    "big_provider",
    "account",
    "linked",
    "account_linked",
)

# Queries by name: (SQL with :target, is a write).  :target is an account
# the session can see (see _targets).
QUERIES: dict[str, tuple[str, bool]] = {
    "account.update_point": (
        "UPDATE account SET guide_id = guide_id WHERE id = :target",
        True,
    ),
    "provider.point": (
        "SELECT * FROM provider WHERE id = (SELECT 2 + :target % 3)",
        False,
    ),
    "note.point": ("SELECT * FROM note WHERE id = :target", False),
    "note.by_account": ("SELECT * FROM note WHERE account_id = :target", False),
    "note.join": (
        (
            "SELECT n.id, a.guide_id, p.name FROM note n "
            "JOIN account a ON a.id = n.account_id "
            "LEFT JOIN provider p ON p.id = a.guide_id WHERE n.account_id = :target"
        ),
        False,
    ),
    "note.update_point": (
        (
            "UPDATE note SET body = body WHERE account_id = :target "
            "AND id = (SELECT min(id) FROM note WHERE account_id = :target)"
        ),
        True,
    ),
    "note.page": ("SELECT * FROM note ORDER BY id LIMIT 50", False),
    "account.count": ("SELECT count(*) FROM account", False),
}


@dataclasses.dataclass
class Result:
    planning: float
    execution: float
    subplans: int


def _targets(connection: sa.Connection) -> dict[str, int]:
    """An account each session type can see."""
    provider_account = connection.execute(
        sa.text(
            "SELECT min(up.account_id) FROM account_practice up "
            "JOIN provider_practice pp ON pp.practice_id = up.practice_id "
            "WHERE pp.provider_id = :p"
        ),
        {"p": scenario.PROVIDER},
    ).scalar_one()
    linked_account = connection.execute(
        sa.text("SELECT account_id FROM account_linkage WHERE id = :l"),
        {"l": scenario.LINKAGE},
    ).scalar_one()
    return {
        "bypass": 70,
        "admin": 70,
        "provider": provider_account,
        "big_provider": 70,
        "account": scenario.ACCOUNT,
        "linked": linked_account,
        "account_linked": linked_account,
    }


def _count_subplans(plan: typing.Any) -> int:
    if isinstance(plan, dict):
        return int("Subplan Name" in plan) + sum(
            _count_subplans(v) for v in plan.values()
        )
    if isinstance(plan, list):
        return sum(_count_subplans(v) for v in plan)
    return 0


def measure(
    engine: sa.Engine,
    session: str,
    sql: str,
    target: int,
    write: bool,
    repeats: int,
) -> Result:
    planning, execution, subplans = [], [], 0
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            scenario.set_session(connection, scenario.sessions()[session])
            for _ in range(repeats):
                savepoint = connection.begin_nested() if write else None
                (output,) = connection.execute(
                    sa.text(
                        "EXPLAIN (ANALYZE, SUMMARY, TIMING OFF, FORMAT JSON) " + sql
                    ),
                    {"target": target},
                ).one()
                if savepoint is not None:
                    savepoint.rollback()
                (plan,) = output if isinstance(output, list) else json.loads(output)
                planning.append(plan["Planning Time"])
                execution.append(plan["Execution Time"])
                subplans = _count_subplans(plan["Plan"])
        finally:
            transaction.rollback()
    # The first run fills the caches of a new connection.
    return Result(
        statistics.median(planning[1:]), statistics.median(execution[1:]), subplans
    )


def explain(engine: sa.Engine, query: str, session: str, target: int) -> str:
    sql, _write = QUERIES[query]
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            scenario.set_session(connection, scenario.sessions()[session])
            rows = connection.execute(
                sa.text("EXPLAIN (ANALYZE, SUMMARY, COSTS OFF, TIMING OFF) " + sql),
                {"target": target},
            ).scalars()
            return "\n".join(rows)
        finally:
            transaction.rollback()


def _fmt(value: float) -> str:
    return f"{value:.2f}" if value < 100 else f"{value:.0f}"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--url", help="An empty database, as a superuser")
    parser.add_argument(
        "--accounts", type=int, nargs="+", default=[1000, 10000, 100000]
    )
    parser.add_argument("--variants", nargs="+", default=list(scenario.VARIANTS))
    parser.add_argument("--sessions", nargs="+", default=list(SESSIONS))
    parser.add_argument("--queries", nargs="+", default=list(QUERIES))
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument(
        "--jit", action="store_true", help="Leave JIT on (it is turned off)"
    )
    parser.add_argument("--no-check", action="store_true", help="Skip the row checks")
    parser.add_argument(
        "--explain",
        nargs=3,
        metavar=("QUERY", "SESSION", "VARIANT"),
        help="Print one query's plan instead of measuring",
    )
    args = parser.parse_args(argv)
    if not args.no_check:
        # The other variants' rows are compared with baseline's, measured
        # first.
        args.variants = ["baseline"] + [v for v in args.variants if v != "baseline"]

    postgresql = None
    if args.url is None:
        import testing.postgresql

        postgresql = testing.postgresql.Postgresql(
            postgres_args="-h 127.0.0.1 -F -c logging_collector=off"
        )
        url = sa.make_url(postgresql.url()).set(drivername="postgresql+psycopg")
    else:
        url = sa.make_url(args.url)
    # At connection start: the measurements log in as the administrator and
    # SET ROLE, which does not apply the application role's defaults.
    engine = sa.create_engine(
        url, connect_args={} if args.jit else {"options": "-c jit=off"}
    )
    try:
        with engine.begin() as connection:
            server = connection.execute(sa.text("SHOW server_version")).scalar_one()
        print(f"PostgreSQL {server}, JIT {'on' if args.jit else 'off'}\n")
        for accounts in args.accounts:
            run_scale(engine, accounts, args)
    finally:
        engine.dispose()
        if postgresql is not None:
            postgresql.stop()


def run_scale(engine: sa.Engine, accounts: int, args: argparse.Namespace) -> None:
    sizes = scenario.Sizes.for_accounts(accounts)
    started = time.monotonic()
    with engine.begin() as connection:
        connection.execute(sa.text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
        scenario.create_schema(connection, sizes)
        targets = _targets(connection)
    print(
        f"## {accounts:,} accounts ({sizes.practices} practices, "
        f"{sizes.providers:,} providers, {accounts * sizes.notes_per_account:,} notes; "
        f"loaded in {time.monotonic() - started:.0f} s)\n"
    )
    if args.explain:
        query, session, variant = args.explain
        with engine.begin() as connection:
            scenario.apply_variant(connection, variant)
        print(explain(engine, query, session, targets[session]))
        return

    insert_accounts = [1, scenario.ACCOUNT, targets["linked"], targets["provider"], 70]
    expected: dict[str, typing.Any] = {}
    results: dict[str, dict[tuple[str, str], Result]] = {}
    differs: dict[str, bool] = {}
    for variant in args.variants:
        with engine.begin() as connection:
            scenario.apply_variant(connection, variant)
            connection.execute(sa.text("ANALYZE"))
        if not args.no_check:
            with engine.connect() as connection:
                seen = {
                    s: scenario.visibility(
                        connection, scenario.sessions()[s], insert_accounts
                    )
                    for s in scenario.sessions()
                }
            if variant == "baseline":
                expected = seen
            differs[variant] = seen != expected
        results[variant] = {}
        for query in args.queries:
            sql, write = QUERIES[query]
            for session in args.sessions:
                results[variant][(query, session)] = measure(
                    engine, session, sql, targets[session], write, args.repeats
                )
        print(f"measured {variant}", file=sys.stderr)

    variants = args.variants
    header = [
        f"{v} ≠" if differs.get(v) else v for v in variants
    ]  # flagged when rows differ from baseline
    print(
        "Median planning + execution time in ms (subplans in the plan). "
        + (
            "Every variant reads, updates and inserts the same rows as `baseline` "
            "for every session type.\n"
            if not args.no_check and not any(differs.values())
            else "\n"
        )
    )
    print("| query | session | " + " | ".join(header) + " |")
    print("|---|---|" + "---|" * len(variants))
    for query in args.queries:
        for session in args.sessions:
            cells = []
            for v in variants:
                r = results[v][(query, session)]
                cells.append(f"{_fmt(r.planning)} + {_fmt(r.execution)} ({r.subplans})")
            print(f"| {query} | {session} | " + " | ".join(cells) + " |")
    print()
    print("Median over sessions and queries, ms:\n")
    print("| | " + " | ".join(variants) + " |")
    print("|---|" + "---|" * len(variants))
    for label, pick in (
        ("planning", lambda r: r.planning),
        ("execution", lambda r: r.execution),
        ("total", lambda r: r.planning + r.execution),
    ):
        cells = [
            _fmt(statistics.median(pick(r) for r in results[v].values()))
            for v in variants
        ]
        print(f"| {label} | " + " | ".join(cells) + " |")
    print()


if __name__ == "__main__":
    main()
