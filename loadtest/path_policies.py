"""Load test for ``Policy.from_path``: ``Strategy.auto`` against
``Strategy.inline`` on the care platform schema of ``test/path_models.py``.

Accounts (patients) belong to one practice each, providers work at one
practice each, one provider works at every practice, and every account has
five notes and a guide, who works at another practice (so the guide's access
does not follow from the practice's).  Both variants declare the same policies; ``inline``
writes every path as the subquery over all of its tables, each read under
its own policies, while ``auto`` leaves out proven tables and reads the rest
through views (see ``rls.paths``).  The tables are created by a superuser
with ``RlsMode.enable``, so the views bypass the policies of the tables they
read, as when migrations run as the tables' owner.

For each session and query, it reports the median planning and execution
time from ``EXPLAIN (ANALYZE, TIMING OFF)`` (JIT off), and checks that both
variants return the same rows.  Run with::

    python -m loadtest.path_policies [--accounts 1000 10000]

It starts a throwaway Postgres with ``testing.postgresql`` unless ``--url``
is given (the server must let the user create databases and roles).
"""

import argparse
import json
import statistics
import sys
import typing
import warnings

import sqlalchemy

from rls import create_policies
from rls import paths
from rls import policy
from test import path_models

ROLE = "loadtest_paths"
VARIANTS = ("inline", "auto")
RUNS = 7

QUERIES = {
    "read one note": "SELECT * FROM note WHERE id = :note",
    "update one note": (
        "UPDATE note SET account_id = account_id WHERE id = :note RETURNING id"
    ),
    "read one account": "SELECT * FROM account WHERE id = :account",
    "count notes": "SELECT count(*) FROM note",
}


def _first_note(account: int) -> int:
    return (account - 1) * 5 + 1


def sessions(accounts: int) -> dict[str, dict[str, typing.Any]]:
    """Context values and the note and account each session reads, which it
    can access (account ``i`` is at practice ``1 + i % practices``, where
    provider ``1 + i % practices`` works, and its guide is provider
    ``1 + (i + 1) % practices``)."""
    practices = max(accounts // 100, 1)
    if practices < 3:
        raise ValueError("--accounts must be at least 300")
    big_provider = practices + 1
    return {
        # Practice 1: account `practices`, whose guide is provider 2.
        "provider at one practice": {
            "settings": {"provider_id": 1},
            "note": _first_note(practices),
            "account": practices,
        },
        "provider at every practice": {
            "settings": {"provider_id": big_provider},
            "note": 1,
            "account": 1,
        },
        "patient": {"settings": {"account_id": 2}, "note": 6, "account": 2},
        # Account 1 is at practice 2 and its guide is provider 3, who works
        # at practice 3.
        "guide": {"settings": {"provider_id": 3}, "note": 1, "account": 1},
        "bypass": {"settings": {"bypass_rls": "true"}, "note": 1, "account": 1},
    }


def setup(admin_url: sqlalchemy.URL, variant: str, accounts: int) -> sqlalchemy.URL:
    name = f"paths_{variant}_{accounts}"
    engine = sqlalchemy.create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with engine.connect() as connection:
        connection.execute(sqlalchemy.text(f"DROP DATABASE IF EXISTS {name}"))
        connection.execute(sqlalchemy.text(f"CREATE DATABASE {name}"))
    engine.dispose()
    url = admin_url.set(database=name)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        Base = path_models.build(
            path_models.Options(strategy=variant, mode=policy.RlsMode.enable)
        )
        policy.resolved_policies(Base.metadata)
    practices = max(accounts // 100, 1)
    big_provider = practices + 1
    engine = sqlalchemy.create_engine(url)
    with engine.begin() as connection:
        Base.metadata.create_all(connection)
        create_policies.create_policies_no_commit(Base, connection)
        connection.execute(
            sqlalchemy.text(
                f"""
                INSERT INTO practice SELECT generate_series(1, {practices});
                -- Provider i works at practice i; one works at every practice.
                INSERT INTO provider SELECT generate_series(1, {big_provider});
                INSERT INTO provider_practice
                    SELECT i, i FROM generate_series(1, {practices}) i;
                INSERT INTO provider_practice
                    SELECT {big_provider}, i FROM generate_series(1, {practices}) i;
                INSERT INTO account (id, guide_id)
                    SELECT i, 1 + (i + 1) % {practices}
                    FROM generate_series(1, {accounts}) i;
                INSERT INTO user_practice
                    SELECT i, 1 + i % {practices} FROM generate_series(1, {accounts}) i;
                INSERT INTO note
                    SELECT i, 1 + (i - 1) / 5 FROM generate_series(1, {accounts * 5}) i;
                CREATE INDEX ON note (account_id);
                CREATE INDEX ON account (guide_id);
                CREATE INDEX ON user_practice (practice_id);
                CREATE INDEX ON provider_practice (practice_id);
                GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES
                    IN SCHEMA public TO {ROLE};
                ANALYZE;
                """
            )
        )
    engine.dispose()
    return url.set(username=ROLE, password=ROLE)


def measure(
    url: sqlalchemy.URL, settings: dict[str, typing.Any], query: str, params: dict
) -> tuple[float, float, typing.Any]:
    """Median planning and execution ms, and the rows the query returns."""
    engine = sqlalchemy.create_engine(url)
    planning, execution = [], []
    with engine.connect() as connection:
        for _ in range(RUNS):
            with connection.begin() as transaction:
                connection.execute(sqlalchemy.text("SET LOCAL jit = off"))
                for key, value in settings.items():
                    connection.execute(
                        sqlalchemy.text("SELECT set_config(:key, :value, true)"),
                        {"key": f"rls.{key}", "value": str(value)},
                    )
                [plan] = connection.execute(
                    sqlalchemy.text(
                        "EXPLAIN (ANALYZE, TIMING OFF, SUMMARY, FORMAT JSON) " + query
                    ),
                    params,
                ).scalar_one()
                planning.append(plan["Planning Time"])
                execution.append(plan["Execution Time"])
                rows = connection.execute(sqlalchemy.text(query), params).all()
                transaction.rollback()
    engine.dispose()
    return statistics.median(planning), statistics.median(execution), sorted(rows)


def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--accounts", type=int, nargs="+", default=[1000, 10000])
    parser.add_argument("--url", help="A Postgres URL; a throwaway one by default")
    args = parser.parse_args(argv)

    server = None
    if args.url is None:
        import testing.postgresql

        server = testing.postgresql.Postgresql(
            postgres_args="-h 127.0.0.1 -F -c logging_collector=off"
        )
        args.url = server.url()
    admin_url = sqlalchemy.make_url(args.url).set(drivername="postgresql+psycopg")
    try:
        engine = sqlalchemy.create_engine(admin_url, isolation_level="AUTOCOMMIT")
        with engine.connect() as connection:
            # Kept between runs: the databases of a previous run use it.
            exists = connection.execute(
                sqlalchemy.text("SELECT 1 FROM pg_roles WHERE rolname = :role"),
                {"role": ROLE},
            ).first()
            verb = "ALTER" if exists else "CREATE"
            connection.execute(
                sqlalchemy.text(f"{verb} ROLE {ROLE} LOGIN PASSWORD '{ROLE}'")
            )
        engine.dispose()
        print(json.dumps({"server": str(admin_url.set(password=None))}))
        for accounts in args.accounts:
            urls = {v: setup(admin_url, v, accounts) for v in VARIANTS}
            print(f"\n## {accounts} accounts (planning + execution ms)\n")
            print("| session | query | inline | auto |")
            print("|---|---|---|---|")
            for label, session in sessions(accounts).items():
                params = {"note": session["note"], "account": session["account"]}
                for query_name, query in QUERIES.items():
                    cells = []
                    results = []
                    for variant in VARIANTS:
                        plan, run, rows = measure(
                            urls[variant], session["settings"], query, params
                        )
                        cells.append(f"{plan:.2f} + {run:.2f}")
                        results.append(rows)
                    if query_name != "count notes" and not results[0]:
                        raise AssertionError(f"{label} cannot {query_name}")
                    if results[0] != results[1]:
                        raise AssertionError(
                            f"{label}, {query_name}: the variants return "
                            f"different rows: {results}"
                        )
                    print(f"| {label} | {query_name} | {' | '.join(cells)} |")
    finally:
        if server is not None:
            server.stop()


if __name__ == "__main__":
    main(sys.argv[1:])
