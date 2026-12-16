"""Load test for ``Policy.from_column`` and ``Policy.delegated_access``:
``Strategy.auto`` against ``Strategy.inline`` on the care platform schema of
``test/path_models.py``.

Patients belong to one practice each, providers work at one
practice each, one provider works at every practice, and every patient has
five notes and a guide, who works at another practice (so the guide's access
does not follow from the practice's).  Both variants declare the same policies; ``inline``
writes every path as the subquery over all of its tables, each read under
its own policies, while ``auto`` leaves out proven tables and reads the rest
through views (see ``rls.paths``).  The tables are created by a superuser
with ``RlsMode.enable``, so the views bypass the policies of the tables they
read, as when migrations run as the tables' owner.

Two more ``auto`` variants declare the notes' access through their patient
instead of spelling out each path: ``auto_via`` with
``delegated_access("patient", via=...)`` for each provider rule of patient,
and ``auto_delegated`` with ``delegated_access("patient")``, whose patient
has an admin policy written with ``from_sqla``, so it is one ``EXISTS``
over patient.  ``auto_delegated_row`` declares the same, with every table's
admin policy written with ``from_row``: the engine knows it depends only on
the session and that note has it too, so the delegation is expanded (its
tables force row level security, which expansion needs).

For each session and query, it reports the median planning and execution
time from ``EXPLAIN (ANALYZE, TIMING OFF)`` (JIT off), and checks that both
variants return the same rows.  Run with::

    python -m loadtest.path_policies [--patients 1000 10000]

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
VARIANTS = ("inline", "auto", "auto_via", "auto_delegated", "auto_delegated_row")
# Options of path_models.build for each variant.
_OPTIONS: dict[str, dict[str, typing.Any]] = {
    "inline": {"strategy": "inline"},
    "auto": {"strategy": "auto"},
    "auto_via": {"strategy": "auto", "notes": "via"},
    "auto_delegated": {"strategy": "auto", "notes": "delegated"},
    # Expanding a delegation needs the related table to force row level
    # security; the superuser that owns the tables and views bypasses it all
    # the same.
    "auto_delegated_row": {
        "strategy": "auto",
        "notes": "delegated",
        "admin_row": True,
        "mode": policy.RlsMode.enable_and_force,
    },
}
RUNS = 7

QUERIES = {
    "read one note": "SELECT * FROM note WHERE id = :note",
    "update one note": (
        "UPDATE note SET patient_id = patient_id WHERE id = :note RETURNING id"
    ),
    "read one patient": "SELECT * FROM patient WHERE id = :patient",
    "count notes": "SELECT count(*) FROM note",
}


def _first_note(patient: int) -> int:
    return (patient - 1) * 5 + 1


def sessions(patients: int) -> dict[str, dict[str, typing.Any]]:
    """Context values and the note and patient each session reads, which it
    can access (patient ``i`` is at practice ``1 + i % practices``, where
    provider ``1 + i % practices`` works, and its guide is provider
    ``1 + (i + 1) % practices``)."""
    practices = max(patients // 100, 1)
    if practices < 3:
        raise ValueError("--patients must be at least 300")
    big_provider = practices + 1
    return {
        # Practice 1: patient `practices`, whose guide is provider 2.
        "provider at one practice": {
            "settings": {"provider_id": 1},
            "note": _first_note(practices),
            "patient": practices,
        },
        "provider at every practice": {
            "settings": {"provider_id": big_provider},
            "note": 1,
            "patient": 1,
        },
        "patient": {"settings": {"patient_id": 2}, "note": 6, "patient": 2},
        # Patient 1 is at practice 2 and its guide is provider 3, who works
        # at practice 3.
        "guide": {"settings": {"provider_id": 3}, "note": 1, "patient": 1},
        "bypass": {"settings": {"bypass_rls": "true"}, "note": 1, "patient": 1},
        # Sets no context value, so it can access nothing: the path policies
        # skip their terms without evaluating them.
        "no context": {"settings": {}, "note": 1, "patient": 1, "denied": True},
    }


def setup(admin_url: sqlalchemy.URL, variant: str, patients: int) -> sqlalchemy.URL:
    name = f"paths_{variant}_{patients}"
    engine = sqlalchemy.create_engine(admin_url, isolation_level="AUTOCOMMIT")
    with engine.connect() as connection:
        connection.execute(sqlalchemy.text(f"DROP DATABASE IF EXISTS {name}"))
        connection.execute(sqlalchemy.text(f"CREATE DATABASE {name}"))
    engine.dispose()
    url = admin_url.set(database=name)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        Base = path_models.build(
            path_models.Options(**{"mode": policy.RlsMode.enable, **_OPTIONS[variant]})
        )
        policy.resolved_policies(Base.metadata)
    practices = max(patients // 100, 1)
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
                INSERT INTO patient (id, guide_id)
                    SELECT i, 1 + (i + 1) % {practices}
                    FROM generate_series(1, {patients}) i;
                INSERT INTO patient_practice
                    SELECT i, 1 + i % {practices} FROM generate_series(1, {patients}) i;
                INSERT INTO note
                    SELECT i, 1 + (i - 1) / 5 FROM generate_series(1, {patients * 5}) i;
                CREATE INDEX ON note (patient_id);
                CREATE INDEX ON patient (guide_id);
                CREATE INDEX ON patient_practice (practice_id);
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
    parser.add_argument("--patients", type=int, nargs="+", default=[1000, 10000])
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
        for patients in args.patients:
            urls = {v: setup(admin_url, v, patients) for v in VARIANTS}
            print(f"\n## {patients} patients (planning + execution ms)\n")
            print(f"| session | query | {' | '.join(VARIANTS)} |")
            print("|---|---|" + "---|" * len(VARIANTS))
            for label, session in sessions(patients).items():
                params = {"note": session["note"], "patient": session["patient"]}
                for query_name, query in QUERIES.items():
                    cells = []
                    results = []
                    for variant in VARIANTS:
                        plan, run, rows = measure(
                            urls[variant], session["settings"], query, params
                        )
                        cells.append(f"{plan:.2f} + {run:.2f}")
                        results.append(rows)
                    denied = session.get("denied", False)
                    if query_name != "count notes" and bool(results[0]) == denied:
                        raise AssertionError(
                            f"{label} {'can' if denied else 'cannot'} {query_name}"
                        )
                    if any(result != results[0] for result in results):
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
