"""Path policies against a database: ``Strategy.auto`` must let every session
read, update and insert exactly the rows ``Strategy.inline`` (the subquery
over every table of the path, each under its own policies) does."""

import faulthandler
import itertools
import sys
import typing
import unittest
import warnings

import sqlalchemy
import testing.postgresql
from alembic import autogenerate
from alembic import migration
from alembic import operations as alembic_operations
from alembic.operations import ops as alembic_ops_module
from sqlalchemy import exc
from sqlalchemy import orm
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql import func as sql_func

from rls import alembic_ops
from rls import create_policies
from rls import paths
from rls import policy
from rls import register
from rls import session
from test import path_models
from test import test_conditions
from test import test_paths

_APP = "path_app"
_MIGRATOR = "path_migrator"
_INSERT_PATIENTS = (*range(1, 8), None, 99)

# Waits fail instead of hanging the suite: a lock wait raises an error that
# names the statement, and a stuck test dumps every thread's stack. JIT is
# off: the tables are never analyzed, so the planner's default estimates put
# the inline policies' plans far above jit_above_cost, and compiling them
# (which statement_timeout cannot interrupt) takes minutes per statement
# where Postgres is built with LLVM.
_CONNECT_ARGS = {"options": "-c lock_timeout=30s -c statement_timeout=120s -c jit=off"}
_MODULE_TIMEOUT = 900

_postgresql: testing.postgresql.Postgresql
_admin_url: sqlalchemy.URL
_database_names = itertools.count()


def setUpModule() -> None:
    global _postgresql, _admin_url
    faulthandler.dump_traceback_later(_MODULE_TIMEOUT, exit=True, file=sys.stderr)
    _postgresql = testing.postgresql.Postgresql(
        postgres_args="-h 127.0.0.1 -F -c logging_collector=off"
    )
    _admin_url = sqlalchemy.make_url(_postgresql.url()).set(
        drivername="postgresql+psycopg"
    )
    engine = sqlalchemy.create_engine(_admin_url)
    with engine.begin() as connection:
        connection.execute(
            sqlalchemy.text(
                f"CREATE ROLE {_APP} LOGIN PASSWORD '{_APP}';"
                f"CREATE ROLE {_MIGRATOR} NOSUPERUSER"
            )
        )
    engine.dispose()


def tearDownModule() -> None:
    faulthandler.cancel_dump_traceback_later()
    _postgresql.stop()


def _new_database() -> tuple[sqlalchemy.Engine, sqlalchemy.Engine]:
    """A new empty database: its superuser and application engines."""
    name = f"paths_{next(_database_names)}"
    engine = sqlalchemy.create_engine(_admin_url, isolation_level="AUTOCOMMIT")
    with engine.connect() as connection:
        connection.execute(sqlalchemy.text(f"CREATE DATABASE {name}"))
    engine.dispose()
    admin = sqlalchemy.create_engine(
        _admin_url.set(database=name), connect_args=_CONNECT_ARGS
    )
    app = sqlalchemy.create_engine(
        _admin_url.set(database=name, username=_APP, password=_APP),
        connect_args=_CONNECT_ARGS,
    )
    with admin.begin() as connection:
        connection.execute(
            sqlalchemy.text(f"GRANT USAGE, CREATE ON SCHEMA public TO {_MIGRATOR}")
        )
    return admin, app


def _load(admin: sqlalchemy.Engine, Base: typing.Any) -> None:
    with admin.begin() as connection:
        for table in path_models.TABLES:
            for row in path_models.ROWS[table]:
                connection.execute(Base.metadata.tables[table].insert(), row)
        connection.execute(
            sqlalchemy.text(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA "
                f"public TO {_APP}"
            )
        )


def _setup(
    options: path_models.Options, owner: str | None = None
) -> tuple[typing.Any, sqlalchemy.Engine, sqlalchemy.Engine]:
    """A database with the schema and policies of ``options``, created by
    ``owner`` (the superuser if None), and the rows of ``ROWS``."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", paths.PathPolicyWarning)
        Base = path_models.build(options)
        policy.resolved_policies(Base.metadata)
    admin, app = _new_database()
    with admin.begin() as connection:
        if owner is not None:
            connection.execute(sqlalchemy.text(f"SET LOCAL ROLE {owner}"))
        Base.metadata.create_all(connection)
        create_policies.create_policies_no_commit(Base, connection)
        # Idempotent.
        create_policies.create_policies_no_commit(Base, connection)
        if options.external_practice_policy:
            connection.execute(sqlalchemy.text(path_models.external_policy_sql()))
    _load(admin, Base)
    return Base, admin, app


def _keys(table: sqlalchemy.Table) -> list[sqlalchemy.Column]:
    return list(table.primary_key.columns)


def _outcome(error: exc.DBAPIError) -> str:
    # A path that leaves a table out relies on the foreign key to it, so a
    # row referencing a missing one fails the foreign key instead of the
    # policy: rejected either way.
    message = str(error.orig)
    if "row-level security" in message or "foreign key" in message:
        return "rejected"
    raise error


def _observe(Base: typing.Any, app: sqlalchemy.Engine) -> dict[str, typing.Any]:
    """What each session can read, update and insert."""
    observed: dict[str, typing.Any] = {}
    for label, context, bypass in path_models.SESSIONS:
        with session.RlsSession(context=context, bind=app) as sess:
            if bypass:
                with sess.bypass_rls() as bypassed:
                    observed[label] = _observe_session(Base, bypassed)
            else:
                observed[label] = _observe_session(Base, sess)
    return observed


def _observe_session(Base: typing.Any, sess: session.RlsSession) -> dict[str, list]:
    seen: dict[str, list] = {}
    for name in path_models.TABLES:
        table = Base.metadata.tables[name]
        keys = _keys(table)
        seen[f"{name} read"] = sorted(sess.execute(sqlalchemy.select(*keys)).all())
        try:
            updated: typing.Any = sorted(
                sess.execute(
                    sqlalchemy.update(table).values({keys[0]: keys[0]}).returning(*keys)
                ).all()
            )
        except exc.DBAPIError as error:
            # A row the session may update but not write back as it is.
            updated = _outcome(error)
        seen[f"{name} update"] = updated
        sess.rollback()
    note = Base.metadata.tables["note"]
    inserts = []
    for i, patient_id in enumerate(_INSERT_PATIENTS):
        try:
            with sess.begin_nested():
                sess.execute(note.insert().values(id=100 + i, patient_id=patient_id))
            inserts.append((patient_id, "ok"))
        except exc.DBAPIError as error:
            inserts.append((patient_id, _outcome(error)))
    seen["note insert"] = inserts
    sess.rollback()
    return seen


def _views(admin: sqlalchemy.Engine) -> list[str]:
    with admin.connect() as connection:
        return list(
            connection.execute(
                sqlalchemy.text(
                    "SELECT viewname FROM pg_views WHERE viewname LIKE 'rls_path_%' "
                    "ORDER BY viewname"
                )
            ).scalars()
        )


class _Equivalence(unittest.TestCase):
    """Compares ``auto`` with ``inline`` for one set of options."""

    options: typing.ClassVar[path_models.Options]
    owner: typing.ClassVar[str | None] = None
    expected_views: typing.ClassVar[int]
    auto: dict[str, typing.Any]
    inline: dict[str, typing.Any]
    admin: sqlalchemy.Engine

    @classmethod
    def setUpClass(cls) -> None:
        if cls is _Equivalence:
            raise unittest.SkipTest("base class")
        engines = []
        observed = {}
        for strategy in ("auto", "inline"):
            options = path_models.Options(
                **{**cls.options.__dict__, "strategy": strategy}
            )
            Base, admin, app = _setup(options, cls.owner)
            engines += [admin, app]
            observed[strategy] = _observe(Base, app)
            if strategy == "auto":
                cls.admin = admin
        cls.auto, cls.inline = observed["auto"], observed["inline"]
        for engine in engines:
            cls.addClassCleanup(engine.dispose)

    def test_auto_grants_what_inline_grants(self) -> None:
        self.maxDiff = None
        for label, _, _ in path_models.SESSIONS:
            with self.subTest(session=label):
                self.assertEqual(self.auto[label], self.inline[label])

    def test_views_are_used(self) -> None:
        self.assertEqual(len(_views(self.admin)), self.expected_views)


class PlainEquivalenceTests(_Equivalence):
    options = path_models.Options()
    expected_views = 3

    def test_expected_rows(self) -> None:
        """Not just equal: what the policies mean."""
        notes = self.auto["provider 1"]["note read"]
        # Practices 1 and 2: patients 1, 2, 3 and 5; and the guide of 5.
        self.assertEqual(notes, [(1,), (2,), (3,), (4,), (6,)])
        self.assertEqual(self.auto["provider 3"]["note read"], [(1,), (2,), (3,), (5,)])
        self.assertEqual(self.auto["patient 1"]["note read"], [(1,), (2,)])
        self.assertEqual(self.auto["unset"]["note read"], [])
        self.assertEqual(len(self.auto["bypass"]["note read"]), 9)
        self.assertEqual(len(self.auto["admin"]["note read"]), 9)
        inserts = dict(self.auto["patient 1"]["note insert"])
        self.assertEqual(inserts[1], "ok")
        self.assertEqual(inserts[2], "rejected")
        self.assertEqual(inserts[99], "rejected")


class RestrictedAccountEquivalenceTests(_Equivalence):
    """A restrictive policy on patient keeps it in the paths that read it."""

    options = path_models.Options(restrict_accounts=True)
    # Patient's and patient_practice's own paths still use views.
    expected_views = 2

    def test_archived_accounts_stay_hidden(self) -> None:
        # Patient 5 is archived: provider 1 no longer sees note 6.
        self.assertEqual(self.auto["provider 1"]["note read"], [(1,), (2,), (3,), (4,)])


class ExternalPolicyEquivalenceTests(_Equivalence):
    """An external restrictive policy hides practice 2, so practice is read
    under its policies."""

    options = path_models.Options(external_practice_policy=True)
    expected_views = 2

    def test_hidden_practice_stays_hidden(self) -> None:
        # Patient 3 is at practice 2.
        self.assertEqual(self.auto["provider 1"]["note read"], [(1,), (2,), (3,), (6,)])


class OwnerSubjectToRlsEquivalenceTests(_Equivalence):
    """The views are owned by a role subject to the policies of the tables
    they read (RLS is forced): they apply those policies, and still grant
    the same rows."""

    options = path_models.Options()
    owner = _MIGRATOR
    expected_views = 3


class OwnerBypassingRlsEquivalenceTests(_Equivalence):
    """The views are owned by the tables' owner, who bypasses their
    policies (RLS is not forced), as when migrations run as the owner."""

    options = path_models.Options(mode=policy.RlsMode.enable)
    owner = _MIGRATOR
    expected_views = 3


class OneStepEquivalenceTests(_Equivalence):
    """A restrictive from_sqla policy hides practice 2, and no table has an
    admin policy: practice is not proven, but seeing a practice means
    exactly that its providers path holds, so paths through it stop there."""

    options = path_models.Options(admin=False, restrict_practices=True)
    expected_views = 2

    def test_hidden_practice_stays_hidden(self) -> None:
        self.assertEqual(self.auto["provider 1"]["note read"], [(1,), (2,), (3,), (6,)])


class DelegatedEquivalenceTests(_Equivalence):
    """Notes delegate to their patient.  Patient's admin policy is not a
    path, so the delegation is one EXISTS over patient."""

    options = path_models.Options(notes="delegated")
    expected_views = 2

    def test_expected_rows(self) -> None:
        # What the three from_column paths of the default notes grant.
        self.assertEqual(
            self.auto["provider 1"]["note read"], [(1,), (2,), (3,), (4,), (6,)]
        )
        self.assertEqual(self.auto["patient 1"]["note read"], [(1,), (2,)])
        self.assertEqual(len(self.auto["admin"]["note read"]), 9)


class ExpandedDelegationEquivalenceTests(_Equivalence):
    """Without admin policies, every permissive policy of patient is a
    path, so the delegation is expanded into one path per policy."""

    options = path_models.Options(notes="delegated", admin=False)
    expected_views = 3


class RestrictedDelegationEquivalenceTests(_Equivalence):
    """The expanded paths would read patient under its restrictive policy,
    so the delegation stays one EXISTS over patient."""

    options = path_models.Options(
        notes="delegated", admin=False, restrict_accounts=True
    )
    expected_views = 2

    def test_archived_accounts_stay_hidden(self) -> None:
        self.assertEqual(self.auto["provider 1"]["note read"], [(1,), (2,), (3,), (4,)])


class ViaEquivalenceTests(_Equivalence):
    """Notes delegate to each of patient's provider rules with via=."""

    options = path_models.Options(notes="via")
    expected_views = 3

    def test_expected_rows(self) -> None:
        self.assertEqual(
            self.auto["provider 1"]["note read"], [(1,), (2,), (3,), (4,), (6,)]
        )
        self.assertEqual(self.auto["provider 3"]["note read"], [(1,), (2,), (3,), (5,)])
        self.assertEqual(self.auto["patient 1"]["note read"], [(1,), (2,)])


class RestrictedViaEquivalenceTests(_Equivalence):
    options = path_models.Options(notes="via", restrict_accounts=True)
    expected_views = 2


class RowAdminOneStepEquivalenceTests(_Equivalence):
    """As OneStepEquivalenceTests, with an admin policy on every table
    written with from_row: it is the note's too, for every command, so it
    no longer keeps practice from granting exactly the rest of the path."""

    options = path_models.Options(admin_row=True, restrict_practices=True)
    expected_views = 2

    def test_hidden_practice_stays_hidden(self) -> None:
        self.assertEqual(self.auto["provider 1"]["note read"], [(1,), (2,), (3,), (6,)])
        self.assertEqual(len(self.auto["admin"]["note update"]), 9)


class RowAdminDelegationEquivalenceTests(_Equivalence):
    """With admin policies written with from_row, the delegation to patient
    is expanded, the admin policy left out since notes have it too."""

    options = path_models.Options(notes="delegated", admin_row=True)
    expected_views = 3


class ConditionsEquivalenceTests(_Equivalence):
    """Paths with Step and from_row conditions: on the membership, on the
    practice, on the session, on the note itself, and on the last row."""

    options = path_models.Options(notes="conditions")
    expected_views = 7

    def test_expected_rows(self) -> None:
        # Provider 1 leads practice 1 (patients 1, 2 and 5): notes 1, 2, 3
        # and 6, and is at approved practice 2 (patient 3: note 4).  The
        # notes shared with provider 1 by delegation: 2 and 6.
        self.assertEqual(
            self.auto["provider 1"]["note read"], [(1,), (2,), (3,), (4,), (6,)]
        )
        # Provider 3 leads practice 3, which is not approved: patient 4's
        # note 5; and guides patients 1 and 2: their shared note 2.
        self.assertEqual(self.auto["provider 3"]["note read"], [(2,), (5,)])
        # Provider 2 is an assistant at practice 2: patient 3's note 4.
        self.assertEqual(self.auto["provider 2"]["note read"], [(4,)])
        # Patient 5 is archived, but owns note 6.
        self.assertEqual(self.auto["patient 5"]["note read"], [(6,)])


class ConditionsRestrictedEquivalenceTests(_Equivalence):
    """The conditions with a restrictive policy on practice and from_row
    admin policies: paths through practice stop there when the conditions
    after it allow, and stay inline otherwise."""

    options = path_models.Options(
        notes="conditions", admin_row=True, restrict_practices=True
    )
    expected_views = 3


class ConditionsRestrictedAccountsEquivalenceTests(_Equivalence):
    """A restrictive policy on patient keeps it in the paths that read it,
    conditions included."""

    options = path_models.Options(notes="conditions", restrict_accounts=True)
    expected_views = 2


class WithCheckEquivalenceTests(_Equivalence):
    """Policies that check the rows they write with other paths than the
    ones they read with."""

    options = path_models.Options(notes="with_check")
    expected_views = 4

    def test_expected_rows(self) -> None:
        # Provider 3 leads practice 3, which is not approved: it can read
        # patient 4's note 5 but not write it back, so the update fails.
        self.assertEqual(self.auto["provider 3"]["note read"], [(1,), (2,), (3,), (5,)])
        self.assertEqual(self.auto["provider 3"]["note update"], "rejected")
        # Provider 2 is at approved practice 2 only.
        self.assertEqual(self.auto["provider 2"]["note update"], [(4,)])


class AdminCheckEquivalenceTests(_Equivalence):
    """Admin policies whose check holds for no row: shared for what the
    tables read, not for what they write."""

    options = path_models.Options(notes="with_check", admin_row=True, admin_check=True)
    expected_views = 4

    def test_admins_write_nothing(self) -> None:
        self.assertEqual(len(self.auto["admin"]["note read"]), 9)
        self.assertEqual(self.auto["admin"]["note update"], "rejected")


class AdminCheckDelegationEquivalenceTests(_Equivalence):
    """The delegation to patient also checks the rows written, so notes'
    admin policy, which lets admins write no row, is not shared with it."""

    options = path_models.Options(notes="delegated", admin_row=True, admin_check=True)
    expected_views = 4


class WithCheckTests(unittest.TestCase):
    """Updates that move a row are checked with ``with_check``, not with the
    path the row was read with."""

    # (session, note, new values, outcome): notes 1 and 2 are patient 1's
    # (practice 1), note 5 is patient 4's (practice 3, not approved), and
    # patient 3 is at practice 2.  Note 2 is shared.
    CASES: typing.ClassVar[list[tuple[str, int, dict[str, typing.Any], str]]] = [
        # Provider 1 is at approved practices 1 and 2: both checks hold.
        ("provider 1", 1, {"patient_id": 3}, "ok"),
        # Patient 4's practice is not one of provider 1's.
        ("provider 1", 1, {"patient_id": 4}, "rejected"),
        # Provider 3 can update note 5 (the UPDATE policy's USING), but
        # practice 3 is not approved (its second check).
        ("provider 3", 5, {"kind": "private"}, "rejected"),
        # Provider 3 guides patient 1 (an ALL policy): it may leave note 2
        # shared, but not make it private.
        ("provider 3", 2, {"kind": "shared"}, "ok"),
        ("provider 3", 2, {"kind": "private"}, "rejected"),
        # A note the session cannot update is not updated.
        ("provider 2", 1, {"kind": "shared"}, "no row"),
    ]

    def test_updates(self) -> None:
        contexts = {label: context for label, context, _ in path_models.SESSIONS}
        for strategy in ("auto", "inline"):
            Base, admin, app = _setup(
                path_models.Options(notes="with_check", strategy=strategy)
            )
            self.addCleanup(admin.dispose)
            self.addCleanup(app.dispose)
            note = Base.metadata.tables["note"]
            for label, note_id, values, expected in self.CASES:
                with self.subTest(strategy=strategy, session=label, values=values):
                    with session.RlsSession(context=contexts[label], bind=app) as sess:
                        try:
                            count = sess.execute(
                                sqlalchemy.update(note)
                                .where(note.c.id == note_id)
                                .values(values)
                            ).rowcount  # type: ignore[attr-defined]
                            outcome = "ok" if count == 1 else "no row"
                        except exc.DBAPIError as error:
                            outcome = _outcome(error)
                        sess.rollback()
                    self.assertEqual(outcome, expected)


class PatientSideTests(unittest.TestCase):
    """Patients see their practices' providers: the policies read each
    other's tables in a cycle, which only views whose owner bypasses RLS
    make possible."""

    def test_inline_policies_in_a_cycle_raise(self) -> None:
        Base = path_models.build(
            path_models.Options(patient_side=True, strategy="inline")
        )
        with self.assertRaisesRegex(ValueError, "cycle"):
            policy.resolved_policies(Base.metadata)

    def test_views_break_the_cycle(self) -> None:
        options = path_models.Options(patient_side=True, mode=policy.RlsMode.enable)
        Base, admin, app = _setup(options, _MIGRATOR)
        self.addCleanup(admin.dispose)
        self.addCleanup(app.dispose)
        observed = _observe(Base, app)
        # Patient 3 is at practice 2, where providers 1 and 2 work.
        self.assertEqual(observed["patient 3"]["provider read"], [(1,), (2,)])
        self.assertEqual(observed["patient 3"]["practice read"], [(2,)])
        self.assertEqual(
            observed["patient 3"]["provider_practice read"], [(1, 2), (2, 2)]
        )
        self.assertEqual(observed["patient 6"]["provider read"], [])
        # Providers see what they see without the patient side.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", paths.PathPolicyWarning)
            reference_base, _, reference_app = _setup(
                path_models.Options(strategy="inline")
            )
        self.addCleanup(reference_app.dispose)
        reference = _observe(reference_base, reference_app)
        for label, _, _ in path_models.SESSIONS:
            if label.startswith("provider") and "patient" not in label:
                for table in ("note", "patient", "patient_practice"):
                    self.assertEqual(
                        observed[label][f"{table} read"],
                        reference[label][f"{table} read"],
                    )

    def test_views_subject_to_rls_raise(self) -> None:
        """If the views' owner is subject to RLS, Postgres finds the cycle
        when the tables are queried: an error, not a leak."""
        Base, admin, app = _setup(path_models.Options(patient_side=True), _MIGRATOR)
        self.addCleanup(admin.dispose)
        self.addCleanup(app.dispose)
        context = path_models.Context(patient_id=3)
        with (
            session.RlsSession(context=context, bind=app) as sess,
            self.assertRaisesRegex(exc.DBAPIError, "infinite recursion"),
        ):
            sess.execute(sqlalchemy.select(Base.metadata.tables["provider"])).all()


def _peer_reference(
    context: path_models.Context, bypass: bool
) -> dict[str, list[tuple[typing.Any, ...]]]:
    """What the peer paths of ``Options(peers=True)`` mean, computed from
    ``ROWS``: they cannot be compared with ``inline``, which would read
    provider_practice from its own policy."""
    providers = [row["id"] for row in path_models.ROWS["provider"]]
    memberships = [
        (row["provider_id"], row["practice_id"])
        for row in path_models.ROWS["provider_practice"]
    ]
    if bypass:
        return {
            "provider read": [(p,) for p in providers],
            "provider update": [(p,) for p in providers],
            "provider_practice read": sorted(memberships),
            "provider_practice update": sorted(memberships),
        }
    me = context.provider_id
    practices = {practice for provider, practice in memberships if provider == me}
    own = [(p,) for p in providers if p == me]
    colleagues = sorted(
        {(p,) for p, practice in memberships if practice in practices} | set(own)
    )
    visible = sorted(
        (p, practice) for p, practice in memberships if p == me or practice in practices
    )
    if context.provider_type == "admin":
        # The admin policies are SELECT policies.
        return {
            "provider read": [(p,) for p in providers],
            "provider update": own,
            "provider_practice read": sorted(memberships),
            "provider_practice update": visible,
        }
    return {
        "provider read": colleagues,
        "provider update": own,
        "provider_practice read": visible,
        "provider_practice update": visible,
    }


class PeerPathTests(unittest.TestCase):
    """Providers see the providers and memberships of their practices:
    paths that read provider_practice twice, or from its own policy, read
    it through views."""

    Base: typing.ClassVar[typing.Any]
    observed: typing.ClassVar[dict[str, typing.Any]]
    reference: typing.ClassVar[dict[str, typing.Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.Base, admin, app = _setup(path_models.Options(peers=True))
        cls.addClassCleanup(admin.dispose)
        cls.addClassCleanup(app.dispose)
        cls.observed = _observe(cls.Base, app)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", paths.PathPolicyWarning)
            reference_base, reference_admin, reference_app = _setup(
                path_models.Options(strategy="inline")
            )
        cls.addClassCleanup(reference_admin.dispose)
        cls.addClassCleanup(reference_app.dispose)
        cls.reference = _observe(reference_base, reference_app)

    def test_peer_paths_grant_what_they_mean(self) -> None:
        self.maxDiff = None
        for label, context, bypass in path_models.SESSIONS:
            with self.subTest(session=label):
                expected = _peer_reference(context, bypass)
                for key, rows in expected.items():
                    self.assertEqual(self.observed[label][key], rows, key)

    def test_expected_rows(self) -> None:
        # Provider 1 works at practices 1 and 2, with provider 2 at 2.
        self.assertEqual(self.observed["provider 1"]["provider read"], [(1,), (2,)])
        self.assertEqual(
            self.observed["provider 2"]["provider_practice read"], [(1, 2), (2, 2)]
        )
        self.assertEqual(self.observed["provider 4"]["provider read"], [(4,)])
        self.assertEqual(self.observed["provider 4"]["provider_practice read"], [])

    def test_other_tables_are_unchanged(self) -> None:
        """The other tables grant what the inline policies grant without
        the peer paths."""
        for label, _, _ in path_models.SESSIONS:
            for table in path_models.TABLES:
                if table in ("provider", "provider_practice"):
                    continue
                for action in ("read", "update"):
                    key = f"{table} {action}"
                    with self.subTest(session=label, key=key):
                        self.assertEqual(
                            self.observed[label][key], self.reference[label][key]
                        )
            self.assertEqual(
                self.observed[label]["note insert"],
                self.reference[label]["note insert"],
            )

    def test_inline_raises(self) -> None:
        Base = path_models.build(path_models.Options(peers=True, strategy="inline"))
        with self.assertRaisesRegex(ValueError, "the policy's own table"):
            policy.resolved_policies(Base.metadata)


class SameNameTests(unittest.TestCase):
    """A table that a policy's subquery reads, named like the policy's
    table in another schema, is not taken for the row being checked.

    Policies refer to that row as ``<table>.<column>``, which Postgres
    resolves to the innermost table of that name, so each case below
    granted every row (or none) before such tables were aliased."""

    _OWNER = path_models.PROVIDER

    def _visible(self, Base: typing.Any, rows: list[str], query: str) -> list[int]:
        """The rows ``query`` returns to a session whose provider_id is 7."""
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", paths.PathPolicyWarning)
            policy.resolved_policies(Base.metadata)
        admin, app = _new_database()
        self.addCleanup(admin.dispose)
        self.addCleanup(app.dispose)
        with admin.begin() as connection:
            for schema in ("archive", "catalog"):
                connection.execute(
                    sqlalchemy.text(
                        f"CREATE SCHEMA {schema}; GRANT USAGE ON SCHEMA {schema} "
                        f"TO {_APP}"
                    )
                )
            Base.metadata.create_all(connection)
            create_policies.create_policies_no_commit(Base, connection)
            for statement in rows:
                connection.execute(sqlalchemy.text(statement))
            connection.execute(
                sqlalchemy.text(
                    "GRANT SELECT ON ALL TABLES IN SCHEMA public, archive, catalog "
                    f"TO {_APP}"
                )
            )
        context = path_models.Context(provider_id=7)
        with session.RlsSession(context=context, bind=app) as sess:
            return list(sess.execute(sqlalchemy.text(query)).scalars())

    def test_path(self) -> None:
        for strategy in ("auto", "inline"):
            with self.subTest(strategy=strategy):

                class Base(orm.DeclarativeBase):
                    pass

                register.base_wrapper(Base, context_model=path_models.Context)

                class Patient(Base):
                    __tablename__ = "patient"
                    id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                    archived = orm.relationship("ArchivedNote", viewonly=True)
                    # Not a path: patient is read under its policies.
                    __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                        policy.Policy.from_sqla(
                            expr=sqlalchemy.true,
                            condition_args=[],
                            cmd=policy.Command.select,
                        )
                    ]

                class ArchivedNote(Base):
                    __tablename__ = "note"
                    __table_args__ = ({"schema": "archive"},)
                    id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                    patient_id = sqlalchemy.Column(
                        sqlalchemy.Integer, sqlalchemy.ForeignKey("patient.id")
                    )
                    owner = sqlalchemy.Column(sqlalchemy.Integer)
                    __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                        policy.Policy.from_column("owner", condition_arg=self._OWNER)
                    ]

                class Note(Base):
                    __tablename__ = "note"
                    id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                    patient_id = sqlalchemy.Column(
                        sqlalchemy.Integer, sqlalchemy.ForeignKey("patient.id")
                    )
                    patient = orm.relationship(Patient, viewonly=True)
                    # The notes of patients with an archived note of the owner.
                    __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                        policy.Policy.from_column(
                            "patient",
                            "archived",
                            "owner",
                            condition_arg=self._OWNER,
                            strategy=strategy,
                        )
                    ]

                Base.models = (Patient, ArchivedNote, Note)
                visible = self._visible(
                    Base,
                    [
                        "INSERT INTO patient VALUES (1), (2)",
                        "INSERT INTO archive.note VALUES (1, 2, 7)",
                        "INSERT INTO note VALUES (10, 1), (20, 2)",
                    ],
                    "SELECT id FROM note ORDER BY id",
                )
                self.assertEqual(visible, [20])

    def test_relationship(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base, context_model=path_models.Context)

        class Note(Base):
            __tablename__ = "note"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            archived = orm.relationship("ArchivedNote", viewonly=True)
            # One EXISTS over the relationship: the related table's policy is
            # not a path, so the delegation is not expanded.
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.delegated_access("archived")
            ]

        class ArchivedNote(Base):
            __tablename__ = "note"
            __table_args__ = ({"schema": "archive"},)
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            note_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("note.id")
            )
            owner = sqlalchemy.Column(sqlalchemy.Integer)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_sqla(
                    expr=lambda owner: sqlalchemy.column("owner") == owner,
                    condition_args=[self._OWNER],
                    cmd=policy.Command.all,
                )
            ]

        Base.models = (Note, ArchivedNote)
        visible = self._visible(
            Base,
            [
                "INSERT INTO note VALUES (10), (20)",
                # Its id equals its note_id, which is all the captured
                # reference compared.
                "INSERT INTO archive.note VALUES (20, 20, 7)",
            ],
            "SELECT id FROM note ORDER BY id",
        )
        self.assertEqual(visible, [20])

    def test_link_policies(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base, context_model=path_models.Context)
        links = sqlalchemy.Table(
            "tags",
            Base.metadata,
            sqlalchemy.Column(
                "book_id", sqlalchemy.ForeignKey("books.id"), primary_key=True
            ),
            sqlalchemy.Column(
                "tag_id", sqlalchemy.ForeignKey("catalog.tags.id"), primary_key=True
            ),
        )

        class Book(Base):
            __tablename__ = "books"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            tags = orm.relationship("Tag", secondary=links)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.delegated_access("tags", link_policies=True)
            ]

        class Tag(Base):
            __tablename__ = "tags"
            __table_args__ = ({"schema": "catalog"},)
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            # Named like the link's column, which the captured reference
            # then reads.
            tag_id = sqlalchemy.Column(sqlalchemy.Integer)
            owner = sqlalchemy.Column(sqlalchemy.Integer)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("owner", condition_arg=self._OWNER)
            ]

        Base.models = (Book, Tag)
        visible = self._visible(
            Base,
            [
                "INSERT INTO books VALUES (1), (2)",
                "INSERT INTO catalog.tags VALUES (1, 1, 7), (2, 2, 8)",
                "INSERT INTO tags VALUES (1, 1), (2, 2)",
            ],
            "SELECT book_id FROM tags ORDER BY book_id",
        )
        # Only the link to tag 1, which the session can see.
        self.assertEqual(visible, [1])


class CreatePoliciesTests(unittest.TestCase):
    def test_a_view_of_another_schema_on_the_search_path_is_not_used(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", paths.PathPolicyWarning)
            Base = path_models.build(path_models.Options())
            policy.resolved_policies(Base.metadata)
        admin, app = _new_database()
        self.addCleanup(admin.dispose)
        self.addCleanup(app.dispose)
        names = [view.name for view in paths.path_views(Base.metadata)]
        with admin.begin() as connection:
            connection.execute(sqlalchemy.text("CREATE SCHEMA shadow"))
            for name in names:
                connection.execute(
                    sqlalchemy.text(
                        f"CREATE VIEW shadow.{name} AS SELECT 1 AS path_key"
                    )
                )
            connection.execute(
                sqlalchemy.text("SET LOCAL search_path = public, shadow")
            )
            Base.metadata.create_all(connection)
            create_policies.create_policies_no_commit(Base, connection)
        with admin.connect() as connection:
            created = connection.execute(
                sqlalchemy.text(
                    "SELECT viewname FROM pg_views WHERE schemaname = 'public' "
                    "AND viewname LIKE 'rls_path_%' ORDER BY viewname"
                )
            ).scalars()
            self.assertEqual(list(created), sorted(names))


class KeyTypeTests(unittest.TestCase):
    def test_a_case_insensitive_key_grants_what_inline_grants(self) -> None:
        """A citext key compared with a VARCHAR context value: the foreign
        key matches case-insensitively, the policy's comparison does not."""
        seen: dict[tuple[str, str], list[int]] = {}
        values = ("Alice@example.com", "alice@example.com")
        for strategy in ("auto", "inline"):
            Base = test_paths._keyed(
                postgresql.CITEXT(),
                postgresql.CITEXT(),
                sqlalchemy.String(),
                strategy=strategy,
            )
            admin, app = _new_database()
            self.addCleanup(admin.dispose)
            self.addCleanup(app.dispose)
            with admin.begin() as connection:
                connection.execute(sqlalchemy.text("CREATE EXTENSION citext"))
                Base.metadata.create_all(connection)
                create_policies.create_policies_no_commit(Base, connection)
                connection.execute(
                    sqlalchemy.text(
                        f"GRANT SELECT ON ALL TABLES IN SCHEMA public TO {_APP}"
                    )
                )
                connection.execute(
                    sqlalchemy.text(
                        "INSERT INTO account VALUES ('Alice@example.com');"
                        "INSERT INTO note VALUES (1, 'Alice@example.com'), "
                        "(2, 'alice@example.com')"
                    )
                )
            for value in values:
                with app.connect() as connection:
                    connection.execute(
                        sqlalchemy.text("SELECT set_config('rls.key', :value, false)"),
                        {"value": value},
                    )
                    seen[strategy, value] = sorted(
                        connection.execute(
                            sqlalchemy.text("SELECT id FROM note")
                        ).scalars()
                    )
        self.assertEqual(seen["inline", "alice@example.com"], [])
        for value in values:
            self.assertEqual(seen["auto", value], seen["inline", value], value)


def _uses(value: typing.Any) -> typing.Any:
    """A condition that always holds, so that a where that does not need its
    condition arg still uses it."""
    return value.is_(None) | value.is_not(None)


class ExtremeValueTests(unittest.TestCase):
    """The comparisons and functions a where may mix types with evaluate
    without error on values at the ends of their types' ranges, which
    conversions between the types would overflow on."""

    def test_no_errors(self) -> None:
        f = sql_func
        wheres = [
            lambda Event: Event.day > f.now(),
            lambda Event: Event.at.between(Event.day, Event.at_tz),
            lambda Event: f.coalesce(Event.day, f.current_date()) > Event.at,
            lambda Event: Event.day.in_([f.now(), Event.at]),
            lambda Event: Event.day.is_distinct_from(f.localtimestamp()),
            lambda Event: Event.amount == Event.id,
            lambda Event: f.coalesce(Event.amount, Event.id) > 0,
            lambda Event: f.coalesce(Event.score, Event.id) > 0,
            lambda Event: f.coalesce(Event.score, 1.5) > 0,
        ]
        admin, _ = _new_database()
        self.addCleanup(admin.dispose)
        with admin.begin() as connection:
            connection.execute(
                sqlalchemy.text(
                    "CREATE TABLE events (id int, day date, at timestamp, "
                    "at_tz timestamptz, amount numeric, score float8, name text, blob bytea, "
                    "payload bytea, amounts numeric[], scores float8[]);"
                    "INSERT INTO events VALUES (1, '400000-01-01', "
                    "'294276-12-31 23:00', '294276-12-30 23:00+00', "
                    "1e300::numeric * 1e300, 1e308, 'a', 'xx', 'xx', NULL, NULL)"
                )
            )
        for where in wheres:
            Base = test_conditions._events(where)
            (resolved,) = policy.resolved_policies(Base.metadata)["events"]
            assert isinstance(resolved, policy.Policy)
            expr = test_paths._expr(resolved)
            with self.subTest(expr=expr), admin.connect() as connection:
                connection.execute(
                    sqlalchemy.text(f"SELECT count(*) FROM events WHERE {expr}")
                ).scalar()


class WhereExpressionTests(unittest.TestCase):
    """Each kind of SQL a ``where`` may use, as stored by Postgres, grants
    the rows the same expression selects when queried directly."""

    _ROLES = ("admin", "50%", "50x", "a_b", "A_b", "aXb", "abc", "", "x\\", None)
    _SESSIONS = ("admin", "50%", "a_b", "a%", "x\\")
    _ROLE = policy.ConditionArg(comparator_name="role", type=sqlalchemy.String)

    _WHERES: typing.ClassVar[dict[str, typing.Any]] = {
        "equals a literal with %": lambda Author, role: (
            (Author.role == "50%") & _uses(role)
        ),
        "equals the session": lambda Author, role: Author.role == role,
        "like a literal": lambda Author, role: Author.role.like("50%") & _uses(role),
        "startswith, escaped": lambda Author, role: (
            Author.role.startswith("50%", autoescape=True) & _uses(role)
        ),
        "ilike with an escape": lambda Author, role: (
            Author.role.ilike("A\\_b") & _uses(role)
        ),
        "contains a literal": lambda Author, role: (
            Author.role.contains("b") & _uses(role)
        ),
        "not ilike a literal": lambda Author, role: (
            ~Author.role.ilike("a%") & _uses(role)
        ),
        "startswith with a non-default escape": lambda Author, role: (
            Author.role.startswith("a#_", escape="#") & _uses(role)
        ),
        "endswith a backslash, escaped": lambda Author, role: (
            Author.role.endswith("\\", autoescape=True) & _uses(role)
        ),
        "distinct from the session": lambda Author, role: Author.role.is_distinct_from(
            role
        ),
        "not distinct from the session": lambda Author, role: (
            Author.role.is_not_distinct_from(role)
        ),
        "between": lambda Author, role: Author.id.between(2, 4) & _uses(role),
        "in operands": lambda Author, role: role.in_(
            [Author.role, sql_func.upper(Author.role)]
        ),
        "concatenation": lambda Author, role: (
            sql_func.trim(Author.role) + "!" == role + "!"
        ),
        "functions": lambda Author, role: (
            sql_func.coalesce(Author.role, "none") == sql_func.lower(role)
        ),
    }

    def test_policies_grant_what_the_expression_selects(self) -> None:
        admin, app = _new_database()
        self.addCleanup(admin.dispose)
        self.addCleanup(app.dispose)
        Base = test_paths._library([])
        authors = Base.metadata.tables["authors"]
        with admin.begin() as connection:
            Base.metadata.create_all(connection)
            connection.execute(
                authors.insert(),
                [{"id": i, "role": r} for i, r in enumerate(self._ROLES, 1)],
            )
            connection.execute(
                sqlalchemy.text(
                    "ALTER TABLE authors ENABLE ROW LEVEL SECURITY;"
                    f"GRANT SELECT ON authors TO {_APP}"
                )
            )
        roles = policy.ConditionArg(
            comparator_name="roles", type=postgresql.ARRAY(sqlalchemy.String)
        )
        cases: list[
            tuple[str, typing.Any, policy.ConditionArg, list[tuple[str, typing.Any]]]
        ] = [
            (label, where, self._ROLE, [(role, role) for role in self._SESSIONS])
            for label, where in self._WHERES.items()
        ]
        cases.append(
            (
                "any of the session's",
                lambda Author, roles: Author.role == sqlalchemy.any_(roles),
                roles,
                [("{admin,50%}", ["admin", "50%"]), ("{}", [])],
            )
        )
        cases.append(
            (
                "none of the session's",
                lambda Author, roles: Author.role != sqlalchemy.all_(roles),
                roles,
                [("{admin,50%}", ["admin", "50%"]), ("{}", [])],
            )
        )
        for label, where, arg, sessions in cases:
            Base = test_paths._library(
                [],
                author_policies=[
                    policy.Policy.from_row(where=where, condition_args=[arg])
                ],
            )
            Author = Base.models[1]
            (author_policy,) = policy.resolved_policies(Base.metadata)["authors"]
            assert isinstance(author_policy, policy.Policy)
            with admin.begin() as connection:
                connection.execute(
                    sqlalchemy.text(
                        "DO $$ DECLARE p record; BEGIN FOR p IN SELECT policyname "
                        "FROM pg_policies WHERE tablename = 'authors' LOOP "
                        "EXECUTE format('DROP POLICY %I ON authors', p.policyname); "
                        "END LOOP; END $$"
                    )
                )
                connection.execute(author_policy.render_policy("authors"))
            for setting, value in sessions:
                with self.subTest(label, setting=setting):
                    selected = self._selected(
                        admin, Author, where, sqlalchemy.literal(value, arg.type)
                    )
                    # An allowed expression never raises, so the same error
                    # on both sides would not do.
                    self.assertIsInstance(selected, list)
                    self.assertEqual(self._seen(app, arg, setting), selected)

    @staticmethod
    def _selected(
        admin: sqlalchemy.Engine,
        Author: typing.Any,
        where: typing.Any,
        value: typing.Any,
    ) -> list[int] | str:
        """The rows the expression selects, or the error it raises."""
        with admin.connect() as connection:
            try:
                return sorted(
                    connection.execute(
                        sqlalchemy.select(Author.__table__.c.id).where(
                            where(Author, value)
                        )
                    ).scalars()
                )
            except exc.DBAPIError as error:
                return type(error.orig).__name__

    @staticmethod
    def _seen(
        app: sqlalchemy.Engine, arg: policy.ConditionArg, setting: str
    ) -> list[int] | str:
        with app.connect() as connection:
            connection.execute(
                sqlalchemy.text("SELECT set_config(:name, :setting, false)"),
                {"name": f"rls.{arg.comparator_name}", "setting": setting},
            )
            try:
                return sorted(
                    connection.execute(
                        sqlalchemy.text("SELECT id FROM authors")
                    ).scalars()
                )
            except exc.DBAPIError as error:
                return type(error.orig).__name__


class PrivilegeTests(unittest.TestCase):
    """``auto`` raises the error ``inline`` raises for a role that may not
    read the columns of the path, though it does not read them itself."""

    _GRANTS: typing.ClassVar[list[str]] = [
        "SELECT ON books, authors, users",
        "SELECT ON books, authors",
        "SELECT ON books, users",
        "SELECT ON books",
        (
            "SELECT ON books; GRANT SELECT (id, owner_id) ON authors; "
            "GRANT SELECT (id) ON users"
        ),
        "SELECT ON books; GRANT SELECT (id) ON authors; GRANT SELECT (id) ON users",
    ]

    def _database(self, strategy: str) -> tuple[typing.Any, sqlalchemy.Engine]:
        Base = test_paths._library(
            [
                policy.Policy.from_column(
                    "author",
                    "owner",
                    "id",
                    condition_arg=test_paths._OWNER,
                    strategy=strategy,
                )
            ],
            author_policies=[
                policy.Policy.from_column(
                    "owner", "id", condition_arg=test_paths._OWNER, strategy=strategy
                )
            ],
        )
        policy.resolved_policies(Base.metadata)
        admin, app = _new_database()
        self.addCleanup(admin.dispose)
        self.addCleanup(app.dispose)
        with admin.begin() as connection:
            Base.metadata.create_all(connection)
            create_policies.create_policies_no_commit(Base, connection)
            connection.execute(
                sqlalchemy.text(
                    "INSERT INTO users VALUES (1), (2);"
                    "INSERT INTO authors VALUES (1, 1), (2, 2);"
                    "INSERT INTO books VALUES (1, 1), (2, 2);"
                )
            )
        return Base, admin

    @staticmethod
    def _result(admin: sqlalchemy.Engine, role: str, statement: str) -> typing.Any:
        try:
            with admin.begin() as connection:
                connection.execute(
                    sqlalchemy.text(
                        f"SET LOCAL ROLE {role}; SET LOCAL rls.owner_id = '1'; "
                        "SET LOCAL rls.provider_id = '1'"
                    )
                )
                result = connection.execute(sqlalchemy.text(statement))
                outcome = sorted(result.scalars()) if result.returns_rows else "done"
                connection.rollback()
                return outcome
        except exc.DBAPIError as error:
            orig = typing.cast(typing.Any, error.orig)
            return (orig.sqlstate, str(orig).splitlines()[0])

    def test_errors_are_those_of_inline(self) -> None:
        _, inline = self._database("inline")
        Base, auto = self._database("auto")
        [view] = paths.path_views(Base.metadata)
        statements = [
            "SELECT id FROM books",
            "SELECT id FROM authors",
            "INSERT INTO books VALUES (3, 1) RETURNING id",
            "UPDATE books SET author_id = 1 WHERE id = 1 RETURNING id",
        ]
        for i, grants in enumerate(self._GRANTS):
            role = f"{_APP}_grants_{i}"
            for admin in (inline, auto):
                with admin.begin() as connection:
                    connection.execute(
                        sqlalchemy.text(
                            f"DO $$ BEGIN CREATE ROLE {role}; "
                            "EXCEPTION WHEN duplicate_object THEN NULL; END $$;"
                            f"GRANT {grants.replace('; GRANT', f' TO {role}; GRANT')} "
                            f"TO {role}; GRANT INSERT, UPDATE ON books TO {role}"
                        )
                    )
            for statement in statements:
                with self.subTest(grants=grants, statement=statement):
                    self.assertEqual(
                        self._result(auto, role, statement),
                        self._result(inline, role, statement),
                    )
            # Selecting from the view directly needs the privileges that
            # reading its table under its policies does (though the table
            # the error names may differ).
            with self.subTest(grants=grants, statement="view"):
                direct = self._result(auto, role, f"SELECT path_key FROM {view.name}")
                reads = self._result(auto, role, "SELECT owner_id FROM authors")
                if isinstance(reads, tuple):
                    self.assertIsInstance(direct, tuple)
                    self.assertEqual(direct[0], reads[0])
                else:
                    self.assertEqual(direct, [1])


class PathModelPrivilegeTests(unittest.TestCase):
    """On the care platform schema: a role without the privileges on one
    table, or on any, gets from ``auto`` what it gets from ``inline``."""

    def test_errors_are_those_of_inline(self) -> None:
        _, auto, _ = _setup(path_models.Options(strategy="auto"))
        _, inline, _ = _setup(path_models.Options(strategy="inline"))
        for engine in (auto, inline):
            self.addCleanup(engine.dispose)
        for missing in (*path_models.TABLES, "all"):
            role = f"{_APP}_without_{missing}"
            granted = [t for t in path_models.TABLES if missing not in (t, "all")]
            for admin in (auto, inline):
                with admin.begin() as connection:
                    connection.execute(
                        sqlalchemy.text(
                            f"DO $$ BEGIN CREATE ROLE {role}; "
                            "EXCEPTION WHEN duplicate_object THEN NULL; END $$"
                        )
                    )
                    if granted:
                        connection.execute(
                            sqlalchemy.text(
                                f"GRANT SELECT ON {', '.join(granted)} TO {role}"
                            )
                        )
            for table in path_models.TABLES:
                if table == missing:
                    continue
                statement = f"SELECT count(*) FROM {table}"
                with self.subTest(missing=missing, table=table):
                    self.assertEqual(
                        PrivilegeTests._result(auto, role, statement),
                        PrivilegeTests._result(inline, role, statement),
                    )


class AlembicTests(unittest.TestCase):
    def setUp(self) -> None:
        self.admin, self.app = _new_database()
        self.addCleanup(self.admin.dispose)
        self.addCleanup(self.app.dispose)

    def _ops(self, Base: typing.Any, **opts: typing.Any) -> list:
        with self.admin.connect() as connection:
            context = migration.MigrationContext.configure(
                connection, opts={"target_metadata": Base.metadata, **opts}
            )
            script = autogenerate.produce_migrations(context, Base.metadata)
        assert script.upgrade_ops is not None
        return list(script.upgrade_ops.ops)

    def _flat(self, ops: list) -> list:
        return [
            sub
            for op in ops
            for sub in (
                op.ops if isinstance(op, alembic_ops_module.ModifyTableOps) else [op]
            )
        ]

    def _run(self, ops: list) -> None:
        with self.admin.begin() as connection:
            operations = alembic_operations.Operations(
                migration.MigrationContext.configure(connection)
            )
            for op in ops:
                operations.invoke(op)

    def _build(self, **options: typing.Any) -> typing.Any:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", paths.PathPolicyWarning)
            Base = path_models.build(path_models.Options(**options))
            policy.resolved_policies(Base.metadata)
        return Base

    def test_upgrade_change_and_downgrade(self) -> None:
        Base = self._build()
        ops = self._flat(self._ops(Base))
        kinds = [type(op) for op in ops]
        view_creates = [
            i for i, kind in enumerate(kinds) if kind is alembic_ops.CreatePathViewOp
        ]
        self.assertEqual(len(view_creates), 3)
        last_table = max(
            i
            for i, kind in enumerate(kinds)
            if kind is alembic_ops_module.CreateTableOp
        )
        first_policy = kinds.index(alembic_ops.CreatePolicyOp)
        self.assertTrue(all(last_table < i < first_policy for i in view_creates))
        # The views call the privilege check, so it is created first.
        [check_create] = [
            i
            for i, kind in enumerate(kinds)
            if kind is alembic_ops.CreatePrivilegeCheckOp
        ]
        self.assertTrue(last_table < check_create < min(view_creates))
        self._run(ops)
        self.assertEqual(len(_views(self.admin)), 3)
        self.assertEqual(self._ops(Base), [])

        # A restrictive policy on patient: note's paths no longer use the
        # view of patients by guide, which is dropped after the policies.
        restricted = self._build(restrict_accounts=True)
        change = self._flat(self._ops(restricted))
        drops = [op for op in change if isinstance(op, alembic_ops.DropPathViewOp)]
        self.assertEqual(len(drops), 1)
        self.assertTrue(drops[0].name.startswith("rls_path_patient_"))
        last_policy_drop = max(
            i for i, op in enumerate(change) if isinstance(op, alembic_ops.DropPolicyOp)
        )
        self.assertGreater(change.index(drops[0]), last_policy_drop)
        self._run(change)
        self.assertEqual(len(_views(self.admin)), 2)
        self.assertEqual(self._ops(restricted), [])

        # The downgrade recreates the view from its stored definition.
        self._run([op.reverse() for op in reversed(change)])
        self.assertEqual(len(_views(self.admin)), 3)
        self.assertEqual(self._ops(Base), [])

    def test_views_are_dropped_before_tables(self) -> None:
        Base = self._build()
        self._run(self._flat(self._ops(Base)))
        empty: typing.Any = type("Empty", (orm.DeclarativeBase,), {})
        register.base_wrapper(empty)
        ops = self._flat(self._ops(empty))
        kinds = [type(op) for op in ops]
        first_table_drop = kinds.index(alembic_ops_module.DropTableOp)
        view_drops = [
            i for i, kind in enumerate(kinds) if kind is alembic_ops.DropPathViewOp
        ]
        self.assertEqual(len(view_drops), 3)
        self.assertTrue(all(i < first_table_drop for i in view_drops))
        # The privilege check goes once the views calling it are gone.
        [check_drop] = [
            i
            for i, kind in enumerate(kinds)
            if kind is alembic_ops.DropPrivilegeCheckOp
        ]
        self.assertGreater(check_drop, max(view_drops))

    def test_privilege_check_is_dropped_and_restored(self) -> None:
        Base = self._build()
        self._run(self._flat(self._ops(Base)))
        # Written inline, the policies use no view or privilege check.
        inline = self._build(strategy="inline")
        change = self._flat(self._ops(inline))
        kinds = [type(op) for op in change]
        self.assertEqual(kinds.count(alembic_ops.DropPathViewOp), 3)
        self.assertEqual(kinds.count(alembic_ops.DropPrivilegeCheckOp), 1)
        self._run(change)
        self.assertEqual(self._ops(inline), [])
        # The downgrade recreates the function from its stored body.
        self._run([op.reverse() for op in reversed(change)])
        self.assertEqual(self._ops(Base), [])

    def test_views_in_a_schema_left_empty_are_dropped(self) -> None:
        owner_arg = policy.ConditionArg(
            comparator_name="owner_id", type=sqlalchemy.Integer
        )

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        schema = {"schema": "clinic"}

        class User(Base):
            __tablename__ = "users"
            __table_args__ = schema
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("id", condition_arg=owner_arg)
            ]

        class Author(Base):
            __tablename__ = "authors"
            __table_args__ = schema
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            owner_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("clinic.users.id")
            )
            owner = orm.relationship(User)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("owner", "id", condition_arg=owner_arg)
            ]

        class Book(Base):
            __tablename__ = "books"
            __table_args__ = schema
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            author_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("clinic.authors.id")
            )
            author = orm.relationship(Author)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column(
                    "author", "owner", "id", condition_arg=owner_arg
                )
            ]

        Base.models = (User, Author, Book)  # type: ignore[attr-defined]
        with self.admin.begin() as connection:
            connection.execute(sqlalchemy.text("CREATE SCHEMA clinic"))
        self._run(self._flat(self._ops(Base, include_schemas=True)))
        self.assertEqual(len(_views(self.admin)), 1)

        # Every table of the schema is removed from the models.
        empty: typing.Any = type("Empty", (orm.DeclarativeBase,), {})
        register.base_wrapper(empty)
        ops = self._flat(self._ops(empty, include_schemas=True))
        kinds = [type(op) for op in ops]
        self.assertEqual(kinds.count(alembic_ops.DropPathViewOp), 1)
        self.assertLess(
            kinds.index(alembic_ops.DropPathViewOp),
            kinds.index(alembic_ops_module.DropTableOp),
        )

    def test_rendered_operations(self) -> None:
        Base = self._build()
        ops = self._ops(Base)
        with self.admin.connect() as connection:
            context = migration.MigrationContext.configure(
                connection, opts={"target_metadata": Base.metadata}
            )
            code = autogenerate.render_python_code(
                alembic_ops_module.UpgradeOps(ops=ops),
                migration_context=context,
            )
        self.assertIn("typing.cast(alembic_ops.RLSOp, op).create_rls_path_view(", code)
        self.assertIn(
            "typing.cast(alembic_ops.RLSOp, op).create_rls_privilege_check(", code
        )
        check = next(
            op for op in ops if isinstance(op, alembic_ops.CreatePrivilegeCheckOp)
        )
        self.assertIn(repr(check.body), code)
        view = next(op for op in ops if isinstance(op, alembic_ops.CreatePathViewOp))
        self.assertIn(repr(view.definition), code)
        self.assertEqual(
            view.reverse().to_diff_tuple(), ("drop_rls_path_view", None, view.name)
        )


if __name__ == "__main__":
    unittest.main()
