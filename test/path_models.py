"""A care platform schema declared with path policies, shaped like the
policies of a real application: patients belong to practices,
providers work at practices, and patient data (notes) is accessible to the
patient, to providers at the patient's practices and to the patient's guide.

Practices link to patients and providers through association tables, which
are also mapped (as association objects) so that they can declare path
policies of their own.
"""

import dataclasses
import functools
import typing

import pydantic
import sqlalchemy
from sqlalchemy import orm
from sqlalchemy import sql

from rls import policy
from rls import register

PATIENT = policy.ConditionArg(comparator_name="patient_id", type=sqlalchemy.Integer)
PROVIDER = policy.ConditionArg(comparator_name="provider_id", type=sqlalchemy.Integer)
PROVIDER_TYPE = policy.ConditionArg(
    comparator_name="provider_type", type=sqlalchemy.String
)


class Context(pydantic.BaseModel):
    patient_id: int | None = None
    provider_id: int | None = None
    provider_type: str | None = None


@dataclasses.dataclass(frozen=True)
class Options:
    strategy: str = "auto"
    # A restrictive policy hides archived patients, so patient is not proven.
    restrict_accounts: bool = False
    # Practices have a policy managed elsewhere, so they are not proven.
    external_practice_policy: bool = False
    # Patients can see the providers of their practices (and the links
    # between them), which makes the inline policies read each other's
    # tables in a cycle.
    patient_side: bool = False
    mode: policy.RlsMode = policy.RlsMode.enable_and_force
    # Every table has a permissive admin policy written with from_sqla,
    # which keeps tables from granting exactly the rest of a path.
    admin: bool = True
    # A restrictive from_sqla policy hides practice 2, so practice is not
    # proven, but may still grant exactly the rest of the path.
    restrict_practices: bool = False
    # How notes declare access through their patient: "paths" (a
    # from_column path per rule), "delegated" (delegated_access to patient),
    # "via" (delegated_access through each of patient's provider rules),
    # "conditions" (paths with Step and from_row conditions) or
    # "with_check" (policies that check the rows written differently).
    notes: str = "paths"
    # The admin policies are written with from_row, so that the engine
    # knows that they depend on the session only, and apply to every
    # command, like the policies that read the tables they are on.
    admin_row: bool = False
    # Providers see the providers of their practices, and the memberships of
    # those practices: peer paths, which read provider_practice twice, or
    # read it from its own policy.
    peers: bool = False
    # The from_row admin policies have a with_check that holds for no row:
    # admins can read and delete every row, but write none through them.
    admin_check: bool = False


EXTERNAL_PRACTICE_POLICY = "practice_hidden"
TABLES = (
    "provider",
    "practice",
    "patient",
    "patient_practice",
    "provider_practice",
    "note",
)


def _admin(
    cmd: policy.Command = policy.Command.select,
    row: bool = False,
    check: bool = False,
) -> typing.Any:
    """Admins can read everything: a permissive policy that is not a path,
    which does not keep a table from being proven.  Written with from_row,
    the engine knows it depends on the session only, so it does not keep a
    table that every table shares it with from granting exactly the rest of
    a path either."""
    if row:
        return policy.Policy.from_row(
            where=lambda _, provider_type: provider_type == "admin",
            condition_args=[PROVIDER_TYPE],
            cmd=policy.Command.all,
            name="admin",
            with_check=(
                policy.Policy.from_row(where=lambda _: sqlalchemy.false())
                if check
                else None
            ),
        )
    return policy.Policy.from_sqla(
        expr=lambda provider_type: provider_type == "admin",
        condition_args=[PROVIDER_TYPE],
        cmd=cmd,
        name="admin",
    )


def build(options: Options = Options()) -> typing.Any:
    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base, context_model=Context)

    def path(*names: str | policy.Step, **kw: typing.Any) -> policy.DeferredPolicy:
        return policy.Policy.from_column(*names, strategy=options.strategy, **kw)

    def delegate(*names: str | policy.Step, **kw: typing.Any) -> policy.DeferredPolicy:
        return policy.Policy.delegated_access(*names, strategy=options.strategy, **kw)

    def admin() -> list[typing.Any]:
        return (
            [_admin(row=options.admin_row, check=options.admin_check)]
            if options.admin
            else []
        )

    class Provider(Base):
        __tablename__ = "provider"
        __rls_mode__ = options.mode
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        practices = orm.relationship(
            "Practice", secondary="provider_practice", viewonly=True
        )
        memberships = orm.relationship("ProviderPractice", viewonly=True)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = (
            [
                policy.Policy.from_column("id", condition_arg=PROVIDER),
                *admin(),
            ]
            + (
                [
                    path(
                        "memberships",
                        "practice",
                        "memberships",
                        "provider_id",
                        condition_arg=PROVIDER,
                        cmd=policy.Command.select,
                        name="colleagues",
                    )
                ]
                if options.peers
                else []
            )
            + (
                [
                    path(
                        "practices",
                        "patients",
                        "id",
                        condition_arg=PATIENT,
                        cmd=policy.Command.select,
                    )
                ]
                if options.patient_side
                else []
            )
        )

    class Practice(Base):
        __tablename__ = "practice"
        __rls_mode__ = options.mode
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        approved = sqlalchemy.Column(
            sqlalchemy.Boolean, nullable=False, server_default=sql.true()
        )
        providers = orm.relationship(
            "Provider", secondary="provider_practice", viewonly=True
        )
        memberships = orm.relationship("ProviderPractice", viewonly=True)
        patients = orm.relationship(
            "Patient", secondary="patient_practice", viewonly=True
        )
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            path("providers", "id", condition_arg=PROVIDER),
            *admin(),
        ] + (
            [path("patients", "id", condition_arg=PATIENT, cmd=policy.Command.select)]
            if options.patient_side
            else []
        )
        if options.peers:
            # Proves practice for the peer paths that cross it.
            __rls_policies__.append(
                path(
                    "memberships", "provider_id", condition_arg=PROVIDER, name="members"
                )
            )
        if options.external_practice_policy:
            __rls_policies__.append(
                policy.ExternalPolicy(name=EXTERNAL_PRACTICE_POLICY)
            )
        if options.restrict_practices:
            __rls_policies__.append(
                policy.Policy.from_sqla(
                    expr=lambda: sql.column("id") != 2,
                    condition_args=[],
                    cmd=policy.Command.select,
                    name="practice_hidden",
                    policy_type=policy.PolicyType.restrictive,
                    allow_bypass_rls=False,
                )
            )

    class Patient(Base):
        __tablename__ = "patient"
        __rls_mode__ = options.mode
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        archived = sqlalchemy.Column(
            sqlalchemy.Boolean, nullable=False, server_default=sql.false()
        )
        guide_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("provider.id")
        )
        guide = orm.relationship(Provider)
        practice = orm.relationship(
            Practice, secondary="patient_practice", viewonly=True
        )
        by_practice = path("practice", "providers", "id", condition_arg=PROVIDER)
        by_guide = path("guide", "id", condition_arg=PROVIDER)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            policy.Policy.from_column("id", condition_arg=PATIENT),
            by_practice,
            by_guide,
            *admin(),
        ]
        if options.restrict_accounts:
            __rls_policies__.append(
                policy.Policy.from_sqla(
                    expr=lambda: sql.column("archived") == sql.false(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    name="not_archived",
                    policy_type=policy.PolicyType.restrictive,
                    allow_bypass_rls=False,
                )
            )

    class PatientPractice(Base):
        __tablename__ = "patient_practice"
        __rls_mode__ = options.mode
        patient_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("patient.id"), primary_key=True
        )
        practice_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("practice.id"), primary_key=True
        )
        patient = orm.relationship(Patient, viewonly=True)
        practice = orm.relationship(Practice, viewonly=True)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            # Following "patient" proves the table for patients' paths, but
            # reads patient inline, whose policies read patient_practice: a
            # cycle unless patient is left out.  Without the patient side,
            # the links compare a column of the row instead.
            path("patient", "id", condition_arg=PATIENT)
            if options.patient_side
            else path("patient_id", condition_arg=PATIENT),
            path("practice", "providers", "id", condition_arg=PROVIDER),
            *admin(),
        ]

    class ProviderPractice(Base):
        __tablename__ = "provider_practice"
        __rls_mode__ = options.mode
        provider_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("provider.id"), primary_key=True
        )
        practice_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("practice.id"), primary_key=True
        )
        role = sqlalchemy.Column(sqlalchemy.String)
        provider = orm.relationship(Provider, viewonly=True)
        practice = orm.relationship(Practice, viewonly=True)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = (
            [
                path("provider", "id", condition_arg=PROVIDER),
                *admin(),
            ]
            + (
                # The same rows, as a comparison of the row's own column, which
                # proves the paths that end at provider_practice.
                [
                    policy.Policy.from_row(
                        where=lambda ProviderPractice, provider_id: (
                            ProviderPractice.provider_id == provider_id
                        ),
                        condition_args=[PROVIDER],
                        cmd=policy.Command.select,
                        strategy=options.strategy,
                        name="own",
                    )
                ]
                if options.notes == "conditions"
                else []
            )
            + (
                # A provider's own memberships, which prove the last
                # occurrence of provider_practice on the peer paths, and the
                # memberships of their colleagues, read from provider_practice's
                # own policy.
                [
                    path("provider_id", condition_arg=PROVIDER, name="own"),
                    path(
                        "practice",
                        "memberships",
                        "provider_id",
                        condition_arg=PROVIDER,
                        name="colleagues",
                    ),
                ]
                if options.peers
                else []
            )
            + (
                [
                    path(
                        "practice",
                        "patients",
                        "id",
                        condition_arg=PATIENT,
                        cmd=policy.Command.select,
                    )
                ]
                if options.patient_side
                else []
            )
        )

    class Note(Base):
        __tablename__ = "note"
        __rls_mode__ = options.mode
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        patient_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("patient.id")
        )
        kind = sqlalchemy.Column(sqlalchemy.String)
        patient = orm.relationship(Patient)
        __rls_policies__: typing.ClassVar[list[typing.Any]]
        if options.notes == "conditions":
            row = functools.partial(policy.Policy.from_row, strategy=options.strategy)
            __rls_policies__ = [
                path("patient", "id", condition_arg=PATIENT, name="owner"),
                # Lead providers of the patient's practices: a condition
                # on the membership, then the provider compared by from_row.
                row(
                    "patient",
                    "practice",
                    policy.Step(
                        "memberships",
                        where=lambda ProviderPractice: ProviderPractice.role == "lead",
                    ),
                    "provider",
                    where=lambda Provider, provider_id: Provider.id == provider_id,
                    condition_args=[PROVIDER],
                    name="lead",
                ),
                # Members with a role, through the same tables as "lead".
                row(
                    "patient",
                    "practice",
                    policy.Step(
                        "memberships",
                        where=lambda ProviderPractice: ProviderPractice.role.in_(
                            ["lead", "assistant"]
                        ),
                    ),
                    "provider",
                    where=lambda Provider, provider_id: Provider.id == provider_id,
                    condition_args=[PROVIDER],
                    name="member",
                ),
                # The patient's own notes, unless archived: the comparison
                # and a condition on the same row.
                row(
                    "patient",
                    where=lambda Patient, patient_id: (
                        (Patient.id == patient_id) & ~Patient.archived
                    ),
                    condition_args=[PATIENT],
                    name="active",
                ),
                # Providers of type "provider" at the patient's practices:
                # a condition on the session only, in the middle of a path.
                path(
                    "patient",
                    policy.Step(
                        "practice",
                        where=lambda _, provider_type: provider_type == "provider",
                        condition_args=[PROVIDER_TYPE],
                    ),
                    "providers",
                    "id",
                    condition_arg=PROVIDER,
                    name="typed",
                ),
                # Providers of approved practices.
                path(
                    "patient",
                    policy.Step("practice", where=lambda Practice: Practice.approved),
                    "providers",
                    "id",
                    condition_arg=PROVIDER,
                    name="approved",
                ),
                # The guide sees shared notes: a condition on the row itself.
                path(
                    policy.Step(where=lambda Note: Note.kind == "shared"),
                    "patient",
                    "guide",
                    "id",
                    condition_arg=PROVIDER,
                    name="guide",
                ),
                # And so do the patient's providers, through delegation.
                delegate(
                    policy.Step(where=lambda Note: Note.kind == "shared"),
                    "patient",
                    via=Patient.by_practice,
                    name="shared",
                ),
                *admin(),
            ]
        elif options.notes == "with_check":
            __rls_policies__ = [
                path("patient", "id", condition_arg=PATIENT, name="owner"),
                path(
                    "patient",
                    "practice",
                    "providers",
                    "id",
                    condition_arg=PROVIDER,
                    cmd=policy.Command.select,
                ),
                # Providers can update the notes of their practices' patients,
                # but only leave them on patients of their approved practices:
                # two checks, one of them with a condition in the middle.
                path(
                    "patient",
                    "practice",
                    "providers",
                    "id",
                    condition_arg=PROVIDER,
                    cmd=policy.Command.update,
                    with_check=[
                        path(
                            "patient",
                            "practice",
                            "providers",
                            "id",
                            condition_arg=PROVIDER,
                        ),
                        path(
                            "patient",
                            policy.Step(
                                "practice", where=lambda Practice: Practice.approved
                            ),
                            "providers",
                            "id",
                            condition_arg=PROVIDER,
                        ),
                    ],
                ),
                # The guide can read and write the patient's notes, but only
                # leave them shared.
                path(
                    "patient",
                    "guide",
                    "id",
                    condition_arg=PROVIDER,
                    name="guide",
                    with_check=path(
                        policy.Step(where=lambda Note: Note.kind == "shared"),
                        "patient",
                        "guide",
                        "id",
                        condition_arg=PROVIDER,
                    ),
                ),
                *admin(),
            ]
        elif options.notes == "delegated":
            __rls_policies__ = [delegate("patient"), *admin()]
        elif options.notes == "via":
            __rls_policies__ = [
                path("patient", "id", condition_arg=PATIENT, name="owner"),
                delegate("patient", via=Patient.by_practice),
                delegate("patient", via=Patient.by_guide, name="guide"),
                *admin(),
            ]
        else:
            __rls_policies__ = [
                path("patient", "id", condition_arg=PATIENT, name="owner"),
                path("patient", "practice", "providers", "id", condition_arg=PROVIDER),
                path("patient", "guide", "id", condition_arg=PROVIDER, name="guide"),
                *admin(),
            ]

    # The class registry only holds weak references.
    Base.models = {
        model.__tablename__: model
        for model in (
            Provider,
            Practice,
            Patient,
            PatientPractice,
            ProviderPractice,
            Note,
        )
    }
    return Base


def external_policy_sql() -> str:
    """The externally managed policy of ``external_practice_policy``: it
    hides practice 2 from everyone."""
    return (
        f"CREATE POLICY {EXTERNAL_PRACTICE_POLICY} ON practice AS RESTRICTIVE "
        "FOR SELECT USING (id <> 2)"
    )


ROWS: dict[str, list[dict[str, typing.Any]]] = {
    # Provider 4 works at no practice.
    "provider": [{"id": i} for i in range(1, 5)],
    # Practice 3 is not approved.
    "practice": [{"id": 1}, {"id": 2}, {"id": 3, "approved": False}],
    # Patient 5 is archived; patients 6 and 7 are at no practice.
    "patient": [
        {"id": 1, "guide_id": 3},
        {"id": 2, "guide_id": 3},
        {"id": 3},
        {"id": 4},
        {"id": 5, "archived": True, "guide_id": 1},
        {"id": 6},
        {"id": 7, "guide_id": 4},
    ],
    "patient_practice": [
        {"patient_id": a, "practice_id": p}
        for a, p in [(1, 1), (2, 1), (3, 2), (4, 3), (5, 1)]
    ],
    "provider_practice": [
        {"provider_id": a, "practice_id": p, "role": role}
        for a, p, role in [
            (1, 1, "lead"),
            (1, 2, None),
            (2, 2, "assistant"),
            (3, 3, "lead"),
        ]
    ],
    "note": [
        {"id": i + 1, "patient_id": a, "kind": "shared" if i % 2 else "private"}
        for i, a in enumerate([1, 1, 2, 3, 4, 5, 6, 7, None])
    ],
}

SESSIONS: list[tuple[str, Context, bool]] = [
    ("unset", Context(), False),
    ("bypass", Context(), True),
    ("admin", Context(provider_id=4, provider_type="admin"), False),
    *[(f"patient {i}", Context(patient_id=i), False) for i in (*range(1, 8), 99)],
    *[(f"provider {i}", Context(provider_id=i), False) for i in (*range(1, 5), 99)],
    *[
        (
            f"provider {i} of type provider",
            Context(provider_id=i, provider_type="provider"),
            False,
        )
        for i in (1, 2)
    ],
    ("provider 1 and patient 3", Context(provider_id=1, patient_id=3), False),
]
