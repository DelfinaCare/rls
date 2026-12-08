"""A care platform schema declared with path policies, shaped like the
policies of a real application: patients belong to practices,
providers work at practices, and patient data (notes) is accessible to the
patient, to providers at the patient's practices and to the patient's guide.

Practices link to patients and providers through association tables, which
are also mapped (as association objects) so that they can declare path
policies of their own.
"""

import dataclasses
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


EXTERNAL_PRACTICE_POLICY = "practice_hidden"
TABLES = (
    "provider",
    "practice",
    "patient",
    "patient_practice",
    "provider_practice",
    "note",
)


def _admin(cmd: policy.Command = policy.Command.select) -> policy.Policy:
    """Admins can read everything: a permissive policy that is not a path,
    which does not keep a table from being proven."""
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

    def path(*names: str, **kw: typing.Any) -> policy.DeferredPolicy:
        return policy.Policy.from_path(*names, strategy=options.strategy, **kw)

    class Provider(Base):
        __tablename__ = "provider"
        __rls_mode__ = options.mode
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        practices = orm.relationship(
            "Practice", secondary="provider_practice", viewonly=True
        )
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            policy.Policy.from_primary_key(PROVIDER),
            _admin(),
        ] + (
            [
                path(
                    "practices",
                    "patients",
                    condition_arg=PATIENT,
                    cmd=policy.Command.select,
                )
            ]
            if options.patient_side
            else []
        )

    class Practice(Base):
        __tablename__ = "practice"
        __rls_mode__ = options.mode
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        providers = orm.relationship(
            "Provider", secondary="provider_practice", viewonly=True
        )
        patients = orm.relationship(
            "Patient", secondary="patient_practice", viewonly=True
        )
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            path("providers", condition_arg=PROVIDER),
            _admin(),
        ] + (
            [path("patients", condition_arg=PATIENT, cmd=policy.Command.select)]
            if options.patient_side
            else []
        )
        if options.external_practice_policy:
            __rls_policies__.append(
                policy.ExternalPolicy(name=EXTERNAL_PRACTICE_POLICY)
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
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            policy.Policy.from_primary_key(PATIENT),
            path("practice", "providers", condition_arg=PROVIDER),
            path("guide", condition_arg=PROVIDER),
            _admin(),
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
            path("patient", condition_arg=PATIENT)
            if options.patient_side
            else path(column="patient_id", condition_arg=PATIENT),
            path("practice", "providers", condition_arg=PROVIDER),
            _admin(),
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
        provider = orm.relationship(Provider, viewonly=True)
        practice = orm.relationship(Practice, viewonly=True)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            path("provider", condition_arg=PROVIDER),
            _admin(),
        ] + (
            [
                path(
                    "practice",
                    "patients",
                    condition_arg=PATIENT,
                    cmd=policy.Command.select,
                )
            ]
            if options.patient_side
            else []
        )

    class Note(Base):
        __tablename__ = "note"
        __rls_mode__ = options.mode
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        patient_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("patient.id")
        )
        patient = orm.relationship(Patient)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            path("patient", condition_arg=PATIENT, name="owner"),
            path("patient", "practice", "providers", condition_arg=PROVIDER),
            path("patient", "guide", condition_arg=PROVIDER, name="guide"),
            _admin(),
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
    "practice": [{"id": i} for i in range(1, 4)],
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
        {"provider_id": a, "practice_id": p}
        for a, p in [(1, 1), (1, 2), (2, 2), (3, 3)]
    ],
    "note": [
        {"id": i + 1, "patient_id": a}
        for i, a in enumerate([1, 1, 2, 3, 4, 5, 6, 7, None])
    ],
}

SESSIONS: list[tuple[str, Context, bool]] = [
    ("unset", Context(), False),
    ("bypass", Context(), True),
    ("admin", Context(provider_id=4, provider_type="admin"), False),
    *[(f"patient {i}", Context(patient_id=i), False) for i in (*range(1, 8), 99)],
    *[(f"provider {i}", Context(provider_id=i), False) for i in (*range(1, 5), 99)],
    ("provider 1 and patient 3", Context(provider_id=1, patient_id=3), False),
]
