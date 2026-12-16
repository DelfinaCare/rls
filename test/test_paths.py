"""Path policies: how ``Strategy.auto`` writes them, and when it may leave
tables out or read them through a view (see ``rls.paths``)."""

import re
import types
import typing
import unittest
import warnings

import pydantic
import sqlalchemy
from sqlalchemy import orm
from sqlalchemy import sql
from sqlalchemy.dialects import postgresql

from rls import paths
from rls import policy
from rls import register
from test import path_models

_OWNER = policy.ConditionArg(comparator_name="owner_id", type=sqlalchemy.Integer)
_SETTING = "(SELECT CAST(nullif(current_setting('rls.owner_id', true), '') AS INTEGER))"


_CHECK = re.compile(
    r"\(SELECT rls_require_select_[0-9a-f]{12}\('([^']*)'::regclass, "
    r"ARRAY\[([^\]]*)\]::text\[\]\)\)( AND )?"
)


def _checks(sql_text: str) -> list[tuple[str, list[str]]]:
    """The tables and columns whose privileges ``sql_text`` checks."""
    return [
        (table, [c.strip().strip("'") for c in columns.split(",")])
        for table, columns, _ in _CHECK.findall(" ".join(sql_text.split()))
    ]


# The check, in front of each term that reads context values, that the
# session sets at least one of them.
_GUARD = re.compile(
    r"\(SELECT nullif\(current_setting\('rls\.\w+', true\), ''\) IS NOT NULL"
    r"(?: OR nullif\(current_setting\('rls\.\w+', true\), ''\) IS NOT NULL)*\)"
    r"( AND )?"
)


def _guards(sql_text: str) -> list[list[str]]:
    """The context values each guard in ``sql_text`` reads, in order."""
    return [
        re.findall(r"'rls\.(\w+)'", match.group(0))
        for match in _GUARD.finditer(" ".join(sql_text.split()))
    ]


def _unchecked(sql_text: str) -> str:
    """``sql_text`` without the privilege checks or the guards on the
    context values, whitespace normalised."""
    text = _GUARD.sub("", " ".join(sql_text.split()))
    return _CHECK.sub("", text).removesuffix(" AND ")


def _expr(p: typing.Any) -> str:
    """A policy's expression without the bypass check or the privilege
    checks, whitespace normalised."""
    expr = _unchecked(p.expr)
    bypass = "(SELECT CAST(nullif(current_setting('rls.bypass_rls', true), '') AS BOOLEAN)) OR "
    return expr.removeprefix(bypass)


def _resolve(Base: typing.Any) -> tuple[dict[str, list[str]], list[str]]:
    """The expressions of every table's policies, and the warnings."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        resolved = policy.resolved_policies(Base.metadata)
    return (
        {
            table: [_expr(p) for p in ps if isinstance(p, policy.Policy)]
            for table, ps in resolved.items()
        },
        [
            str(w.message)
            for w in caught
            if issubclass(w.category, paths.PathPolicyWarning)
        ],
    )


def _library(
    book_policies: list[typing.Any],
    author_policies: list[typing.Any] | None = None,
    owner_fk: dict[str, typing.Any] | None = None,
) -> typing.Any:
    """Books have an author, authors have an owner (a user)."""

    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base)

    class User(Base):
        __tablename__ = "users"
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            policy.Policy.from_column("id", condition_arg=_OWNER)
        ]

    class Author(Base):
        __tablename__ = "authors"
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        owner_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("users.id", **(owner_fk or {}))
        )
        role = sqlalchemy.Column(sqlalchemy.String)
        owner = orm.relationship(User)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = (
            [policy.Policy.from_column("owner", "id", condition_arg=_OWNER)]
            if author_policies is None
            else author_policies
        )

    class Book(Base):
        __tablename__ = "books"
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        author_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("authors.id")
        )
        published = sqlalchemy.Column(sqlalchemy.Boolean)
        author = orm.relationship(Author)
        __rls_policies__ = book_policies

    Base.models = (User, Author, Book)
    return Base


_BOOK_PATH = policy.Policy.from_column("author", "owner", "id", condition_arg=_OWNER)


_VIEW_SQL = (
    "SELECT authors.id AS path_key FROM authors WHERE authors.owner_id = " + _SETTING
)


class TestStrategy(unittest.TestCase):
    def test_primary_key(self) -> None:
        exprs, warned = _resolve(_library([]))
        self.assertEqual(exprs["users"], [f"users.id = {_SETTING}"])
        self.assertEqual(warned, [])

    def test_table_named_like_the_policy_table_is_aliased(self) -> None:
        # The row being checked is written books.author_id, which Postgres
        # would resolve to archive.books inside the subquery: the subquery
        # would then join archive.books with itself and grant every book.
        def build(strategy: str) -> typing.Any:
            class Base(orm.DeclarativeBase):
                pass

            register.base_wrapper(Base)

            class Author(Base):
                __tablename__ = "authors"
                id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                archived = orm.relationship("ArchivedBook", viewonly=True)
                # Not a path: authors is read under its policies.
                __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                    policy.Policy.from_sqla(
                        expr=lambda: sql.true(),
                        condition_args=[],
                        cmd=policy.Command.select,
                    )
                ]

            class ArchivedBook(Base):
                __tablename__ = "books"
                __table_args__ = ({"schema": "archive"},)
                id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                author_id = sqlalchemy.Column(
                    sqlalchemy.Integer, sqlalchemy.ForeignKey("authors.id")
                )
                owner_id = sqlalchemy.Column(sqlalchemy.Integer)
                __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                    policy.Policy.from_column("owner_id", condition_arg=_OWNER)
                ]

            class Book(Base):
                __tablename__ = "books"
                id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                author_id = sqlalchemy.Column(
                    sqlalchemy.Integer, sqlalchemy.ForeignKey("authors.id")
                )
                author = orm.relationship(Author)
                __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                    policy.Policy.from_column(
                        "author",
                        "archived",
                        "owner_id",
                        condition_arg=_OWNER,
                        strategy=strategy,
                    )
                ]

            Base.models = (Author, ArchivedBook, Book)  # type: ignore[attr-defined]
            return Base

        for strategy in ("inline", "auto"):
            with self.subTest(strategy=strategy):
                exprs, _ = _resolve(build(strategy))
                expected = (
                    "(EXISTS (SELECT 1 FROM authors JOIN archive.books AS rls_1 "
                    "ON authors.id = rls_1.author_id "
                    "WHERE authors.id = books.author_id "
                    f"AND rls_1.owner_id = {_SETTING}))"
                )
                self.assertEqual(exprs["books"], [expected])

    def test_from_column_names_a_column_by_its_key(self) -> None:
        """from_column names a column by its key in the table's columns,
        which key= sets apart from its name in SQL."""

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class User(Base):
            __tablename__ = "users"
            id = sqlalchemy.Column(
                "user_pk", sqlalchemy.Integer, primary_key=True, key="pk"
            )
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("pk", condition_arg=_OWNER)
            ]

        Base.models = (User,)  # type: ignore[attr-defined]
        exprs, _ = _resolve(Base)
        self.assertEqual(exprs["users"], [f"users.user_pk = {_SETTING}"])

    def test_proven_tables_are_left_out(self) -> None:
        exprs, _ = _resolve(_library([_BOOK_PATH]))
        # authors -> users: users is entered and left by its primary key.
        self.assertEqual(exprs["authors"], [f"authors.owner_id = {_SETTING}"])

    def test_proven_tables_left_are_read_through_a_view(self) -> None:
        Base = _library([_BOOK_PATH])
        exprs, warned = _resolve(Base)
        [view] = paths.path_views(Base.metadata)
        self.assertEqual(_unchecked(view.definition), _VIEW_SQL)
        self.assertTrue(view.name.startswith("rls_path_authors_"))
        self.assertEqual(
            exprs["books"],
            [
                (
                    f"(EXISTS (SELECT 1 FROM {view.name} "
                    f"WHERE {view.name}.path_key = books.author_id))"
                )
            ],
        )
        self.assertEqual(warned, [])
        self.assertEqual(
            view.create_sql,
            [
                f"CREATE VIEW {view.name} WITH (security_barrier) AS "
                + view.definition,
                f"GRANT SELECT ON {view.name} TO PUBLIC",
            ],
        )

    def test_view_projects_the_stored_key(self) -> None:
        class Absolute(sqlalchemy.types.TypeDecorator):
            impl = sqlalchemy.Integer
            cache_ok = True

            def column_expression(self, colexpr: typing.Any) -> typing.Any:
                return sqlalchemy.func.abs(colexpr)

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class User(Base):
            __tablename__ = "users"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("id", condition_arg=_OWNER)
            ]

        class Author(Base):
            __tablename__ = "authors"
            id = sqlalchemy.Column(Absolute, primary_key=True)
            owner_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("users.id")
            )
            owner = orm.relationship(User)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("owner", "id", condition_arg=_OWNER)
            ]

        class Book(Base):
            __tablename__ = "books"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            author_id = sqlalchemy.Column(Absolute, sqlalchemy.ForeignKey("authors.id"))
            author = orm.relationship(Author)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [_BOOK_PATH]

        Base.models = (User, Author, Book)  # type: ignore[attr-defined]
        _resolve(Base)
        [view] = paths.path_views(Base.metadata)
        # Not abs(authors.id), which would match the keys of other authors.
        self.assertEqual(_unchecked(view.definition), _VIEW_SQL)

    def test_inline_reads_every_table(self) -> None:
        Base = _library(
            [
                policy.Policy.from_column(
                    "author", "owner", "id", condition_arg=_OWNER, strategy="inline"
                )
            ]
        )
        exprs, _ = _resolve(Base)
        self.assertEqual(
            exprs["books"],
            [
                (
                    "(EXISTS (SELECT 1 FROM authors JOIN users ON authors.owner_id = "
                    "users.id WHERE authors.id = books.author_id AND users.id = "
                    f"{_SETTING}))"
                )
            ],
        )

    def test_views_of_replaced_declarations_are_dropped(self) -> None:
        Base = _library([_BOOK_PATH])
        _resolve(Base)
        self.assertEqual(len(paths.path_views(Base.metadata)), 1)
        Book = Base.models[2]
        Book.__rls_policies__ = (
            policy.Policy.from_sqla(
                expr=lambda x: sqlalchemy.column("author_id") == x,
                condition_args=[_OWNER],
                cmd=policy.Command.all,
            ),
        )
        register.base_wrapper(Base)
        self.assertEqual(paths.path_views(Base.metadata), [])

    def test_views_are_shared(self) -> None:
        Base = _library(
            [
                _BOOK_PATH,
                policy.Policy.from_column(
                    "author",
                    "owner",
                    "id",
                    condition_arg=_OWNER,
                    cmd=policy.Command.select,
                ),
            ]
        )
        _resolve(Base)
        self.assertEqual(len(paths.path_views(Base.metadata)), 1)

    def test_column(self) -> None:
        Base = _library(
            [policy.Policy.from_column("author", "owner_id", condition_arg=_OWNER)],
            author_policies=[
                policy.Policy.from_column("owner_id", condition_arg=_OWNER)
            ],
        )
        exprs, _ = _resolve(Base)
        self.assertEqual(exprs["authors"], [f"authors.owner_id = {_SETTING}"])
        [view] = paths.path_views(Base.metadata)
        self.assertEqual(_unchecked(view.definition), _VIEW_SQL)

    def test_default_names(self) -> None:
        Base = _library([_BOOK_PATH])
        names = [p.name for p in policy.resolved_policies(Base.metadata)["books"]]
        self.assertTrue(names[0].startswith("permissive_author_owner_id_owner_id_all_"))

    def test_gaia_shape(self) -> None:
        """The provider's patients: one join of the two association tables,
        shared by every table on the way."""
        Base = path_models.build()
        exprs, warned = _resolve(Base)
        self.assertEqual(warned, [])
        self.assertEqual(
            exprs["note"][0],
            f"note.patient_id = {_SETTING.replace('owner_id', 'patient_id')}",
        )
        definitions = sorted(
            _unchecked(v.definition) for v in paths.path_views(Base.metadata)
        )
        provider = _SETTING.replace("owner_id", "provider_id")
        patients = (
            "SELECT patient_practice.patient_id AS path_key FROM patient_practice "
            "JOIN provider_practice ON patient_practice.practice_id = "
            "provider_practice.practice_id "
            f"WHERE provider_practice.provider_id = {provider}"
        )
        practices = (
            "SELECT provider_practice.practice_id AS path_key "
            "FROM provider_practice "
            f"WHERE provider_practice.provider_id = {provider}"
        )
        self.assertEqual(
            definitions,
            [
                (
                    "SELECT patient.id AS path_key FROM patient "
                    f"WHERE patient.guide_id = {provider}"
                ),
                patients,
                practices,
            ],
        )


def _keyed(
    key_type: typing.Any,
    fk_type: typing.Any,
    value_type: typing.Any,
    strategy: str = "auto",
) -> typing.Any:
    """Notes reference an account by a ``key_type`` key through an
    ``fk_type`` column; the context value is cast to ``value_type``."""

    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base)
    key_arg = policy.ConditionArg(comparator_name="key", type=value_type)

    class Account(Base):
        __tablename__ = "account"
        key = sqlalchemy.Column(key_type, primary_key=True)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            policy.Policy.from_column("key", condition_arg=key_arg)
        ]

    class Note(Base):
        __tablename__ = "note"
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        account_key = sqlalchemy.Column(
            fk_type, sqlalchemy.ForeignKey("account.key"), nullable=False
        )
        account = orm.relationship(Account)
        __rls_policies__: typing.ClassVar[list[typing.Any]] = [
            policy.Policy.from_column(
                "account", "key", condition_arg=key_arg, strategy=strategy
            )
        ]

    Base.models = (Account, Note)
    return Base


class TestPrivilegeChecks(unittest.TestCase):
    """The tables a policy does not read itself are checked for the
    privileges the inline subquery needs (the columns it reads of each),
    from the end of the path, as Postgres reports the inline subquery's.
    A view checks those reading its tables under their policies needs."""

    def _policy_checks(self, Base: typing.Any, table: str) -> list[typing.Any]:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", paths.PathPolicyWarning)
            resolved = policy.resolved_policies(Base.metadata)
        return [
            _checks(p.expr) for p in resolved[table] if isinstance(p, policy.Policy)
        ]

    def test_left_out_tables_are_checked_by_the_policy(self) -> None:
        Base = _library([_BOOK_PATH])
        # authors -> users: users is left out.
        self.assertEqual(self._policy_checks(Base, "authors"), [[("users", ["id"])]])

    def test_tables_read_through_a_view_are_checked_by_the_policy(self) -> None:
        Base = _library([_BOOK_PATH])
        self.assertEqual(
            self._policy_checks(Base, "books"),
            [[("users", ["id"]), ("authors", ["id", "owner_id"])]],
        )

    def test_view_tables_are_checked_by_the_view(self) -> None:
        Base = _library([_BOOK_PATH])
        [view] = paths.path_views(Base.metadata)
        # Reading authors under its policies reads users.
        self.assertEqual(
            _checks(view.definition),
            [("users", ["id"]), ("authors", ["id", "owner_id"])],
        )

    def test_gaia_shape(self) -> None:
        Base = path_models.build()
        provider = ("provider", ["id"])
        provider_practice = ("provider_practice", ["practice_id", "provider_id"])
        self.assertEqual(
            sorted(
                tuple(_checks(v.definition)) for v in paths.path_views(Base.metadata)
            ),
            [
                (provider, ("patient", ["id", "guide_id"])),
                (provider, provider_practice),
                (
                    provider,
                    provider_practice,
                    ("practice", ["id"]),
                    ("patient_practice", ["patient_id", "practice_id"]),
                ),
            ],
        )
        self.assertEqual(
            self._policy_checks(Base, "note"),
            [
                [("patient", ["id"])],
                [
                    provider,
                    provider_practice,
                    ("practice", ["id"]),
                    ("patient_practice", ["patient_id", "practice_id"]),
                    ("patient", ["id"]),
                ],
                [provider, ("patient", ["id", "guide_id"])],
                [],
            ],
        )

    def test_tables_read_inline_are_not_checked(self) -> None:
        Base = _library([_BOOK_PATH], author_policies=[])
        # authors is not proven, so books reads it inline (and Postgres
        # checks its privileges); users is still left out.
        self.assertEqual(self._policy_checks(Base, "books"), [[("users", ["id"])]])
        self.assertEqual(paths.path_views(Base.metadata), [])

    def test_inline_checks_nothing(self) -> None:
        Base = _library(
            [
                policy.Policy.from_column(
                    "author", "owner", "id", condition_arg=_OWNER, strategy="inline"
                )
            ]
        )
        self.assertEqual(self._policy_checks(Base, "books"), [[]])

    def test_one_function_per_schema(self) -> None:
        Base = path_models.build()
        [check] = paths.path_privilege_checks(Base.metadata)
        self.assertIsNone(check.schemaname)
        self.assertTrue(check.name.startswith(paths.CHECK_PREFIX))
        self.assertIn("ERRCODE = '42501'", check.create_sql[0])


class TestLeftOutTypes(unittest.TestCase):
    """A table is only left out when its neighbours compare values the way
    its key does."""

    def _note(self, *types: typing.Any) -> str:
        exprs, warned = _resolve(_keyed(*types))
        self.assertEqual(warned, [])
        [expr] = exprs["note"]
        return expr

    def test_same_types_are_left_out(self) -> None:
        self.assertTrue(
            self._note(
                postgresql.CITEXT(), postgresql.CITEXT(), postgresql.CITEXT()
            ).startswith("note.account_key = ")
        )

    def test_length_does_not_matter(self) -> None:
        self.assertTrue(
            self._note(
                sqlalchemy.String(255), sqlalchemy.String(255), sqlalchemy.String()
            ).startswith("note.account_key = ")
        )

    def test_value_of_another_type_reads_the_key(self) -> None:
        # citext = citext (the foreign key) ignores case, but the key
        # compared with a VARCHAR value does not.
        expr = self._note(postgresql.CITEXT(), postgresql.CITEXT(), sqlalchemy.String())
        self.assertTrue(expr.startswith("(EXISTS (SELECT 1 FROM rls_path_account_"))

    def test_column_of_another_type_reads_the_key(self) -> None:
        expr = self._note(
            sqlalchemy.Integer(), sqlalchemy.BigInteger(), sqlalchemy.Integer()
        )
        self.assertTrue(expr.startswith("(EXISTS (SELECT 1 FROM rls_path_account_"))

    def test_collation_matters(self) -> None:
        expr = self._note(
            sqlalchemy.String(collation="und-x-icu"),
            sqlalchemy.String(),
            sqlalchemy.String(collation="und-x-icu"),
        )
        self.assertTrue(expr.startswith("(EXISTS (SELECT 1 FROM rls_path_account_"))


class TestProof(unittest.TestCase):
    """A table is only left out or read through a view when it is proven."""

    def _assert_unproven(
        self, author_policies: list[typing.Any], reason: str, **kw: typing.Any
    ) -> None:
        exprs, warned = _resolve(_library([_BOOK_PATH], author_policies, **kw))
        self.assertEqual(
            exprs["books"][0],
            "(EXISTS (SELECT 1 FROM authors WHERE authors.id = books.author_id "
            f"AND authors.owner_id = {_SETTING}))",
        )
        [warning] = [w for w in warned if " of Book " in w]
        self.assertIn(f"'authors' {reason}", warning)

    def _assert_one_step(
        self, author_policies: list[typing.Any], **kw: typing.Any
    ) -> None:
        """authors is not proven, but seeing an author means exactly that the
        rest of the path holds: the policy reads authors alone."""
        exprs, warned = _resolve(_library([_BOOK_PATH], author_policies, **kw))
        self.assertEqual(
            exprs["books"][0],
            "(EXISTS (SELECT 1 FROM authors WHERE authors.id = books.author_id))",
        )
        self.assertEqual([w for w in warned if " of Book " in w], [])

    def test_restrictive_select_policy(self) -> None:
        self._assert_one_step(
            [
                policy.Policy.from_column("owner", "id", condition_arg=_OWNER),
                policy.Policy.from_sqla(
                    expr=lambda: sql.true(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    policy_type=policy.PolicyType.restrictive,
                ),
            ]
        )

    def test_no_one_step_without_forced_rls(self) -> None:
        """The owner of authors sees every author, so reading authors under
        its policies does not check the rest of the path."""
        Base = _library(
            [_BOOK_PATH],
            [
                policy.Policy.from_column("owner", "id", condition_arg=_OWNER),
                policy.Policy.from_sqla(
                    expr=lambda: sql.true(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    policy_type=policy.PolicyType.restrictive,
                ),
            ],
        )
        Base.metadata.info["rls_modes"]["authors"] = policy.RlsMode.enable
        exprs, warned = _resolve(Base)
        # Written inline: the comparison is stated, not left to the policies.
        self.assertIn(f"authors.owner_id = {_SETTING}", exprs["books"][0])
        self.assertTrue(any(" of Book " in w for w in warned), warned)

    def test_one_step_to_the_column_compares_it(self) -> None:
        # authors grants exactly owner_id = <setting>; stating it again
        # changes no result but lets Postgres estimate from the column.
        exprs, warned = _resolve(
            _library(
                [policy.Policy.from_column("author", "owner_id", condition_arg=_OWNER)],
                [
                    policy.Policy.from_column("owner_id", condition_arg=_OWNER),
                    policy.Policy.from_sqla(
                        expr=lambda: sql.true(),
                        condition_args=[],
                        cmd=policy.Command.select,
                        policy_type=policy.PolicyType.restrictive,
                    ),
                ],
            )
        )
        self.assertEqual(
            exprs["books"][0],
            "(EXISTS (SELECT 1 FROM authors WHERE authors.id = books.author_id "
            f"AND authors.owner_id = {_SETTING}))",
        )
        self.assertEqual([w for w in warned if " of Book " in w], [])

    def test_restrictive_select_policy_with_another_permissive_policy(
        self,
    ) -> None:
        # Seeing an author no longer means the rest of the path holds.
        self._assert_unproven(
            [
                policy.Policy.from_column("owner", "id", condition_arg=_OWNER),
                policy.Policy.from_sqla(
                    expr=lambda: sql.true(),
                    condition_args=[],
                    cmd=policy.Command.select,
                    policy_type=policy.PolicyType.restrictive,
                ),
                policy.Policy.from_sqla(
                    expr=lambda: sql.column("id") == 1,
                    condition_args=[],
                    cmd=policy.Command.select,
                ),
            ],
            "has a restrictive SELECT policy",
        )

    def test_one_step_needs_the_same_bypass_clause(self) -> None:
        book = policy.Policy.from_column(
            "author", "owner", "id", condition_arg=_OWNER, allow_bypass_rls=False
        )
        exprs, warned = _resolve(
            _library(
                [book],
                [
                    policy.Policy.from_column("owner", "id", condition_arg=_OWNER),
                    policy.Policy.from_sqla(
                        expr=lambda: sql.true(),
                        condition_args=[],
                        cmd=policy.Command.select,
                        policy_type=policy.PolicyType.restrictive,
                    ),
                ],
            )
        )
        self.assertIn("authors.owner_id", exprs["books"][0])
        self.assertTrue([w for w in warned if " of Book " in w])

    def test_restrictive_path_policy(self) -> None:
        self._assert_unproven(
            [
                policy.Policy.from_column(
                    "owner",
                    "id",
                    condition_arg=_OWNER,
                    policy_type=policy.PolicyType.restrictive,
                )
            ],
            "has a restrictive SELECT policy",
        )

    def test_restrictive_write_policies_do_not_matter(self) -> None:
        Base = _library(
            [_BOOK_PATH],
            [
                policy.Policy.from_column("owner", "id", condition_arg=_OWNER),
                policy.Policy.from_sqla(
                    expr=lambda: sql.false(),
                    condition_args=[],
                    cmd=policy.Command.delete,
                    policy_type=policy.PolicyType.restrictive,
                ),
            ],
        )
        _, warned = _resolve(Base)
        self.assertEqual(warned, [])
        self.assertEqual(len(paths.path_views(Base.metadata)), 1)

    def test_external_policy(self) -> None:
        self._assert_unproven(
            [
                policy.Policy.from_column("owner", "id", condition_arg=_OWNER),
                policy.ExternalPolicy(name="legacy"),
            ],
            "has an ExternalPolicy",
        )

    def test_other_permissive_policies_do_not_matter(self) -> None:
        Base = _library(
            [_BOOK_PATH],
            [
                policy.Policy.from_column("owner", "id", condition_arg=_OWNER),
                policy.Policy.from_sqla(
                    expr=lambda: sql.true(),
                    condition_args=[],
                    cmd=policy.Command.select,
                ),
            ],
        )
        _, warned = _resolve(Base)
        self.assertEqual(warned, [])

    def test_no_path_policy(self) -> None:
        self._assert_unproven(
            [
                policy.Policy.from_sqla(
                    expr=lambda x: sql.column("owner_id") == x,
                    condition_args=[_OWNER],
                    cmd=policy.Command.all,
                )
            ],
            "has no permissive from_column, from_row or delegated_access",
        )

    def test_role_scoped_path_policy(self) -> None:
        # Not proven, since other roles see no author; but those roles see
        # no author through the inline subquery either.
        self._assert_one_step(
            [
                policy.Policy.from_column(
                    "owner", "id", condition_arg=_OWNER, roles=["app"]
                )
            ]
        )

    def test_public_role_path_policy(self) -> None:
        Base = _library(
            [_BOOK_PATH],
            [
                policy.Policy.from_column(
                    "owner", "id", condition_arg=_OWNER, roles=["public"]
                )
            ],
        )
        _, warned = _resolve(Base)
        self.assertEqual(warned, [])

    def test_write_only_path_policy(self) -> None:
        self._assert_unproven(
            [
                policy.Policy.from_column(
                    "owner", "id", condition_arg=_OWNER, cmd=policy.Command.update
                )
            ],
            "has no permissive from_column, from_row or delegated_access",
        )

    def test_other_context_value(self) -> None:
        other = policy.ConditionArg(comparator_name="other_id", type=sqlalchemy.Integer)
        self._assert_unproven(
            [policy.Policy.from_column("owner", "id", condition_arg=other)],
            "has no permissive from_column, from_row or delegated_access",
        )

    def test_other_cast(self) -> None:
        text = policy.ConditionArg(comparator_name="owner_id", type=sqlalchemy.String)
        self._assert_unproven(
            [policy.Policy.from_column("owner", "id", condition_arg=text)],
            "has no permissive from_column, from_row or delegated_access",
        )

    def test_other_rest_of_the_path(self) -> None:
        self._assert_unproven(
            [policy.Policy.from_column("id", condition_arg=_OWNER)],
            "has no permissive from_column, from_row or delegated_access",
        )

    def test_role_scoped_policies_may_rely_on_proofs(self) -> None:
        Base = _library(
            [
                policy.Policy.from_column(
                    "author", "owner", "id", condition_arg=_OWNER, roles=["app"]
                )
            ]
        )
        _, warned = _resolve(Base)
        self.assertEqual(warned, [])
        self.assertEqual(len(paths.path_views(Base.metadata)), 1)

    def test_table_without_declarations(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        links = sqlalchemy.Table(
            "links",
            Base.metadata,
            sqlalchemy.Column(
                "doc_id", sqlalchemy.ForeignKey("docs.id"), primary_key=True
            ),
            sqlalchemy.Column(
                "user_id", sqlalchemy.ForeignKey("users.id"), primary_key=True
            ),
        )
        register.table_policies(
            links,
            [
                policy.Policy.from_sqla(
                    expr=lambda x: sql.column("user_id") == x,
                    condition_args=[_OWNER],
                    cmd=policy.Command.all,
                )
            ],
        )

        class User(Base):
            __tablename__ = "users"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("id", condition_arg=_OWNER)
            ]

        class Doc(Base):
            __tablename__ = "docs"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            users = orm.relationship(User, secondary=links)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("users", "id", condition_arg=_OWNER)
            ]

        Base.models = (User, Doc)
        exprs, warned = _resolve(Base)
        # users is left out; links is read under its policies.
        self.assertEqual(
            exprs["docs"],
            [
                (
                    "(EXISTS (SELECT 1 FROM links WHERE links.doc_id = docs.id AND "
                    f"links.user_id = {_SETTING}))"
                )
            ],
        )
        self.assertIn(
            "'links' has no permissive from_column, from_row or delegated_access",
            warned[0],
        )


class TestForeignKeys(unittest.TestCase):
    """Only a key that guarantees the row exists lets a table be left out;
    the table is still proven, so it is read through the view."""

    def _assert_kept(self, **owner_fk: typing.Any) -> None:
        Base = _library([], owner_fk=owner_fk)
        exprs, warned = _resolve(Base)
        self.assertEqual(warned, [])
        [view] = paths.path_views(Base.metadata)
        self.assertEqual(
            _unchecked(view.definition),
            "SELECT users.id AS path_key FROM users WHERE users.id = " + _SETTING,
        )
        self.assertIn(view.name, exprs["authors"][0])

    def test_deferrable(self) -> None:
        self._assert_kept(deferrable=True)

    def test_initially_deferred(self) -> None:
        self._assert_kept(initially="DEFERRED")

    def test_not_valid(self) -> None:
        self._assert_kept(postgresql_not_valid=True)

    def test_no_foreign_key(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class User(Base):
            __tablename__ = "users"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("id", condition_arg=_OWNER)
            ]

        class Author(Base):
            __tablename__ = "authors"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            owner_id = sqlalchemy.Column(sqlalchemy.Integer)
            owner = orm.relationship(
                User, primaryjoin=owner_id == User.id, foreign_keys=[owner_id]
            )
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("owner", "id", condition_arg=_OWNER)
            ]

        Base.models = (User, Author)
        exprs, _ = _resolve(Base)
        self.assertIn("rls_path_users_", exprs["authors"][0])


class TestErrors(unittest.TestCase):
    def _assert_raises(self, regex: str, *path: str, **kw: typing.Any) -> None:
        Base = _library([policy.Policy.from_column(*path, condition_arg=_OWNER, **kw)])
        with self.assertRaisesRegex(ValueError, regex):
            policy.resolved_policies(Base.metadata)

    def test_unknown_relationship(self) -> None:
        self._assert_raises(
            "Author has no relationship 'publisher'", "author", "publisher", "id"
        )

    def test_unknown_column(self) -> None:
        self._assert_raises("has no column 'name'", "author", "name")

    def test_own_table(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class Person(Base):
            __tablename__ = "people"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            parent_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("people.id")
            )
            parent = orm.relationship("Person", remote_side=[id])
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("parent", "id", condition_arg=_OWNER)
            ]

        Base.models = (Person,)  # type: ignore[attr-defined]
        with self.assertRaisesRegex(ValueError, "own table"):
            policy.resolved_policies(Base.metadata)

    def test_unprotected_association_table(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        links = sqlalchemy.Table(
            "links",
            Base.metadata,
            sqlalchemy.Column("doc_id", sqlalchemy.ForeignKey("docs.id")),
            sqlalchemy.Column("user_id", sqlalchemy.ForeignKey("users.id")),
        )

        class User(Base):
            __tablename__ = "users"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("id", condition_arg=_OWNER)
            ]

        class Doc(Base):
            __tablename__ = "docs"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            users = orm.relationship(User, secondary=links)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("users", "id", condition_arg=_OWNER)
            ]

        Base.models = (User, Doc)
        with self.assertRaisesRegex(
            ValueError, "'links' of 'users' has no RLS policies"
        ):
            policy.resolved_policies(Base.metadata)

    def test_joined_inheritance_target(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class User(Base):
            __tablename__ = "users"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            __mapper_args__ = types.MappingProxyType({"polymorphic_identity": "user"})

        class Admin(User):
            __tablename__ = "admins"
            id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("users.id"), primary_key=True
            )
            __mapper_args__ = types.MappingProxyType({"polymorphic_identity": "admin"})

        class Doc(Base):
            __tablename__ = "docs"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            admin_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("admins.id")
            )
            admin = orm.relationship(Admin)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("admin", "id", condition_arg=_OWNER)
            ]

        Base.models = (User, Admin, Doc)
        with self.assertRaisesRegex(ValueError, "Admin inherits from another class"):
            policy.resolved_policies(Base.metadata)

    def test_roles_must_not_be_a_string(self) -> None:
        with self.assertRaises(TypeError):
            policy.Policy.from_column("author", "id", condition_arg=_OWNER, roles="app")  # type: ignore[arg-type]

    def test_unknown_strategy(self) -> None:
        with self.assertRaises(ValueError):
            policy.Policy.from_column(
                "author", "id", condition_arg=_OWNER, strategy="view"
            )


class _Context(pydantic.BaseModel):
    owner_id: int


class TestContextValidation(unittest.TestCase):
    def test_comparator_typo_raises(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base, context_model=_Context)
        typo = policy.ConditionArg(comparator_name="ownr_id", type=sqlalchemy.Integer)
        with self.assertRaisesRegex(ValueError, "for column \\['id'\\] .*'ownr_id'"):

            class User(Base):
                __tablename__ = "users"
                id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                    policy.Policy.from_column("id", condition_arg=typo)
                ]

    def test_path_policies_on_unmapped_tables_raise(self) -> None:
        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        table = sqlalchemy.Table(
            "t",
            Base.metadata,
            sqlalchemy.Column("id", sqlalchemy.Integer, primary_key=True),
        )
        with self.assertRaisesRegex(TypeError, "need a mapped class"):
            register.table_policies(
                table,
                [policy.Policy.from_column("id", condition_arg=_OWNER)],  # type: ignore[list-item]
            )


_AUTHOR_OWNER = policy.Policy.from_column("owner", "id", condition_arg=_OWNER)
_ANY_AUTHOR = policy.Policy.from_sqla(
    expr=lambda: sql.true(), condition_args=[], cmd=policy.Command.select, name="any"
)
_ONE_EXISTS = "(EXISTS (SELECT 1 FROM authors WHERE authors.id = books.author_id))"


class TestDelegation(unittest.TestCase):
    def _book(self, book_policy: typing.Any, author_policies: list[typing.Any]) -> str:
        exprs, warned = _resolve(_library([book_policy], author_policies))
        self.assertEqual([w for w in warned if " of Book " in w], [])
        return exprs["books"][0]

    def test_paths_of_the_related_table_are_expanded(self) -> None:
        """Every permissive policy of authors is a path: the delegation is
        written as that path followed from books, through the view."""
        delegated = self._book(
            policy.Policy.delegated_access("author"), [_AUTHOR_OWNER]
        )
        self.assertEqual(delegated, self._book(_BOOK_PATH, [_AUTHOR_OWNER]))
        self.assertIn("rls_path_authors_", delegated)

    def test_another_permissive_policy_is_one_exists(self) -> None:
        self.assertEqual(
            self._book(
                policy.Policy.delegated_access("author"), [_AUTHOR_OWNER, _ANY_AUTHOR]
            ),
            _ONE_EXISTS,
        )

    def test_bypass_clause_of_the_related_table_is_kept(self) -> None:
        exprs, _ = _resolve(
            _library(
                [policy.Policy.delegated_access("author", allow_bypass_rls=False)],
                [_AUTHOR_OWNER],
            )
        )
        self.assertEqual(exprs["books"], [_ONE_EXISTS.removeprefix("(")[:-1]])

    def test_inline_is_one_exists(self) -> None:
        self.assertEqual(
            self._book(
                policy.Policy.delegated_access("author", strategy="inline"),
                [_AUTHOR_OWNER],
            ),
            _ONE_EXISTS,
        )

    def test_via_follows_one_policy(self) -> None:
        """Through the owner policy only: the path the policy would spell
        out, even though authors has another permissive policy."""
        self.assertEqual(
            self._book(
                policy.Policy.delegated_access("author", via=_AUTHOR_OWNER),
                [_AUTHOR_OWNER, _ANY_AUTHOR],
            ),
            self._book(_BOOK_PATH, [_AUTHOR_OWNER, _ANY_AUTHOR]),
        )

    def test_via_of_a_delegation(self) -> None:
        """Chapters reach the owner through the book's delegation to its
        author, which joins the paths."""

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class User(Base):
            __tablename__ = "users"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("id", condition_arg=_OWNER)
            ]

        class Book(Base):
            __tablename__ = "books"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            owner_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("users.id")
            )
            owner = orm.relationship(User)
            by_owner = policy.Policy.delegated_access("owner")
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                by_owner,
                _ANY_AUTHOR,
            ]

        class Chapter(Base):
            __tablename__ = "chapters"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            book_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("books.id")
            )
            book = orm.relationship(Book)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.delegated_access("book", via=Book.by_owner)
            ]

        Base.models = (User, Book, Chapter)  # type: ignore[attr-defined]
        exprs, warned = _resolve(Base)
        self.assertEqual(warned, [])
        self.assertEqual(exprs["books"][0], f"books.owner_id = {_SETTING}")
        self.assertIn("rls_path_books_", exprs["chapters"][0])

    def test_related_table_without_forced_rls_is_one_exists(self) -> None:
        """Its owner sees every author, so its paths do not say which
        authors are visible."""
        Base = _library([policy.Policy.delegated_access("author")], [_AUTHOR_OWNER])
        Base.metadata.info["rls_modes"]["authors"] = policy.RlsMode.enable
        exprs, _ = _resolve(Base)
        self.assertEqual(exprs["books"][0], _ONE_EXISTS)

    def test_via_of_a_delegation_keeps_the_bypass_of_the_related_table(
        self,
    ) -> None:
        """Chapters have no bypass clause, but the users that Book.by_owner
        delegates to are visible in bypass_rls sessions: the users are read
        under their policies rather than compared with the context."""

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)

        class User(Base):
            __tablename__ = "users"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("id", condition_arg=_OWNER)
            ]

        class Book(Base):
            __tablename__ = "books"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            owner_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("users.id")
            )
            owner = orm.relationship(User)
            by_owner = policy.Policy.delegated_access("owner")
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [by_owner]

        class Chapter(Base):
            __tablename__ = "chapters"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            book_id = sqlalchemy.Column(
                sqlalchemy.Integer, sqlalchemy.ForeignKey("books.id")
            )
            book = orm.relationship(Book)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.delegated_access(
                    "book", via=Book.by_owner, allow_bypass_rls=False
                )
            ]

        Base.models = (User, Book, Chapter)  # type: ignore[attr-defined]
        exprs, _ = _resolve(Base)
        # Books themselves still compare: both have the bypass clause.
        self.assertEqual(exprs["books"][0], f"books.owner_id = {_SETTING}")
        self.assertNotIn("current_setting", exprs["chapters"][0])
        self.assertIn("FROM books JOIN users", exprs["chapters"][0])

    def test_association_table_with_link_policies(self) -> None:
        """link_policies=True adds policies to the association table that
        its declared policies do not show."""

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base)
        memberships = sqlalchemy.Table(
            "memberships",
            Base.metadata,
            sqlalchemy.Column(
                "group_id", sqlalchemy.ForeignKey("groups.id"), primary_key=True
            ),
            sqlalchemy.Column(
                "user_id", sqlalchemy.ForeignKey("users.id"), primary_key=True
            ),
        )

        class User(Base):
            __tablename__ = "users"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.from_column("id", condition_arg=_OWNER)
            ]

        class Group(Base):
            __tablename__ = "groups"
            id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
            members = orm.relationship(User, secondary=memberships)
            __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                policy.Policy.delegated_access("members", link_policies=True)
            ]

        metadata = Base.metadata
        users = typing.cast(sqlalchemy.Table, User.__table__)
        self.assertTrue(paths._gets_link_policies(memberships, metadata))
        self.assertFalse(paths._gets_link_policies(users, metadata))
        policy.resolved_policies(metadata)
        self.assertTrue(paths._gets_link_policies(memberships, metadata))
        self.assertIsNotNone(Group)

    def _assert_via_raises(
        self,
        regex: str,
        via: typing.Any,
        author_policies: list[typing.Any],
        **kw: typing.Any,
    ) -> None:
        Base = _library(
            [policy.Policy.delegated_access("author", via=via, **kw)], author_policies
        )
        with self.assertRaisesRegex(ValueError, regex):
            policy.resolved_policies(Base.metadata)

    def test_via_must_be_declared_on_the_related_model(self) -> None:
        other = policy.Policy.from_column("owner", "id", condition_arg=_OWNER)
        self._assert_via_raises(
            "via= must be one of the policies declared on Author",
            other,
            [_AUTHOR_OWNER],
        )

    def test_via_must_be_permissive_select(self) -> None:
        for kw in (
            {"policy_type": policy.PolicyType.restrictive},
            {"cmd": policy.Command.update},
        ):
            with self.subTest(**kw):
                via = policy.Policy.from_column(
                    "owner", "id", condition_arg=_OWNER, **kw
                )
                self._assert_via_raises("permissive SELECT or ALL", via, [via])

    def test_via_must_apply_to_the_policy_roles(self) -> None:
        via = policy.Policy.from_column(
            "owner", "id", condition_arg=_OWNER, roles=["app"]
        )
        self._assert_via_raises("fewer roles", via, [via])
        Base = _library(
            [policy.Policy.delegated_access("author", via=via, roles=["app"])], [via]
        )
        policy.resolved_policies(Base.metadata)

    def test_declaration_errors(self) -> None:
        with self.assertRaisesRegex(TypeError, "the name of a column last"):
            policy.Policy.from_column(condition_arg=_OWNER)
        with self.assertRaisesRegex(TypeError, "at least one relationship"):
            policy.Policy.delegated_access()
        with self.assertRaisesRegex(TypeError, "via must be a policy declared"):
            policy.Policy.delegated_access("author", via=_ANY_AUTHOR)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "link_policies cannot be combined"):
            policy.Policy.delegated_access(
                "author", via=_AUTHOR_OWNER, link_policies=True
            )

    def test_comparator_names_of_via(self) -> None:
        delegated = policy.Policy.delegated_access("author", via=_AUTHOR_OWNER)
        self.assertEqual(delegated.comparator_names, ("owner_id",))
        Base = _library([delegated], [_AUTHOR_OWNER])
        [resolved] = policy.resolved_policies(Base.metadata)["books"]
        assert isinstance(resolved, policy.Policy)
        self.assertEqual(resolved.comparator_names, ("owner_id",))


if __name__ == "__main__":
    unittest.main()


_BYPASS = (
    "(SELECT CAST(nullif(current_setting('rls.bypass_rls', true), '') AS BOOLEAN))"
)
_OWNER_SET = "(SELECT nullif(current_setting('rls.owner_id', true), '') IS NOT NULL)"
_REGION = policy.ConditionArg(comparator_name="region", type=sqlalchemy.String)


class TestContextGuard(unittest.TestCase):
    """Each term that reads context values is skipped when the session sets
    none of them."""

    def _books(self, book_policies: list[typing.Any], **kw: typing.Any) -> list[str]:
        Base = _library(book_policies, **kw)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", paths.PathPolicyWarning)
            resolved = policy.resolved_policies(Base.metadata)["books"]
        return [
            " ".join(p.expr.split()) for p in resolved if isinstance(p, policy.Policy)
        ]

    def test_a_comparison_has_no_guard(self) -> None:
        """It grants nothing without the value anyway, and has nothing to
        skip."""
        (expr,) = self._books(
            [policy.Policy.from_column("author_id", condition_arg=_OWNER)]
        )
        self.assertEqual(expr, f"{_BYPASS} OR books.author_id = {_SETTING}")
        (expr,) = self._books(
            [
                policy.Policy.from_row(
                    where=lambda Book, owner: (
                        (Book.author_id == owner) & Book.published
                    ),
                    condition_args=[_OWNER],
                )
            ]
        )
        self.assertEqual(_guards(expr), [])

    def test_without_bypass_it_comes_first(self) -> None:
        (expr,) = self._books(
            [
                policy.Policy.from_row(
                    where=lambda Book, region: Book.published & (region == "x"),
                    condition_args=[_REGION],
                    allow_bypass_rls=False,
                )
            ]
        )
        self.assertEqual(
            expr,
            "(SELECT nullif(current_setting('rls.region', true), '') IS NOT NULL)"
            " AND (SELECT CAST(nullif(current_setting('rls.region', true), '')"
            " AS VARCHAR)) = 'x' AND books.published",
        )

    def test_after_the_privilege_checks_and_before_the_subquery(self) -> None:
        (expr,) = self._books([_BOOK_PATH])
        self.assertEqual(_guards(expr), [["owner_id"]])
        self.assertEqual(len(_checks(expr)), 2)
        guard = expr.index(_OWNER_SET)
        self.assertGreater(guard, expr.rindex("rls_require_select_"))
        self.assertLess(guard, expr.index("EXISTS"))

    def test_one_guard_reads_every_value_of_the_term(self) -> None:
        (expr,) = self._books(
            [
                policy.Policy.from_row(
                    policy.Step(
                        "author",
                        where=lambda Author, region: Author.role == region,
                        condition_args=[_REGION],
                    ),
                    "owner",
                    where=lambda User, owner, region: (
                        (User.id == owner) & (region != "")
                    ),
                    condition_args=[_OWNER, _REGION],
                )
            ]
        )
        # Each value once, in the path's order.
        self.assertEqual(_guards(expr), [["region", "owner_id"]])
        self.assertIn(
            "(SELECT nullif(current_setting('rls.region', true), '') IS NOT NULL"
            " OR nullif(current_setting('rls.owner_id', true), '') IS NOT NULL)",
            expr,
        )

    def test_session_only_row_policy(self) -> None:
        (expr,) = self._books(
            [
                policy.Policy.from_row(
                    where=lambda _, region: region == "admin",
                    condition_args=[_REGION],
                )
            ]
        )
        self.assertEqual(_guards(expr), [["region"]])

    def test_no_guard_without_context_values(self) -> None:
        (expr,) = self._books(
            [policy.Policy.from_row(where=lambda Book: Book.published)]
        )
        self.assertEqual(expr, f"{_BYPASS} OR books.published")

    def test_unexpanded_delegation_has_no_guard(self) -> None:
        """The related table's policies decide, whatever they read."""
        (expr,) = self._books(
            [policy.Policy.delegated_access("author")],
            author_policies=[_AUTHOR_OWNER, _ANY_AUTHOR],
        )
        self.assertEqual(_guards(expr), [])
        self.assertEqual(expr, f"{_BYPASS} OR {_ONE_EXISTS}")

    def test_expanded_delegation_is_guarded_by_its_terms(self) -> None:
        (expr,) = self._books(
            [policy.Policy.delegated_access("author")],
            author_policies=[_AUTHOR_OWNER],
        )
        self.assertEqual(_guards(expr), [["owner_id"]])

    def test_each_term_has_its_own_guard(self) -> None:
        by_region = policy.Policy.from_row(
            where=lambda Author, region: Author.role == region,
            condition_args=[_REGION],
            cmd=policy.Command.select,
        )
        (expr,) = self._books(
            [policy.Policy.delegated_access("author")],
            author_policies=[_AUTHOR_OWNER, by_region],
        )
        self.assertEqual(sorted(_guards(expr)), [["owner_id"], ["region"]])

    def test_delegation_with_a_step_on_context_values(self) -> None:
        (expr,) = self._books(
            [
                policy.Policy.delegated_access(
                    policy.Step(
                        "author",
                        where=lambda Author, region: Author.role == region,
                        condition_args=[_REGION],
                    )
                )
            ],
            author_policies=[_AUTHOR_OWNER, _ANY_AUTHOR],
        )
        self.assertEqual(_guards(expr), [["region"]])

    def test_with_check(self) -> None:
        Base = _library(
            [
                policy.Policy.from_column(
                    "author",
                    "owner",
                    "id",
                    condition_arg=_OWNER,
                    with_check=policy.Policy.from_row(
                        where=lambda Book, region: Book.published & (region == "x"),
                        condition_args=[_REGION],
                    ),
                )
            ]
        )
        (resolved,) = policy.resolved_policies(Base.metadata)["books"]
        assert isinstance(resolved, policy.Policy)
        assert resolved.check_expr is not None
        self.assertEqual(_guards(resolved.expr), [["owner_id"]])
        self.assertEqual(_guards(resolved.check_expr), [["region"]])

    def test_from_sqla_has_no_guard(self) -> None:
        (expr,) = self._books(
            [
                policy.Policy.from_sqla(
                    expr=lambda owner: sql.column("author_id") == owner,
                    condition_args=[_OWNER],
                    cmd=policy.Command.all,
                )
            ]
        )
        self.assertEqual(expr, f"{_BYPASS} OR author_id = {_SETTING}")
