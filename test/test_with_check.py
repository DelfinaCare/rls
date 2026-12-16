"""``with_check`` on path policies: a different condition for the rows an
``UPDATE`` or ``ALL`` policy writes (``WITH CHECK``) than for the rows it
reads (``USING``)."""

import typing
import unittest

import sqlalchemy
from sqlalchemy import orm

from rls import paths
from rls import policy
from rls import register
from test import test_conditions
from test import test_paths

Step = policy.Step
_OWNER = test_paths._OWNER
_SETTING = test_paths._SETTING
_ROLE = test_conditions._ROLE


def _published_path(**kw: typing.Any) -> typing.Any:
    """Books of the session's authors, if published."""
    return policy.Policy.from_column(
        Step(where=lambda Book: Book.published),
        "author",
        "owner",
        "id",
        condition_arg=_OWNER,
        **kw,
    )


def _resolved(book_policies: list[typing.Any]) -> list[policy.Policy]:
    Base = test_paths._library(book_policies)
    test_paths._resolve(Base)
    return [
        p
        for p in policy.resolved_policies(Base.metadata)["books"]
        if isinstance(p, policy.Policy)
    ]


def _check(p: policy.Policy) -> str:
    assert p.check_expr is not None
    return test_paths._expr(p.model_copy(update={"expr": p.check_expr}))


class TestSql(unittest.TestCase):
    def test_check_is_the_with_check_path(self) -> None:
        (resolved,) = _resolved(
            [
                policy.Policy.from_column(
                    "author",
                    "owner",
                    "id",
                    condition_arg=_OWNER,
                    with_check=_published_path(),
                )
            ]
        )
        self.assertNotIn("published", test_paths._expr(resolved))
        self.assertIn("books.published", _check(resolved))
        rendered = " ".join(resolved.render_policy("books").text.split())
        self.assertIn(" WITH CHECK (", rendered)
        self.assertIn("books.published", rendered.split(" WITH CHECK ")[1])

    def test_update_checks_with_the_check_only(self) -> None:
        (resolved,) = _resolved(
            [
                policy.Policy.from_column(
                    "author_id",
                    condition_arg=_OWNER,
                    cmd=policy.Command.update,
                    with_check=policy.Policy.from_row(
                        where=lambda Book: Book.published
                    ),
                )
            ]
        )
        rendered = " ".join(resolved.render_policy("books").text.split())
        using, check = rendered.split(" WITH CHECK ")
        self.assertIn(f"books.author_id = {_SETTING}", using)
        self.assertNotIn("author_id", check)
        self.assertIn("books.published", check)

    def test_all_checks_hold(self) -> None:
        (resolved,) = _resolved(
            [
                policy.Policy.from_column(
                    "author_id",
                    condition_arg=_OWNER,
                    with_check=[
                        policy.Policy.from_column("author_id", condition_arg=_OWNER),
                        policy.Policy.from_row(where=lambda Book: Book.published),
                    ],
                )
            ]
        )
        self.assertEqual(
            _check(resolved),
            f"books.author_id = {_SETTING} AND books.published",
        )

    def test_the_name_depends_on_the_check(self) -> None:
        plain, checked = _resolved(
            [
                policy.Policy.from_column("author_id", condition_arg=_OWNER),
                policy.Policy.from_column(
                    "author_id",
                    condition_arg=_OWNER,
                    with_check=policy.Policy.from_row(
                        where=lambda Book: Book.published
                    ),
                ),
            ]
        )
        self.assertEqual(plain.expr, checked.expr)
        self.assertNotEqual(plain.name, checked.name)
        self.assertEqual(plain.name.rsplit("_", 1)[0], checked.name.rsplit("_", 1)[0])

    def test_comparator_names_include_the_check(self) -> None:
        declared = policy.Policy.from_column(
            "author_id",
            condition_arg=_OWNER,
            with_check=policy.Policy.from_row(
                where=lambda _, role: role == "editor", condition_args=[_ROLE]
            ),
        )
        self.assertEqual(declared.comparator_names, ("owner_id", "role"))
        (resolved,) = _resolved([declared])
        self.assertEqual(resolved.comparator_names, ("owner_id", "role"))

    def test_views_of_the_check(self) -> None:
        """A check path is planned like any path: through the view of the
        tables it proves."""
        Base = test_paths._library(
            [
                policy.Policy.from_column(
                    "author_id", condition_arg=_OWNER, with_check=test_paths._BOOK_PATH
                )
            ]
        )
        _, warned = test_paths._resolve(Base)
        self.assertEqual(warned, [])
        self.assertEqual(len(test_conditions._views(Base)), 1)
        (resolved,) = [
            p
            for p in policy.resolved_policies(Base.metadata)["books"]
            if isinstance(p, policy.Policy)
        ]
        self.assertIn("rls_path_authors", _check(resolved))

    def test_tables_read_by_the_check(self) -> None:
        declared = policy.Policy.from_column(
            "author_id",
            condition_arg=_OWNER,
            with_check=policy.Policy.from_column(
                "author", "owner", "id", condition_arg=_OWNER, strategy="inline"
            ),
        )
        Base = test_paths._library([declared])
        test_paths._resolve(Base)
        mapper = Base.models[2].__mapper__
        self.assertEqual(declared.referenced_tables(mapper), set())
        self.assertEqual(declared.check_referenced_tables(mapper), {"authors", "users"})

    def test_a_check_via_a_role_scoped_policy(self) -> None:
        """A check applies to the outer policy's roles, so delegating
        through a policy of those roles resolves."""
        author_policy = policy.Policy.from_column(
            "owner", "id", condition_arg=_OWNER, roles=["app"]
        )
        declared = policy.Policy.from_column(
            "author_id",
            condition_arg=_OWNER,
            roles=["app"],
            with_check=policy.Policy.delegated_access("author", via=author_policy),
        )
        Base = test_paths._library([declared], [author_policy])
        (resolved,) = [
            p
            for p in policy.resolved_policies(Base.metadata)["books"]
            if isinstance(p, policy.Policy)
        ]
        self.assertIn("authors", _check(resolved))

    def test_a_session_policy_with_a_check_is_not_shared(self) -> None:
        """Books' admin policy only lets admins write published books, so
        authors' admin policy grants more: it stays in the expansion."""
        delegate = policy.Policy.delegated_access("author")
        admin = policy.Policy.from_row(
            where=lambda _, role: role == "admin",
            condition_args=[_ROLE],
            name="admin",
            with_check=policy.Policy.from_row(where=lambda Book: Book.published),
        )
        exprs, warned = test_paths._resolve(
            test_paths._library(
                [delegate, admin],
                [test_conditions._AUTHOR_OWNER, test_conditions._admin()],
            )
        )
        self.assertEqual(warned, [])
        self.assertIn(f"{test_conditions._ROLE_SETTING} = 'admin'", exprs["books"][0])

    def test_a_session_policy_with_a_check_is_shared_for_reads(self) -> None:
        """For SELECT, books' admin policy grants admins every book, whatever
        its check: authors' admin policy grants nothing more."""
        delegate = policy.Policy.delegated_access("author", cmd=policy.Command.select)
        admin = policy.Policy.from_row(
            where=lambda _, role: role == "admin",
            condition_args=[_ROLE],
            name="admin",
            with_check=policy.Policy.from_row(where=lambda Book: Book.published),
        )
        exprs, warned = test_paths._resolve(
            test_paths._library(
                [delegate, admin],
                [test_conditions._AUTHOR_OWNER, test_conditions._admin()],
            )
        )
        self.assertEqual(warned, [])
        self.assertNotIn(
            f"{test_conditions._ROLE_SETTING} = 'admin'", exprs["books"][0]
        )

    def test_a_check_of_a_read_table_is_ignored(self) -> None:
        """Authors are read with their policies' USING only, so their admin
        policy's check does not keep it from being shared."""
        delegate = policy.Policy.delegated_access("author")
        author_admin = policy.Policy.from_row(
            where=lambda _, role: role == "admin",
            condition_args=[_ROLE],
            name="admin",
            with_check=policy.Policy.from_row(
                where=lambda Author: Author.role == "editor"
            ),
        )
        exprs, warned = test_paths._resolve(
            test_paths._library(
                [delegate, test_conditions._admin()],
                [test_conditions._AUTHOR_OWNER, author_admin],
            )
        )
        self.assertEqual(warned, [])
        self.assertNotIn(
            f"{test_conditions._ROLE_SETTING} = 'admin'", exprs["books"][0]
        )


def _owned(
    author_policies: list[typing.Any], book_policies: list[typing.Any]
) -> typing.Any:
    """Authors and books each have an owner, and refer to each other."""

    class Base(orm.DeclarativeBase):
        pass

    register.base_wrapper(Base)

    class Author(Base):
        __tablename__ = "authors"
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        owner_id = sqlalchemy.Column(sqlalchemy.Integer)
        books = orm.relationship("Book", viewonly=True)
        __rls_policies__ = author_policies

    class Book(Base):
        __tablename__ = "books"
        id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
        author_id = sqlalchemy.Column(
            sqlalchemy.Integer, sqlalchemy.ForeignKey("authors.id")
        )
        owner_id = sqlalchemy.Column(sqlalchemy.Integer)
        author = orm.relationship(Author, viewonly=True)
        __rls_policies__ = book_policies

    Base.models = (Author, Book)  # type: ignore[attr-defined]
    return Base


def _owner(*path: str, **kw: typing.Any) -> typing.Any:
    return policy.Policy.from_column(
        *path, "owner_id", condition_arg=_OWNER, strategy="inline", **kw
    )


class TestRecursion(unittest.TestCase):
    """Postgres evaluates a WITH CHECK only on the rows written to its own
    table: the tables it reads apply their USING."""

    def test_checks_that_read_each_other(self) -> None:
        Base = _owned(
            [_owner(with_check=_owner("books"))],
            [_owner(with_check=_owner("author"))],
        )
        resolved = policy.resolved_policies(Base.metadata)
        (author_policy,) = resolved["authors"]
        assert isinstance(author_policy, policy.Policy)
        self.assertIn("FROM books", _check(author_policy))

    def test_a_check_read_back_by_using(self) -> None:
        Base = _owned([_owner(with_check=_owner("books"))], [_owner("author")])
        with self.assertRaisesRegex(ValueError, "with_check.*'authors'.*back"):
            test_paths._resolve(Base)


class TestValidation(unittest.TestCase):
    _CHECK = policy.Policy.from_row(where=lambda Book: Book.published)

    def test_commands(self) -> None:
        for cmd in (
            policy.Command.select,
            policy.Command.insert,
            policy.Command.delete,
        ):
            with (
                self.subTest(cmd=cmd),
                self.assertRaisesRegex(TypeError, "cannot have with_check"),
            ):
                policy.Policy.from_column(
                    "author_id", condition_arg=_OWNER, cmd=cmd, with_check=self._CHECK
                )

    def test_every_declaration(self) -> None:
        for declare in (
            lambda **kw: policy.Policy.from_column(
                "author_id", condition_arg=_OWNER, **kw
            ),
            lambda **kw: policy.Policy.from_row(
                where=lambda Book: Book.published, **kw
            ),
            lambda **kw: policy.Policy.delegated_access("author", **kw),
        ):
            declared = declare(with_check=self._CHECK)
            assert isinstance(declared, paths._PathPolicy)
            self.assertEqual(declared.with_check, (self._CHECK,))
            with self.assertRaisesRegex(TypeError, "cannot have with_check"):
                declare(cmd=policy.Command.select, with_check=self._CHECK)

    def test_empty(self) -> None:
        with self.assertRaisesRegex(TypeError, "must not be empty"):
            policy.Policy.from_column("author_id", condition_arg=_OWNER, with_check=[])

    def test_only_path_policies(self) -> None:
        sqla = policy.Policy.from_sqla(
            expr=lambda: sqlalchemy.true(), condition_args=[], cmd=policy.Command.all
        )
        with self.assertRaisesRegex(TypeError, "Policy.from_column"):
            policy.Policy.from_column(
                "author_id",
                condition_arg=_OWNER,
                with_check=typing.cast(typing.Any, sqla),
            )

    def test_settings_of_the_check(self) -> None:
        def check(**kw: typing.Any) -> typing.Any:
            return policy.Policy.from_row(where=lambda Book: Book.published, **kw)

        settings: list[tuple[dict[str, typing.Any], str]] = [
            ({"cmd": policy.Command.update}, "cmd"),
            ({"policy_type": policy.PolicyType.restrictive}, "policy_type"),
            ({"roles": ["app"]}, "roles"),
            ({"name": "published"}, "name"),
            ({"with_check": self._CHECK}, "with_check"),
        ]
        for kw, what in settings:
            with (
                self.subTest(what=what),
                self.assertRaisesRegex(TypeError, f"declare it without {what}"),
            ):
                policy.Policy.from_column(
                    "author_id", condition_arg=_OWNER, with_check=check(**kw)
                )
        with self.assertRaisesRegex(TypeError, "declare it without link_policies"):
            policy.Policy.from_column(
                "author_id",
                condition_arg=_OWNER,
                with_check=policy.Policy.delegated_access("author", link_policies=True),
            )

    def test_bypass(self) -> None:
        with self.assertRaisesRegex(TypeError, "same allow_bypass_rls"):
            policy.Policy.from_column(
                "author_id",
                condition_arg=_OWNER,
                with_check=policy.Policy.from_row(
                    where=lambda Book: Book.published, allow_bypass_rls=False
                ),
            )
        declared = policy.Policy.from_column(
            "author_id",
            condition_arg=_OWNER,
            allow_bypass_rls=False,
            with_check=policy.Policy.from_row(
                where=lambda Book: Book.published, allow_bypass_rls=False
            ),
        )
        (resolved,) = _resolved([declared])
        assert resolved.check_expr is not None
        self.assertNotIn("bypass_rls", resolved.check_expr)


if __name__ == "__main__":
    unittest.main()
