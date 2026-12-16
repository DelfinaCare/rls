"""Conditions on the rows of a path (``Step``) and ``Policy.from_row``: how
they are declared, validated, written and used in proofs."""

import typing
import unittest

import pydantic
import sqlalchemy
from sqlalchemy import orm
from sqlalchemy import sql

from rls import paths
from rls import policy
from rls import register
from test import test_paths

Step = policy.Step
_ROLE = policy.ConditionArg(comparator_name="role", type=sqlalchemy.String)
_ROLE_SETTING = (
    "(SELECT CAST(nullif(current_setting('rls.role', true), '') AS VARCHAR))"
)
_AUTHOR_OWNER = policy.Policy.from_column(
    "owner", "id", condition_arg=test_paths._OWNER
)


def _admin(cmd: policy.Command = policy.Command.all) -> typing.Any:
    return policy.Policy.from_row(
        where=lambda _, role: role == "admin",
        condition_args=[_ROLE],
        cmd=cmd,
        name="admin",
    )


def _views(Base: typing.Any) -> dict[str, str]:
    return {
        view.name: " ".join(view.definition.split())
        for view in paths.path_views(Base.metadata)
    }


class TestDeclarations(unittest.TestCase):
    def test_step_needs_a_relationship_or_a_where(self) -> None:
        with self.assertRaisesRegex(TypeError, "needs a where"):
            Step()
        with self.assertRaisesRegex(TypeError, "condition_args needs a where"):
            Step("author", condition_args=[test_paths._OWNER])

    def test_where_takes_the_model_and_the_condition_args(self) -> None:
        with self.assertRaisesRegex(TypeError, "takes 2 arguments"):
            Step(where=lambda Model: Model.id == 1, condition_args=[test_paths._OWNER])

    def test_condition_args_are_condition_args(self) -> None:
        with self.assertRaisesRegex(TypeError, "ConditionArg"):
            Step(where=lambda Model, x: Model.id == x, condition_args=["owner_id"])  # type: ignore[list-item]

    def test_step_without_relationship_only_first(self) -> None:
        with self.assertRaisesRegex(TypeError, "only allowed first"):
            policy.Policy.from_column(
                "author",
                Step(where=lambda Author: Author.role == "x"),
                "id",
                condition_arg=test_paths._OWNER,
            )

    def test_from_column_ends_with_a_column(self) -> None:
        with self.assertRaisesRegex(TypeError, "name of a column last"):
            policy.Policy.from_column(Step("author"), condition_arg=test_paths._OWNER)  # type: ignore[arg-type]

    def test_delegated_access_needs_a_relationship(self) -> None:
        with self.assertRaisesRegex(TypeError, "at least one relationship"):
            policy.Policy.delegated_access(Step(where=lambda Book: Book.published))

    def test_link_policies_without_conditions(self) -> None:
        with self.assertRaisesRegex(ValueError, "link_policies"):
            policy.Policy.delegated_access(
                Step("tags", where=lambda Tag: Tag.id > 0), link_policies=True
            )

    def test_comparator_names(self) -> None:
        p = policy.Policy.from_column(
            Step(
                "author",
                where=lambda Author, role: Author.role == role,
                condition_args=[_ROLE],
            ),
            "owner_id",
            condition_arg=test_paths._OWNER,
        )
        self.assertEqual(p.comparator_names, ("owner_id", "role"))
        self.assertEqual(_admin().comparator_names, ("role",))

    def test_context_validation_reads_condition_args(self) -> None:
        class Context(pydantic.BaseModel):
            owner_id: int

        class Base(orm.DeclarativeBase):
            pass

        register.base_wrapper(Base, context_model=Context)
        with self.assertRaisesRegex(ValueError, "'role'"):

            class User(Base):
                __tablename__ = "users"
                id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                __rls_policies__: typing.ClassVar[list[typing.Any]] = [_admin()]


def _first(a: typing.Any, b: typing.Any) -> typing.Any:
    return a and b


class TestValidation(unittest.TestCase):
    """A ``where`` can only read its own row's columns, literals and its
    ``condition_args``: it may be evaluated in a view that bypasses RLS."""

    def _assert_raises(self, regex: str, where: typing.Any, args=()) -> None:
        Base = test_paths._library(
            [policy.Policy.from_row(where=where, condition_args=args)]
        )
        with self.assertRaisesRegex(ValueError, regex):
            policy.resolved_policies(Base.metadata)

    def test_python_and_drops_a_condition(self) -> None:
        """``a and b`` is ``a`` when ``bool(a)`` is False, as for a
        comparison of two different expressions: the second condition would
        be silently lost, whichever holds the condition_args."""
        for where, args in (
            (
                lambda Book, owner: (Book.author_id == owner) and Book.published,
                [test_paths._OWNER],
            ),
            (lambda Book: (Book.published == True) and (Book.id == 3), []),
            (lambda Book: (Book.id != 3) or (Book.published == True), []),
            (lambda Book: 1 < Book.id < 3, []),
            (lambda Book: not Book.published, []),
            (lambda Book: (Book.id == 3) if Book.published else sql.false(), []),
            (lambda Book: sql.true() if Book.published else (Book.id == 3), []),
        ):
            with self.subTest(where=where):
                self._assert_raises(
                    "Python's and, or, not|Python bool|is not defined in a where",
                    where,
                    args,
                )

    def test_python_and_in_a_helper(self) -> None:
        def both(book: typing.Any, owner: typing.Any, role: typing.Any) -> typing.Any:
            return _first(book.author_id == owner, book.published == role)

        self._assert_raises("Python's and, or, not", both, [test_paths._OWNER, _ROLE])

    def test_python_branching_outside_the_condition(self) -> None:
        """Plain Python on values that are not SQL expressions is fine,
        such as a where chosen by a factory or a closure flag."""

        def where_for(published: bool) -> typing.Any:
            if published:
                return lambda Book: Book.published
            return lambda Book: sql.true()

        flag = True
        for where in (
            where_for(True),
            where_for(False),
            lambda Book: Book.id == 3 if flag else Book.id == 4,
        ):
            with self.subTest(where=where):
                policy.resolved_policies(
                    test_paths._library([policy.Policy.from_row(where=where)]).metadata
                )

    def test_unused_condition_arg(self) -> None:
        self._assert_raises(
            r"does not use condition_args \['role'\]",
            lambda Book, owner, role: Book.author_id == owner,
            [test_paths._OWNER, _ROLE],
        )

    def test_python_bool(self) -> None:
        self._assert_raises("Python bool", lambda Book: True)

    def test_other_table(self) -> None:
        Base = test_paths._library([])
        User = Base.models[0]
        Base = test_paths._library(
            [policy.Policy.from_row(where=lambda Book: User.id == 1)]
        )
        with self.assertRaisesRegex(ValueError, "may only read columns of 'books'"):
            policy.resolved_policies(Base.metadata)

    def test_subquery(self) -> None:
        users = sql.table("users", sql.column("id"))
        self._assert_raises(
            "ScalarSelect|Select|Exists",
            lambda Book: Book.author_id.in_(sqlalchemy.select(users.c.id)),
        )

    def test_sql_text(self) -> None:
        self._assert_raises(
            "ColumnClause|TextClause",
            lambda Book: sql.literal_column("true", sqlalchemy.Boolean),
        )

    def test_qualified_function(self) -> None:
        """``func.app.abs`` is whatever ``app.abs`` is, not the
        builtin."""
        self._assert_raises(
            r"call to abs\(\) \(app.abs",
            lambda Book: sql.func.app.abs(Book.id) == 1,
        )

    def test_custom_operator(self) -> None:
        self._assert_raises(
            "custom_op",
            lambda Book: Book.id.bool_op("OPERATOR(app.===)")(1),
        )
        self._assert_raises("custom_op|@@@", lambda Book: Book.id.op("@@@")(1) == 1)

    def test_bind_expression(self) -> None:
        """A type's bind_expression is only added when the bind is
        compiled, so it is not checked like the rest: it could read another
        table, from a view that bypasses its policies."""
        self._assert_raises(
            "wraps it in SQL|TypeCoerce",
            lambda Book: Book.id == sqlalchemy.literal(1, _OtherTableId()),
        )
        self._assert_raises(
            "wraps it in SQL|TypeCoerce",
            lambda Book: Book.published == sqlalchemy.literal("x", _UpperInSql()),
        )
        self._assert_raises(
            "wraps it in SQL|TypeCoerce",
            lambda Book: (
                Book.id
                == sqlalchemy.type_coerce(sqlalchemy.literal(1), _OtherTableId())
            ),
        )
        self._assert_raises(
            "wraps it in SQL|TypeCoerce",
            lambda Book: (
                Book.id
                == sqlalchemy.literal(
                    1, sqlalchemy.Integer().with_variant(_OtherTableId(), "postgresql")
                )
            ),
        )

    def test_callable_bind(self) -> None:
        self._assert_raises(
            "callable value",
            lambda Book: Book.id.in_(
                sqlalchemy.bindparam("ids", callable_=lambda: [1], expanding=True)
            ),
        )

    def test_functions(self) -> None:
        self._assert_raises(
            r"call to random\(\)", lambda Book: sql.func.random() > Book.id
        )
        exprs, _ = test_paths._resolve(
            test_paths._library(
                [
                    policy.Policy.from_row(
                        where=lambda Book: sql.func.coalesce(Book.published, False)
                    )
                ]
            )
        )
        self.assertEqual(exprs["books"], ["coalesce(books.published, false)"])

    def test_where_errors(self) -> None:
        self._assert_raises("its where raised AttributeError", lambda Book: Book.title)

    def test_not_boolean(self) -> None:
        self._assert_raises("boolean expression", lambda Book: Book.id)


class TestFromRow(unittest.TestCase):
    def test_comparison_is_from_column(self) -> None:
        """``from_row`` comparing the last row's column with a condition_arg is
        written like ``from_column``."""
        row = policy.Policy.from_row(
            "author",
            "owner",
            where=lambda User, owner_id: User.id == owner_id,
            condition_args=[test_paths._OWNER],
        )
        exprs, warned = test_paths._resolve(
            test_paths._library([row, test_paths._BOOK_PATH])
        )
        self.assertEqual(warned, [])
        self.assertEqual(exprs["books"][0], exprs["books"][1])

    def test_proves_like_from_column(self) -> None:
        author_row = policy.Policy.from_row(
            "owner",
            where=lambda User, owner_id: owner_id == User.id,
            condition_args=[test_paths._OWNER],
        )
        exprs, warned = test_paths._resolve(
            test_paths._library([test_paths._BOOK_PATH], [author_row])
        )
        self.assertEqual(warned, [])
        self.assertIn("rls_path_authors", exprs["books"][0])

    def test_own_row(self) -> None:
        exprs, _ = test_paths._resolve(
            test_paths._library(
                [policy.Policy.from_row(where=lambda Book: ~Book.published)]
            )
        )
        self.assertEqual(exprs["books"], ["NOT books.published"])

    def test_session_only(self) -> None:
        exprs, _ = test_paths._resolve(test_paths._library([_admin()]))
        self.assertEqual(exprs["books"], [f"{_ROLE_SETTING} = 'admin'"])

    def test_path_with_conditions_on_the_last_row(self) -> None:
        row = policy.Policy.from_row(
            "author",
            where=lambda Author, owner_id: (
                (Author.owner_id == owner_id) & (Author.role == "editor")
            ),
            condition_args=[test_paths._OWNER],
        )
        # Proven by a comparison of the same column: a path to users.id
        # would be another path.
        authors = [
            policy.Policy.from_column("owner_id", condition_arg=test_paths._OWNER)
        ]
        exprs, warned = test_paths._resolve(test_paths._library([row], authors))
        self.assertEqual(warned, [])
        [(name, view)] = _views(test_paths._library([row], authors)).items()
        self.assertIn(name, exprs["books"][0])
        self.assertIn(
            f"WHERE authors.owner_id = {test_paths._SETTING} AND authors.role = 'editor'",
            view,
        )

    def test_default_names(self) -> None:
        Base = test_paths._library(
            [
                _admin(policy.Command.select),
                policy.Policy.from_row(
                    "author",
                    where=lambda Author, o: Author.owner_id == o,
                    condition_args=[test_paths._OWNER],
                ),
            ]
        )
        names = [p.name for p in policy.resolved_policies(Base.metadata)["books"]]
        self.assertTrue(names[0].startswith("admin_"), names)
        self.assertTrue(
            names[1].startswith("permissive_author_where_owner_id_all_"), names
        )


class TestConditions(unittest.TestCase):
    def test_step_condition_is_in_the_view(self) -> None:
        p = policy.Policy.from_column(
            Step("author", where=lambda Author: Author.role == "editor"),
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
        )
        Base = test_paths._library([p])
        _, warned = test_paths._resolve(Base)
        self.assertEqual(warned, [])
        [view] = _views(Base).values()
        self.assertIn(
            f"WHERE authors.owner_id = {test_paths._SETTING} AND authors.role = 'editor'",
            view,
        )
        # The condition's column is checked for privileges too.
        self.assertIn("ARRAY['id', 'owner_id', 'role']", view)

    def test_own_row_condition(self) -> None:
        p = policy.Policy.from_column(
            Step(where=lambda Book: Book.published),
            "author",
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
        )
        exprs, _ = test_paths._resolve(test_paths._library([p, test_paths._BOOK_PATH]))
        self.assertEqual(exprs["books"][0], f"books.published AND {exprs['books'][1]}")

    def test_session_condition_keeps_the_view(self) -> None:
        typed = policy.Policy.from_column(
            Step(
                "author", where=lambda _, role: role == "editor", condition_args=[_ROLE]
            ),
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
        )
        Base = test_paths._library([typed, test_paths._BOOK_PATH])
        exprs, _ = test_paths._resolve(Base)
        self.assertEqual(
            exprs["books"][0], f"{_ROLE_SETTING} = 'editor' AND {exprs['books'][1]}"
        )
        self.assertEqual(len(_views(Base)), 1)

    def test_inline(self) -> None:
        p = policy.Policy.from_column(
            Step(where=lambda Book: Book.published),
            Step("author", where=lambda Author: Author.role == "editor"),
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
            strategy="inline",
        )
        exprs, _ = test_paths._resolve(test_paths._library([p]))
        self.assertEqual(
            exprs["books"][0],
            "books.published AND (EXISTS (SELECT 1 FROM authors JOIN users ON "
            "authors.owner_id = users.id WHERE authors.id = books.author_id AND "
            f"authors.role = 'editor' AND users.id = {test_paths._SETTING}))",
        )

    def test_condition_on_a_table_named_like_the_policy_table(self) -> None:
        # archive.books is read under an alias, so that books.id still means
        # the row being checked; its condition must follow the alias.
        def build(strategy: str) -> typing.Any:
            class Base(orm.DeclarativeBase):
                pass

            register.base_wrapper(Base)

            class Author(Base):
                __tablename__ = "authors"
                id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                archived = orm.relationship("ArchivedBook", viewonly=True)
                __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                    policy.Policy.from_sqla(
                        expr=sql.true, condition_args=[], cmd=policy.Command.select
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
                published = sqlalchemy.Column(sqlalchemy.Boolean)
                __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                    policy.Policy.from_column(
                        "owner_id", condition_arg=test_paths._OWNER
                    )
                ]

            class Book(Base):
                __tablename__ = "books"
                id = sqlalchemy.Column(sqlalchemy.Integer, primary_key=True)
                author_id = sqlalchemy.Column(
                    sqlalchemy.Integer, sqlalchemy.ForeignKey("authors.id")
                )
                published = sqlalchemy.Column(sqlalchemy.Boolean)
                author = orm.relationship(Author)
                __rls_policies__: typing.ClassVar[list[typing.Any]] = [
                    policy.Policy.from_column(
                        Step(where=lambda Book: Book.published),
                        "author",
                        Step("archived", where=lambda Archived: Archived.published),
                        "owner_id",
                        condition_arg=test_paths._OWNER,
                        strategy=strategy,
                    )
                ]

            Base.models = (Author, ArchivedBook, Book)  # type: ignore[attr-defined]
            return Base

        for strategy in ("inline", "auto"):
            with self.subTest(strategy=strategy):
                exprs, _ = test_paths._resolve(build(strategy))
                expected = (
                    "books.published AND (EXISTS (SELECT 1 FROM authors JOIN "
                    "archive.books AS rls_1 ON authors.id = rls_1.author_id "
                    "WHERE authors.id = books.author_id AND rls_1.published AND "
                    f"rls_1.owner_id = {test_paths._SETTING}))"
                )
                self.assertEqual(exprs["books"], [expected])

    def test_conditions_carry_through_via(self) -> None:
        editor = policy.Policy.from_column(
            Step(where=lambda Author: Author.role == "editor"),
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
        )
        Base = test_paths._library(
            [policy.Policy.delegated_access("author", via=editor)],
            [_AUTHOR_OWNER, editor],
        )
        _, warned = test_paths._resolve(Base)
        self.assertEqual(warned, [])
        view = _views(Base)
        [books_view] = [v for v in view.values() if "authors.role" in v]
        self.assertIn("authors.role = 'editor'", books_view)


class _Upper(sqlalchemy.types.TypeDecorator):
    impl = sqlalchemy.String
    cache_ok = True

    def process_bind_param(self, value: typing.Any, dialect: typing.Any) -> typing.Any:
        return value.upper()

    def process_literal_param(
        self, value: typing.Any, dialect: typing.Any
    ) -> typing.Any:
        return value.upper()


class _UpperInSql(sqlalchemy.types.TypeDecorator):
    impl = sqlalchemy.String
    cache_ok = True

    def bind_expression(self, bindvalue: typing.Any) -> typing.Any:
        return sql.func.upper(bindvalue)


class _OtherTableId(sqlalchemy.types.TypeDecorator):
    impl = sqlalchemy.Integer
    cache_ok = True

    def bind_expression(self, bindvalue: typing.Any) -> typing.Any:
        users = sql.table("users", sql.column("id"))
        return (
            sqlalchemy.select(users.c.id)
            .where(users.c.id == bindvalue)
            .scalar_subquery()
        )


def _where_id_equals(value: typing.Any) -> typing.Any:
    return lambda Author: Author.id == value


def _where_id_in(values: list[typing.Any]) -> typing.Any:
    return lambda Author: Author.id.in_(values)


class TestImplication(unittest.TestCase):
    """A table is proven by a policy whose conditions the path's imply."""

    def _book(self, book_role: typing.Any, author_role: typing.Any):
        book = policy.Policy.from_column(
            Step("author", where=book_role),
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
        )
        author = policy.Policy.from_column(
            Step(where=author_role), "owner", "id", condition_arg=test_paths._OWNER
        )
        return test_paths._resolve(test_paths._library([book], [author]))

    def test_value_in_a_larger_set(self) -> None:
        exprs, warned = self._book(
            lambda Author: Author.role == "editor",
            lambda Author: Author.role.in_(["editor", "writer"]),
        )
        self.assertEqual(warned, [])
        self.assertIn("rls_path_authors", exprs["books"][0])

    def test_set_in_a_larger_set(self) -> None:
        _, warned = self._book(
            lambda Author: Author.role.in_(["writer", "editor"]),
            lambda Author: Author.role.in_(["editor", "reviewer", "writer"]),
        )
        self.assertEqual(warned, [])

    def test_larger_set_is_not_proven(self) -> None:
        exprs, warned = self._book(
            lambda Author: Author.role.in_(["editor", "writer"]),
            lambda Author: Author.role == "editor",
        )
        [warning] = warned
        self.assertIn("with conditions the path's imply", warning)
        self.assertIn("authors.role IN ('editor', 'writer')", exprs["books"][0])

    def test_values_compared_by_type(self) -> None:
        """Python equates 1e18 + 128 and its float, and 1 and True, which
        are different SQL literals: neither proves the other."""
        for book_value, author_value in (
            (1.0000000000000001e18, 1000000000000000128),
            (True, 1),
        ):
            with self.subTest(book_value=book_value):
                _, warned = self._book(
                    _where_id_equals(book_value), _where_id_in([author_value])
                )
                self.assertEqual(len(warned), 1)

    def test_values_compared_as_rendered(self) -> None:
        """The same Python value in binds of different types can be
        different SQL literals."""
        _, warned = self._book(
            lambda Author: Author.role == sqlalchemy.literal("editor", _Upper()),
            lambda Author: Author.role.in_(["editor"]),
        )
        self.assertEqual(len(warned), 1)

    def test_null_in_a_set(self) -> None:
        """NULL in an IN list resolves, and proves nothing."""
        _, warned = self._book(
            lambda Author: Author.role.in_(["editor", None]),
            lambda Author: Author.role.in_(["editor", None, "writer"]),
        )
        self.assertEqual(len(warned), 1)

    def test_no_condition_is_not_proven(self) -> None:
        _, warned = test_paths._resolve(
            test_paths._library(
                [test_paths._BOOK_PATH],
                [
                    policy.Policy.from_column(
                        Step(where=lambda Author: Author.role == "editor"),
                        "owner",
                        "id",
                        condition_arg=test_paths._OWNER,
                    )
                ],
            )
        )
        self.assertEqual(len(warned), 1)

    def test_session_conditions(self) -> None:
        """A policy with a condition on the session proves the table for
        paths with the same condition only."""
        author = policy.Policy.from_column(
            Step(where=lambda _, role: role == "editor", condition_args=[_ROLE]),
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
        )
        _, warned = test_paths._resolve(
            test_paths._library([test_paths._BOOK_PATH], [author])
        )
        self.assertEqual(len(warned), 1)
        typed = policy.Policy.from_column(
            Step(
                "author", where=lambda _, role: role == "editor", condition_args=[_ROLE]
            ),
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
        )
        _, warned = test_paths._resolve(test_paths._library([typed], [author]))
        self.assertEqual(warned, [])


_HIDE = policy.Policy.from_sqla(
    expr=lambda: sql.true(),
    condition_args=[],
    cmd=policy.Command.select,
    policy_type=policy.PolicyType.restrictive,
    name="hide",
)
_ONE_STEP = "(EXISTS (SELECT 1 FROM authors WHERE authors.id = books.author_id))"


class TestSharedSessionPolicies(unittest.TestCase):
    """A session-only from_row policy that the policy's own table has too,
    for its command, grants nothing more when a table the path reads has it:
    it does not keep that table from granting exactly the rest of the path,
    nor a delegation from being expanded."""

    def test_one_step(self) -> None:
        exprs, warned = test_paths._resolve(
            test_paths._library(
                [test_paths._BOOK_PATH, _admin()], [_AUTHOR_OWNER, _admin(), _HIDE]
            )
        )
        self.assertEqual(warned, [])
        self.assertEqual(exprs["books"][0], _ONE_STEP)

    def test_not_for_other_commands(self) -> None:
        """Books' admin policy only applies to SELECT, while the path
        policy also applies to UPDATE: an admin could update every book
        with an author."""
        exprs, warned = test_paths._resolve(
            test_paths._library(
                [test_paths._BOOK_PATH, _admin(policy.Command.select)],
                [_AUTHOR_OWNER, _admin(), _HIDE],
            )
        )
        self.assertEqual(len(warned), 1)
        self.assertNotEqual(exprs["books"][0], _ONE_STEP)

    def test_select_policy_for_select(self) -> None:
        path = policy.Policy.from_column(
            "author",
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
            cmd=policy.Command.select,
        )
        exprs, warned = test_paths._resolve(
            test_paths._library(
                [path, _admin(policy.Command.select)],
                [_AUTHOR_OWNER, _admin(policy.Command.select), _HIDE],
            )
        )
        self.assertEqual(warned, [])
        self.assertEqual(exprs["books"][0], _ONE_STEP)

    def test_not_without_the_same_policy(self) -> None:
        for book_admin in (
            [],
            [
                policy.Policy.from_row(
                    where=lambda _, role: role == "superuser",
                    condition_args=[_ROLE],
                    name="admin",
                )
            ],
            [
                policy.Policy.from_sqla(
                    expr=lambda role: role == "admin",
                    condition_args=[_ROLE],
                    cmd=policy.Command.all,
                    name="admin",
                )
            ],
        ):
            with self.subTest(book_admin=book_admin):
                _, warned = test_paths._resolve(
                    test_paths._library(
                        [test_paths._BOOK_PATH, *book_admin],
                        [_AUTHOR_OWNER, _admin(), _HIDE],
                    )
                )
                self.assertEqual(len(warned), 1)

    def test_bypass(self) -> None:
        """Authors' admin policy allows bypass_rls; books' must too."""
        no_bypass = policy.Policy.from_row(
            where=lambda _, role: role == "admin",
            condition_args=[_ROLE],
            name="admin",
            allow_bypass_rls=False,
        )
        _, warned = test_paths._resolve(
            test_paths._library(
                [test_paths._BOOK_PATH, no_bypass], [_AUTHOR_OWNER, _admin(), _HIDE]
            )
        )
        self.assertEqual(len(warned), 1)

    def test_not_for_restrictive_policies(self) -> None:
        """A restrictive policy must hold on its own, whatever books' admin
        policy grants: an admin must still own the book."""
        restrictive = policy.Policy.from_column(
            "author",
            "owner",
            "id",
            condition_arg=test_paths._OWNER,
            policy_type=policy.PolicyType.restrictive,
        )
        exprs, warned = test_paths._resolve(
            test_paths._library(
                [_admin(), restrictive], [_AUTHOR_OWNER, _admin(), _HIDE]
            )
        )
        self.assertEqual(len(warned), 1)
        self.assertNotIn(_ONE_STEP, exprs["books"])
        self.assertIn("owner_id", exprs["books"][1])

    def test_delegation_is_expanded(self) -> None:
        delegate = policy.Policy.delegated_access("author")
        exprs, warned = test_paths._resolve(
            test_paths._library([delegate, _admin()], [_AUTHOR_OWNER, _admin()])
        )
        self.assertEqual(warned, [])
        self.assertIn("rls_path_authors", exprs["books"][0])
        self.assertNotIn("admin", exprs["books"][0])

    def test_delegation_expands_the_session_policy(self) -> None:
        """Without the same policy on books, the related table's session
        policy is expanded into a term of its own."""
        delegate = policy.Policy.delegated_access("author")
        exprs, warned = test_paths._resolve(
            test_paths._library([delegate], [_AUTHOR_OWNER, _admin()])
        )
        self.assertEqual(warned, [])
        self.assertIn(f"{_ROLE_SETTING} = 'admin' AND (EXISTS", exprs["books"][0])


if __name__ == "__main__":
    unittest.main()
