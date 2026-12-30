import asyncio
import unittest

import pydantic
import sqlalchemy
import sqlalchemy.exc
from sqlalchemy import orm
from sqlalchemy.ext import asyncio as sa_asyncio

from rls import session
from test import database
from test import models

_MALICIOUS_CONTEXT_VALUE = "foo; DROP SCHEMA IF EXISTS PUBLIC CASCADE;"
_USER_ID_QUERY = sqlalchemy.text("SELECT id FROM users ORDER BY id ASC")
_NOOP_QUERY = sqlalchemy.text("SELECT 1;")
_ERROR_QUERY = sqlalchemy.text("SELECT 1/0;")


async def rls_setting(
    session: session.AsyncRlsSession, setting_name: str
) -> str | None:
    """Reads a PostgreSQL RLS session setting value."""
    result = await sa_asyncio.AsyncSession.execute(
        session, sqlalchemy.text(f"SELECT current_setting('rls.{setting_name}', true);")
    )
    return result.scalar()


async def rls_bypassed(session: session.AsyncRlsSession) -> bool:
    """Returns True if RLS is currently bypassed in the session."""
    str_value = await rls_setting(session, "bypass_rls")
    if str_value == "true":
        return True
    if str_value == "false":
        return False
    raise ValueError(f"Unexpected value for bypass_rls setting: '{str_value}'")


class AsyncRLSTests(unittest.IsolatedAsyncioTestCase):
    instance: database.TestPostgres
    engine: sa_asyncio.AsyncEngine

    @classmethod
    def setUpClass(cls):
        cls.instance = database.test_postgres_instance()
        cls.engine = sa_asyncio.create_async_engine(cls.instance.url)

    @classmethod
    def tearDownClass(cls):
        asyncio.run(cls.engine.dispose())
        cls.instance.close()

    def _new_session(self, account_id: int = 1) -> session.AsyncRlsSession:
        return session.AsyncRlsSession(
            context=models.SampleRlsContext(account_id=account_id),
            bind=self.engine,
        )

    async def test_rls_query_with_async_rls_session(self):
        """AsyncRlsSession applies RLS and returns only the matching user."""
        context = models.SampleRlsContext(account_id=1)
        rls_sess = session.AsyncRlsSession(context=context, bind=self.engine)
        async with rls_sess.begin():
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1])
        await rls_sess.close()

    async def test_rls_query_with_async_rls_session_and_bypass(self):
        """AsyncRlsSession with bypass_rls returns all users."""
        context = models.SampleRlsContext(account_id=1)
        rls_sess = session.AsyncRlsSession(context=context, bind=self.engine)
        async with rls_sess.begin():
            async with rls_sess.bypass_rls():
                result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
                self.assertEqual(result, [1, 2])
        await rls_sess.close()

    async def test_bypass_rls_setting_single(self):
        """bypass_rls pg setting toggles when entering and exiting bypass context."""
        rls_sess = self._new_session()
        async with rls_sess.begin():
            self.assertFalse(await rls_bypassed(rls_sess))
            await rls_sess.execute(_NOOP_QUERY)
            self.assertFalse(await rls_bypassed(rls_sess))
            async with rls_sess.bypass_rls():
                await rls_sess.execute(_NOOP_QUERY)
                self.assertTrue(await rls_bypassed(rls_sess))
            await rls_sess.execute(_NOOP_QUERY)
            self.assertFalse(await rls_bypassed(rls_sess))
        await rls_sess.close()

    async def test_exception_during_bypass_propagates(self):
        """Exceptions raised inside bypass_rls propagate to the caller."""
        rls_sess = self._new_session()
        with self.assertRaises(sqlalchemy.exc.DataError):
            async with rls_sess.begin():
                async with rls_sess.bypass_rls():
                    await rls_sess.execute(_ERROR_QUERY)
        await rls_sess.close()

    async def test_exception_without_bypass_propagates(self):
        """Exceptions raised outside bypass_rls propagate to the caller."""
        rls_sess = self._new_session()
        with self.assertRaises(sqlalchemy.exc.DataError):
            async with rls_sess.begin():
                await rls_sess.execute(_ERROR_QUERY)
        await rls_sess.close()

    async def test_sql_exception_during_bypass_restores_state(self):
        """After a SQL exception inside bypass_rls, bypass state is cleared."""
        rls_sess = self._new_session()
        with self.assertRaises(sqlalchemy.exc.DataError):
            async with rls_sess.begin():
                async with rls_sess.bypass_rls():
                    await rls_sess.execute(_ERROR_QUERY)
        # _rls_bypass flag must be cleared regardless of exception
        self.assertEqual(rls_sess._rls_bypass_depth, 0)
        # A new transaction should see no bypass
        async with rls_sess.begin():
            self.assertFalse(await rls_bypassed(rls_sess))
        await rls_sess.close()

    async def test_nested_bypass_rls(self):
        """Nested bypass_rls contexts maintain bypass until all contexts exit."""
        rls_sess = self._new_session()
        async with rls_sess.begin():
            async with rls_sess.bypass_rls():
                await rls_sess.execute(_NOOP_QUERY)
                self.assertTrue(await rls_bypassed(rls_sess))
                async with rls_sess.bypass_rls():
                    await rls_sess.execute(_NOOP_QUERY)
                    self.assertTrue(await rls_bypassed(rls_sess))
                await rls_sess.execute(_NOOP_QUERY)
                self.assertTrue(await rls_bypassed(rls_sess))
            await rls_sess.execute(_NOOP_QUERY)
            self.assertFalse(await rls_bypassed(rls_sess))
        await rls_sess.close()

    async def test_other_task_during_transaction_raises(self):
        """Another task cannot run statements in this task's transaction."""
        rls_sess = self._new_session()
        await rls_sess.execute(_USER_ID_QUERY)
        with self.assertRaisesRegex(RuntimeError, "one session per task"):
            await asyncio.create_task(rls_sess.execute(_USER_ID_QUERY))
        # The session still works in the task using it.
        self.assertEqual(list((await rls_sess.execute(_USER_ID_QUERY)).scalars()), [1])
        await rls_sess.close()

    async def test_other_task_during_bypass_raises(self):
        """Another task cannot use this task's bypass, even before a transaction."""
        rls_sess = self._new_session()

        async def bypass():
            async with rls_sess.bypass_rls():
                pass

        async with rls_sess.bypass_rls():
            with self.assertRaisesRegex(RuntimeError, "one session per task"):
                await asyncio.create_task(rls_sess.execute(_USER_ID_QUERY))
            with self.assertRaisesRegex(RuntimeError, "one session per task"):
                await asyncio.create_task(bypass())
            self.assertEqual(
                list((await rls_sess.execute(_USER_ID_QUERY)).scalars()), [1, 2]
            )
        await rls_sess.close()

    async def test_other_task_while_applying_settings_raises(self):
        """Another task raises while this one waits for its settings to be applied."""
        rls_sess = self._new_session()
        await rls_sess.execute(_NOOP_QUERY)
        async with rls_sess.bypass_rls():
            # Starts running when this task first waits: for the bypass setting.
            other_task = asyncio.create_task(rls_sess.execute(_USER_ID_QUERY))
            await rls_sess.execute(_NOOP_QUERY)
            with self.assertRaisesRegex(RuntimeError, "one session per task"):
                await other_task
        await rls_sess.close()

    async def test_tasks_interleaving_on_sync_session_raise(self):
        """Tasks sharing a sync session raise, though their statements never overlap."""
        engine = sqlalchemy.create_engine(self.instance.url)
        rls_sess = session.RlsSession(models.SampleRlsContext(account_id=1), engine)
        barrier = asyncio.Barrier(2)

        async def bypassed() -> None:
            with rls_sess.bypass_rls():
                await barrier.wait()
                await barrier.wait()

        async def not_bypassed() -> None:
            await barrier.wait()
            try:
                rls_sess.execute(_USER_ID_QUERY)
            finally:
                await barrier.wait()

        results = await asyncio.gather(
            bypassed(), not_bypassed(), return_exceptions=True
        )
        self.assertIsNone(results[0])
        self.assertIsInstance(results[1], RuntimeError)
        rls_sess.close()
        engine.dispose()

    async def test_tasks_can_hand_over_a_session(self):
        """Tasks can use a session one after the other."""
        rls_sess = self._new_session()

        async def user_ids() -> list[int]:
            return list((await rls_sess.execute(_USER_ID_QUERY)).scalars())

        # The first task finished, though its transaction is still open.
        self.assertEqual(await asyncio.create_task(user_ids()), [1])
        self.assertEqual(await user_ids(), [1])
        # This task ended its transaction, then its bypass.
        await rls_sess.commit()
        self.assertEqual(await asyncio.create_task(user_ids()), [1])
        await rls_sess.commit()
        async with rls_sess.bypass_rls():
            self.assertEqual(await user_ids(), [1, 2])
            await rls_sess.commit()
        self.assertEqual(await asyncio.create_task(user_ids()), [1])
        await rls_sess.close()

    async def test_sync_session_in_worker_thread(self):
        """A task can run its session's statements in a worker thread."""
        engine = sqlalchemy.create_engine(self.instance.url)
        rls_sess = session.RlsSession(models.SampleRlsContext(account_id=1), engine)
        with rls_sess.bypass_rls():
            result = await asyncio.to_thread(rls_sess.execute, _USER_ID_QUERY)
            self.assertEqual(list(result.scalars()), [1, 2])
        self.assertEqual(list(rls_sess.execute(_USER_ID_QUERY).scalars()), [1])
        rls_sess.close()
        engine.dispose()

    async def test_python_exception_during_bypass_restores_state(self):
        """After a Python exception inside bypass_rls, bypass state is cleared."""
        rls_sess = self._new_session()
        with self.assertRaises(ValueError):
            async with rls_sess.begin():
                async with rls_sess.bypass_rls():
                    raise ValueError("Test")
        self.assertEqual(rls_sess._rls_bypass_depth, 0)
        async with rls_sess.begin():
            self.assertFalse(await rls_bypassed(rls_sess))
        await rls_sess.close()

    async def test_sql_error_caught_inside_bypass_context_restores_rls(self):
        """SQL error caught inside bypass_rls via savepoint keeps bypass active;
        RLS is correctly re-applied after the bypass context exits normally."""
        rls_sess = self._new_session(account_id=1)
        async with rls_sess.begin():
            async with rls_sess.bypass_rls():
                # Execute a no-op first so the bypass setting is flushed to
                # PostgreSQL before the savepoint is created.  After the
                # savepoint rolls back it will correctly restore bypass_rls=true.
                await rls_sess.execute(_NOOP_QUERY)
                # Catch the SQL error inside the bypass context using a savepoint
                # so the outer transaction remains usable.
                with self.assertRaises(sqlalchemy.exc.DataError):
                    async with rls_sess.begin_nested():
                        await rls_sess.execute(_ERROR_QUERY)
                # Still inside bypass_rls: bypass must still be active and all
                # rows should be visible.
                self.assertTrue(await rls_bypassed(rls_sess))
                all_ids = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
                self.assertEqual(all_ids, [1, 2])
            # After the bypass context exits normally, RLS must be re-applied
            # and only the rows belonging to account_id=1 should be visible.
            restricted_ids = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(restricted_ids, [1])
        await rls_sess.close()

    async def test_sql_error_caught_outside_bypass_context_restores_rls(self):
        """SQL error propagating out of bypass_rls is caught externally;
        bypass depth resets to 0 and RLS data filtering works in the next
        transaction."""
        rls_sess = self._new_session(account_id=1)
        with self.assertRaises(sqlalchemy.exc.DataError):
            async with rls_sess.begin():
                async with rls_sess.bypass_rls():
                    # Error propagates out of both the bypass and begin contexts.
                    await rls_sess.execute(_ERROR_QUERY)
        # Bypass depth must be reset regardless of the exception path.
        self.assertEqual(rls_sess._rls_bypass_depth, 0)
        # In the next transaction RLS must filter rows to only account_id=1.
        async with rls_sess.begin():
            restricted_ids = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(restricted_ids, [1])
        await rls_sess.close()

    async def test_none_context_field_clears_rls_setting(self):
        """A nullable pydantic field set to None filters all rows."""
        context = models.SampleRlsContext(account_id=None)
        rls_sess = session.AsyncRlsSession(context=context, bind=self.engine)
        async with rls_sess.begin():
            rows = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(rows, [], "Expected no rows when account_id is None.")
        await rls_sess.close()

    async def test_none_context_field_filters_results(self):
        """A nullable pydantic field set to None returns no rows."""
        context = models.SampleRlsContext(account_id=None)
        rls_sess = session.AsyncRlsSession(context=context, bind=self.engine)
        async with rls_sess.begin():
            rows = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(rows, [], "Expected no rows when account_id is None.")
        await rls_sess.close()

    async def test_none_context_returns_no_rows(self):
        """Passing context=None to AsyncRlsSession returns no rows."""
        rls_sess = session.AsyncRlsSession(context=None, bind=self.engine)
        async with rls_sess.begin():
            rows = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(rows, [], "Expected no rows when context is None.")
        await rls_sess.close()

    async def test_mutable_context_change_reapplies_rls_setting(self):
        """Changing a mutable context field triggers RLS setting re-application."""
        context = models.SampleRlsContext(account_id=1)
        rls_sess = session.AsyncRlsSession(context=context, bind=self.engine)
        async with rls_sess.begin():
            first_rows = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(first_rows, [1])
            context.account_id = 2
            second_rows = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(second_rows, [2])
        await rls_sess.close()

    async def test_immutable_context_only_sets_rls_setting_once_per_transaction(self):
        """An immutable context avoids redundant RLS setting re-application."""
        context = models.ImmutableEqGuardRlsContext(account_id=1)
        rls_sess = session.AsyncRlsSession(context=context, bind=self.engine)

        async with rls_sess.begin():
            first_rows = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            second_rows = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(first_rows, [1])
            self.assertEqual(second_rows, [1])
        await rls_sess.close()

    async def test_immutable_context_skips_equality_check_when_clean(self):
        """Immutable contexts skip equality checks after initial application."""
        context = models.ImmutableEqGuardRlsContext(account_id=1)
        rls_sess = session.AsyncRlsSession(context=context, bind=self.engine)
        async with rls_sess.begin():
            first_rows = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            second_rows = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(first_rows, [1])
            self.assertEqual(second_rows, [1])
        await rls_sess.close()

    async def test_different_contexts_see_different_data(self):
        """Sessions created with different account_ids each see only their own user."""
        rls_sess1 = self._new_session(account_id=1)
        rls_sess2 = self._new_session(account_id=2)
        async with rls_sess1.begin():
            async with rls_sess2.begin():
                result1 = list((await rls_sess1.execute(_USER_ID_QUERY)).scalars())
                result2 = list((await rls_sess2.execute(_USER_ID_QUERY)).scalars())
                self.assertEqual(result1, [1])
                self.assertEqual(result2, [2])
        await rls_sess1.close()
        await rls_sess2.close()

    async def test_rollback_bypass_interaction(self):
        rls_sess = self._new_session(account_id=1)
        result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
        self.assertEqual(result, [1])
        await rls_sess.rollback()
        result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
        self.assertEqual(result, [1])
        async with rls_sess.bypass_rls():
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1, 2])
            await rls_sess.rollback()
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1, 2])
            await rls_sess.rollback()
            async with rls_sess.bypass_rls():
                result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
                self.assertEqual(result, [1, 2])
        await rls_sess.close()

    async def test_multiple_sessions_bypass_isolated(self):
        """Bypassing RLS on one async session does not affect a concurrent session."""
        rls_sess1 = self._new_session(account_id=1)
        rls_sess2 = self._new_session(account_id=2)
        async with rls_sess1.begin():
            async with rls_sess2.begin():
                # Without bypass each session sees only its own user
                result1 = list((await rls_sess1.execute(_USER_ID_QUERY)).scalars())
                result2 = list((await rls_sess2.execute(_USER_ID_QUERY)).scalars())
                self.assertEqual(result1, [1])
                self.assertEqual(result2, [2])

                # Bypass session1 only
                async with rls_sess1.bypass_rls():
                    result1_bypass = list(
                        (await rls_sess1.execute(_USER_ID_QUERY)).scalars()
                    )
                    result2_no_bypass = list(
                        (await rls_sess2.execute(_USER_ID_QUERY)).scalars()
                    )
                    self.assertEqual(
                        result1_bypass, [1, 2], "Bypassed session should see all users."
                    )
                    self.assertEqual(
                        result2_no_bypass,
                        [2],
                        "Non-bypassed session should see only its account's user.",
                    )
                    # Now both are bypassed
                    async with rls_sess2.bypass_rls():
                        result1_bypass = list(
                            (await rls_sess1.execute(_USER_ID_QUERY)).scalars()
                        )
                        result2_bypass = list(
                            (await rls_sess2.execute(_USER_ID_QUERY)).scalars()
                        )
                        self.assertEqual(result1_bypass, [1, 2])
                        self.assertEqual(result2_bypass, [1, 2])

                # After bypass exits, session1 is restricted again
                result1_after = list(
                    (await rls_sess1.execute(_USER_ID_QUERY)).scalars()
                )
                self.assertEqual(result1_after, [1])
        await rls_sess1.close()
        await rls_sess2.close()

    async def test_rls_context_variable_persists_after_commit(self):
        """RLS context variables (e.g. account_id) still filter correctly after commit."""
        rls_sess = self._new_session(account_id=1)
        # Use autobegin (no explicit begin()) so we can manually commit
        result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
        self.assertEqual(result, [1])
        await rls_sess.commit()
        # After commit a new autobegin transaction starts; context must still filter
        result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
        self.assertEqual(
            result,
            [1],
            "RLS context variable must still filter rows after commit.",
        )
        await rls_sess.close()

    async def test_bypass_rls_persists_across_commit(self):
        """bypass_rls state persists across commit within the bypass context."""
        rls_sess = self._new_session()
        async with rls_sess.bypass_rls():
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1, 2])
            self.assertTrue(await rls_bypassed(rls_sess))
            await rls_sess.commit()
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1, 2])
            self.assertTrue(await rls_bypassed(rls_sess))
        result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
        self.assertEqual(result, [1])
        self.assertFalse(await rls_bypassed(rls_sess))
        await rls_sess.close()

    async def test_scalar_sets_rls_settings(self):
        """scalar() applies RLS and returns only the account's user id."""
        rls_sess = self._new_session(account_id=1)
        result = await rls_sess.scalar(_USER_ID_QUERY)
        self.assertEqual(result, 1)
        await rls_sess.close()

    async def test_scalars_sets_rls_settings(self):
        """scalars() applies RLS and returns only the account's user id."""
        rls_sess = self._new_session(account_id=1)
        result = list(await rls_sess.scalars(_USER_ID_QUERY))
        self.assertEqual(result, [1])
        await rls_sess.close()

    async def test_flush_preserves_rls_settings(self):
        """flush() does not disrupt the rls.account_id setting established by begin()."""
        rls_sess = self._new_session(account_id=1)
        async with rls_sess.begin():
            await rls_sess.flush()
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1])
        await rls_sess.close()

    async def test_begin_sets_rls_with_user_orm(self):
        """begin() sets rls.account_id and ORM User query returns only the account's user."""
        rls_sess = self._new_session(account_id=1)
        async with rls_sess.begin():
            users = list(
                await rls_sess.scalars(
                    sqlalchemy.select(models.User).order_by(models.User.id)
                )
            )
            self.assertEqual([u.id for u in users], [1])
        await rls_sess.close()

    async def test_scalar_with_user_orm_applies_rls(self):
        """scalar() with User ORM model returns only the account's user."""
        rls_sess = self._new_session(account_id=1)
        user = await rls_sess.scalar(
            sqlalchemy.select(models.User).order_by(models.User.id)
        )
        self.assertIsNotNone(user)
        self.assertEqual(user.id, 1)
        await rls_sess.close()

    async def test_scalar_with_user_orm_hides_other_account(self):
        """scalar() with User ORM model does not return a user from another account."""
        rls_sess = self._new_session(account_id=1)
        user = await rls_sess.scalar(
            sqlalchemy.select(models.User).where(models.User.id == 2)
        )
        self.assertIsNone(user)
        await rls_sess.close()

    async def test_scalars_with_user_orm_applies_rls(self):
        """scalars() with User ORM model returns only the account's user."""
        rls_sess = self._new_session(account_id=1)
        users = list(
            await rls_sess.scalars(
                sqlalchemy.select(models.User).order_by(models.User.id)
            )
        )
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0].id, 1)
        await rls_sess.close()

    async def test_scalars_with_user_orm_different_account(self):
        """scalars() with User ORM model returns only the correct account's user."""
        rls_sess = self._new_session(account_id=2)
        users = list(
            await rls_sess.scalars(
                sqlalchemy.select(models.User).order_by(models.User.id)
            )
        )
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0].id, 2)
        await rls_sess.close()

    async def test_flush_with_user_orm_preserves_rls(self):
        """flush() after loading User ORM objects preserves RLS filtering."""
        rls_sess = self._new_session(account_id=1)
        async with rls_sess.begin():
            users = list(
                await rls_sess.scalars(
                    sqlalchemy.select(models.User).order_by(models.User.id)
                )
            )
            self.assertEqual([u.id for u in users], [1])
            await rls_sess.flush()
            users_after_flush = list(
                await rls_sess.scalars(
                    sqlalchemy.select(models.User).order_by(models.User.id)
                )
            )
            self.assertEqual([u.id for u in users_after_flush], [1])
        await rls_sess.close()

    async def test_malicious_context_value_does_not_execute_sql_injection(self) -> None:
        """A malicious string value in the async context is treated as a literal
        string and does not allow SQL injection through the RLS session variables."""

        class StringContext(pydantic.BaseModel):
            account_id: str

        context = StringContext(account_id=_MALICIOUS_CONTEXT_VALUE)
        rls_sess = session.AsyncRlsSession(context=context, bind=self.engine)

        async with rls_sess.begin():
            await rls_sess.execute(_NOOP_QUERY)
            # Verify the malicious payload was stored as a literal string, not executed
            result = await rls_sess.execute(
                sqlalchemy.text("SELECT current_setting('rls.account_id', true);")
            )
            stored_value = result.scalar()
            self.assertEqual(
                stored_value,
                _MALICIOUS_CONTEXT_VALUE,
                "Context value must be stored as a literal string, not interpreted as SQL.",
            )
        await rls_sess.close()

        # Verify the schema and its tables still exist (DROP SCHEMA was not executed)
        async with self.engine.connect() as conn:
            result = await conn.execute(
                sqlalchemy.text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public';"
                )
            )
            tables = result.fetchall()
            self.assertGreater(
                len(tables),
                0,
                "Public schema tables must still exist after a context with a malicious value.",
            )

    async def test_begin_returns_rls_async_session_transaction(self):
        """begin() returns an RlsAsyncSessionTransaction, not a raw AsyncSessionTransaction."""
        rls_sess = self._new_session()
        async with rls_sess.begin() as tx:
            self.assertIsInstance(tx, session.RlsAsyncSessionTransaction)
            self.assertNotIsInstance(tx, sa_asyncio.AsyncSessionTransaction)
        await rls_sess.close()

    async def test_transaction_session_property(self):
        """The transaction's .session property points back at the owning AsyncRlsSession."""
        rls_sess = self._new_session()
        async with rls_sess.begin() as tx:
            self.assertIs(tx.session, rls_sess)
        await rls_sess.close()

    async def test_transaction_is_active_inside_block(self):
        """is_active is True while the async transaction is open."""
        rls_sess = self._new_session()
        async with rls_sess.begin() as tx:
            self.assertTrue(tx.is_active)
        await rls_sess.close()

    async def test_transaction_nested_is_false(self):
        """A regular begin() transaction is not nested."""
        rls_sess = self._new_session()
        async with rls_sess.begin() as tx:
            self.assertFalse(tx.nested)
        await rls_sess.close()

    async def test_transaction_sync_transaction_property(self):
        """sync_transaction proxies the underlying SessionTransaction."""
        rls_sess = self._new_session()
        async with rls_sess.begin() as tx:
            self.assertIsNotNone(tx.sync_transaction)
        await rls_sess.close()

    async def test_rls_filtering_through_transaction(self):
        """Queries executed within the async transaction block apply RLS."""
        rls_sess = self._new_session(account_id=1)
        async with rls_sess.begin():
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1])
        await rls_sess.close()

    async def test_transaction_explicit_commit_sets_dirty(self):
        """Calling tx.commit() marks the session as dirty."""
        rls_sess = self._new_session()
        async with rls_sess.begin() as tx:
            rls_sess._rls_dirty = False
            await tx.commit()
            self.assertTrue(rls_sess._rls_dirty)
        await rls_sess.close()

    async def test_transaction_explicit_rollback_sets_dirty(self):
        """Calling tx.rollback() marks the session as dirty."""
        rls_sess = self._new_session()
        async with rls_sess.begin() as tx:
            rls_sess._rls_dirty = False
            await tx.rollback()
            self.assertTrue(rls_sess._rls_dirty)
        await rls_sess.close()

    async def test_transaction_context_exit_commit_sets_dirty(self):
        """Normal context-manager exit (implicit commit) marks the session as dirty."""
        rls_sess = self._new_session()
        async with rls_sess.begin():
            rls_sess._rls_dirty = False
        self.assertTrue(rls_sess._rls_dirty)
        await rls_sess.close()

    async def test_transaction_context_exit_rollback_on_exception_sets_dirty(self):
        """Context-manager exit with an exception (implicit rollback) marks dirty."""
        rls_sess = self._new_session()
        with self.assertRaises(ValueError):
            async with rls_sess.begin():
                rls_sess._rls_dirty = False
                raise ValueError("boom")
        self.assertTrue(rls_sess._rls_dirty)
        await rls_sess.close()

    async def test_rls_reapplied_after_transaction_commit(self):
        """After a transaction, a new begin() still applies RLS."""
        rls_sess = self._new_session(account_id=1)
        async with rls_sess.begin():
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1])
        async with rls_sess.begin():
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1])
        await rls_sess.close()

    async def test_rls_reapplied_after_transaction_rollback_on_error(self):
        """After an exception rolls back the transaction, a new begin() still applies RLS."""
        rls_sess = self._new_session(account_id=1)
        with self.assertRaises(ValueError):
            async with rls_sess.begin():
                raise ValueError("test")
        async with rls_sess.begin():
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1])
        await rls_sess.close()

    async def test_bypass_rls_within_transaction(self):
        """bypass_rls inside an async transaction block still works correctly."""
        rls_sess = self._new_session(account_id=1)
        async with rls_sess.begin():
            async with rls_sess.bypass_rls():
                result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
                self.assertEqual(result, [1, 2])
            result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(result, [1])
        await rls_sess.close()

    async def test_different_accounts_via_transaction(self):
        """Two async sessions with different contexts see different data."""
        rls_sess1 = self._new_session(account_id=1)
        rls_sess2 = self._new_session(account_id=2)
        async with rls_sess1.begin():
            async with rls_sess2.begin():
                r1 = list((await rls_sess1.execute(_USER_ID_QUERY)).scalars())
                r2 = list((await rls_sess2.execute(_USER_ID_QUERY)).scalars())
                self.assertEqual(r1, [1])
                self.assertEqual(r2, [2])
        await rls_sess1.close()
        await rls_sess2.close()

    async def test_await_begin_returns_transaction(self):
        """Awaiting begin() returns an RlsAsyncSessionTransaction."""
        rls_sess = self._new_session()
        tx = await rls_sess.begin()
        self.assertIsInstance(tx, session.RlsAsyncSessionTransaction)
        await tx.rollback()
        await rls_sess.close()

    async def test_await_begin_applies_rls(self):
        """Awaiting begin() also applies RLS settings."""
        rls_sess = self._new_session(account_id=1)
        tx = await rls_sess.begin()
        result = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
        self.assertEqual(result, [1])
        await tx.rollback()
        await rls_sess.close()

    async def test_transaction_mutable_context_reapplied(self):
        """Changing a mutable context mid-transaction re-applies RLS."""
        context = models.SampleRlsContext(account_id=1)
        rls_sess = session.AsyncRlsSession(context=context, bind=self.engine)
        async with rls_sess.begin():
            first = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(first, [1])
            context.account_id = 2
            second = list((await rls_sess.execute(_USER_ID_QUERY)).scalars())
            self.assertEqual(second, [2])
        await rls_sess.close()

    async def test_two_phase_commit_with_update(self):
        """Two-phase commit (prepare + commit) with an UPDATE restricted by RLS.

        The UPDATE targets all rows; RLS (account_id=1) silently restricts the
        write to the single matching row.  The follow-up SELECT also uses no
        WHERE clause — RLS is solely responsible for returning only that row.
        """
        # No WHERE clause: without RLS this would update both users.
        # Use id-based value to avoid a unique-constraint violation if RLS
        # unexpectedly allows both rows to be modified.
        update_stmt = sqlalchemy.text(
            "UPDATE users SET username = 'twophase_' || id::text"
        )
        rls_sess = session.AsyncRlsSession(
            context=models.SampleRlsContext(account_id=1),
            bind=self.engine,
            twophase=True,
        )
        rls_sess_acct2 = session.AsyncRlsSession(
            context=models.SampleRlsContext(account_id=2),
            bind=self.engine,
        )
        try:
            async with rls_sess.begin():
                # RLS limits the UPDATE to the row where id = 1.
                rows_updated = (await rls_sess.execute(update_stmt)).rowcount
                self.assertEqual(rows_updated, 1)
                await rls_sess.prepare()  # First phase of two-phase commit
                await rls_sess.commit()  # Second phase of two-phase commit
            async with rls_sess.begin():
                # No WHERE clause: RLS restricts the result to account_id=1.
                usernames = list(
                    (
                        await rls_sess.execute(
                            sqlalchemy.text("SELECT username FROM users")
                        )
                    ).scalars()
                )
            self.assertEqual(usernames, ["twophase_1"])
            # Verify account_id=2's row was not affected by the UPDATE.
            async with rls_sess_acct2.begin():
                usernames_acct2 = list(
                    (
                        await rls_sess_acct2.execute(
                            sqlalchemy.text("SELECT username FROM users")
                        )
                    ).scalars()
                )
            self.assertEqual(usernames_acct2, ["user2"])
        finally:
            await rls_sess.close()
            await rls_sess_acct2.close()
            with self.instance.admin_engine.connect() as conn:
                with conn.begin():
                    conn.execute(
                        sqlalchemy.text(
                            "UPDATE users SET username = 'user1' WHERE id = 1"
                        )
                    )


class AsyncRLSRegressionTests(unittest.IsolatedAsyncioTestCase):
    """Regression tests for operations that AsyncSession runs on its sync
    session, and for settings leaking between pooled connections."""

    instance: database.TestPostgres
    engine: sa_asyncio.AsyncEngine

    @classmethod
    def setUpClass(cls):
        cls.instance = database.test_postgres_instance()

    @classmethod
    def tearDownClass(cls):
        cls.instance.close()

    async def asyncSetUp(self):
        # A single pooled connection makes connection reuse deterministic.
        self.engine = sa_asyncio.create_async_engine(
            self.instance.url, pool_size=1, max_overflow=0
        )

    async def asyncTearDown(self):
        await self.engine.dispose()

    def _new_session(self, account_id: int | None) -> session.AsyncRlsSession:
        return session.AsyncRlsSession(
            context=models.SampleRlsContext(account_id=account_id),
            bind=self.engine,
        )

    async def _use_account(self, account_id: int) -> None:
        async with self._new_session(account_id) as rls_sess:
            await rls_sess.execute(_USER_ID_QUERY)
            await rls_sess.commit()

    async def test_get_applies_context(self):
        """AsyncSession.get() runs with the session's context."""
        async with self._new_session(2) as rls_sess:
            user = await rls_sess.get(models.User, 2)
            self.assertIsNotNone(user)
            self.assertIsNone(await rls_sess.get(models.User, 1))

    async def test_get_does_not_use_previous_context(self):
        """AsyncSession.get() must not run with a pooled connection's old context."""
        await self._use_account(1)
        async with self._new_session(2) as rls_sess:
            self.assertIsNone(await rls_sess.get(models.User, 1))

    async def test_get_inside_bypass(self):
        """AsyncSession.get() inside bypass_rls() sees all rows."""
        async with self._new_session(2) as rls_sess:
            async with rls_sess.bypass_rls():
                self.assertIsNotNone(await rls_sess.get(models.User, 1))

    async def test_refresh_applies_context(self):
        """AsyncSession.refresh() runs with the session's context."""
        async with self._new_session(1) as rls_sess:
            user = await rls_sess.scalar(
                sqlalchemy.select(models.User).where(models.User.id == 1)
            )
            assert user is not None
            await rls_sess.commit()
            await rls_sess.refresh(user)
            self.assertEqual(user.id, 1)

    async def test_stream_applies_context(self):
        """AsyncSession.stream_scalars() runs with the session's context."""
        async with self._new_session(2) as rls_sess:
            result = await rls_sess.stream_scalars(_USER_ID_QUERY)
            self.assertEqual([row async for row in result], [2])

    async def test_flush_applies_context(self):
        """An ORM flush runs with the session's own context."""
        await self._use_account(1)
        async with self._new_session(2) as rls_sess:
            user = models.User(id=1, username="user1")
            orm.make_transient_to_detached(user)
            rls_sess.add(user)
            user.username = "hijacked"
            # Account 2 cannot see user 1, so the UPDATE matches no rows.
            with self.assertRaises(orm.exc.StaleDataError):
                await rls_sess.flush()

    async def _item_owned_by(
        self, rls_sess: session.AsyncRlsSession, owner_id: int
    ) -> models.Item:
        item = (
            await rls_sess.scalars(
                sqlalchemy.select(models.Item).where(models.Item.owner_id == owner_id)
            )
        ).first()
        assert item is not None
        return item

    async def test_lazy_load_applies_context(self):
        """Lazy loads through AsyncAttrs run with the session's context."""
        # Account 1 can see items owned by account 2, but not account 2's user.
        await self._use_account(2)
        async with self._new_session(1) as rls_sess:
            item = await self._item_owned_by(rls_sess, 2)
            self.assertIsNone(await item.awaitable_attrs.owner)
        async with self._new_session(2) as rls_sess:
            item = await self._item_owned_by(rls_sess, 2)
            owner = await item.awaitable_attrs.owner
            assert owner is not None
            self.assertEqual(owner.id, 2)

    async def test_lazy_load_inside_bypass(self):
        async with self._new_session(1) as rls_sess:
            item = await self._item_owned_by(rls_sess, 2)
            async with rls_sess.bypass_rls():
                owner = await item.awaitable_attrs.owner
            assert owner is not None
            self.assertEqual(owner.id, 2)

    async def test_orm_insert_checked_with_own_context(self):
        """ORM INSERTs are checked against the session's context."""
        await self._use_account(2)
        async with self._new_session(1) as rls_sess:
            item = models.Item(title="new", owner_id=1)
            rls_sess.add(item)
            await rls_sess.flush()
            self.assertIsNotNone(item.id)
            await rls_sess.rollback()
            rls_sess.add(models.Item(title="new", owner_id=2))
            with self.assertRaisesRegex(
                sqlalchemy.exc.ProgrammingError, "row-level security"
            ):
                await rls_sess.flush()

    async def test_settings_do_not_leak_to_none_context_session(self):
        """A pooled connection must not carry a previous session's context."""
        await self._use_account(1)
        async with session.AsyncRlsSession(context=None, bind=self.engine) as sess:
            self.assertEqual((await sess.scalars(_USER_ID_QUERY)).all(), [])

    async def test_connection_sees_bypass_enter_and_exit(self):
        """Raw statements on an existing connection follow bypass_rls()."""
        async with self._new_session(1) as rls_sess:
            conn = await rls_sess.connection()
            self.assertEqual((await conn.execute(_USER_ID_QUERY)).scalars().all(), [1])
            async with rls_sess.bypass_rls():
                self.assertEqual(
                    (await conn.execute(_USER_ID_QUERY)).scalars().all(), [1, 2]
                )
            self.assertEqual((await conn.execute(_USER_ID_QUERY)).scalars().all(), [1])

    async def test_connection_sees_mutated_context(self):
        """Raw statements on an existing connection see context mutations."""
        context = models.SampleRlsContext(account_id=1)
        async with session.AsyncRlsSession(context=context, bind=self.engine) as sess:
            conn = await sess.connection()
            self.assertEqual((await conn.execute(_USER_ID_QUERY)).scalars().all(), [1])
            context.account_id = 2
            self.assertEqual((await conn.execute(_USER_ID_QUERY)).scalars().all(), [2])

    async def test_connection_listener_removed_after_commit(self):
        """No listener remains on the connection after commit."""
        async with self._new_session(1) as rls_sess:
            conn = await rls_sess.connection()
            sync_conn = conn.sync_connection
            assert sync_conn is not None
            listener = rls_sess.sync_session._rls_before_cursor_execute
            self.assertTrue(
                sqlalchemy.event.contains(sync_conn, "before_cursor_execute", listener)
            )
            await rls_sess.commit()
            self.assertFalse(
                sqlalchemy.event.contains(sync_conn, "before_cursor_execute", listener)
            )

    async def test_exec_driver_sql_sees_bypass_exit(self):
        async with self._new_session(1) as rls_sess:
            conn = await rls_sess.connection()
            async with rls_sess.bypass_rls():
                await rls_sess.execute(_USER_ID_QUERY)
            rows = await conn.exec_driver_sql("SELECT id FROM users ORDER BY id")
            self.assertEqual(rows.scalars().all(), [1])

    async def test_rejects_non_rls_sync_session_class(self):
        """sync_session_class must be an RlsSession."""
        with self.assertRaises(TypeError):
            session.AsyncRlsSession(bind=self.engine, sync_session_class=orm.Session)


if __name__ == "__main__":
    unittest.main()
