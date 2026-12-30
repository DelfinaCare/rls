import os
import typing
import unittest
from unittest import mock

import sqlalchemy
from sqlalchemy import sql

from rls import alembic_ops
from rls import policy


def _mock_operations():
    """Return a mock Alembic operations object."""
    ops = mock.MagicMock()
    return ops


def _mock_autogen_context():
    """Return a mock autogen_context with an ``imports`` set."""
    ctx = mock.MagicMock()
    ctx.imports = set()
    return ctx


def _sample_policy(
    expr: typing.Callable[..., typing.Any] = lambda x: sql.column("id") == x,
) -> policy.Policy:
    """Create a permissive SELECT policy with a boolean expression for testing."""
    return policy.Policy.from_sqla(
        condition_args=[
            policy.ConditionArg(comparator_name="account_id", type=sqlalchemy.Integer),
        ],
        cmd=policy.Command.select,
        expr=expr,
    )


class TestCheckRlsPolicies(unittest.TestCase):
    def test_query_and_policy_mapping(self) -> None:
        for schema in (None, "myschema"):
            with self.subTest(schema=schema):
                conn = mock.MagicMock()
                conn.execute.return_value.fetchall.return_value = [
                    ("pol1", "PERMISSIVE", "SELECT", ["public"], "id = 1", None)
                ]

                policies = alembic_ops.check_rls_policies(conn, schema, "users")

                conn.execute.assert_called_once()
                query = conn.execute.call_args[0][0]
                self.assertIsInstance(query, sqlalchemy.Select)
                self.assertEqual(
                    list(query.selected_columns.keys()),
                    ["policyname", "permissive", "cmd", "roles", "qual", "with_check"],
                )
                expected_params = {"tablename_1": "users"}
                if schema is None:
                    self.assertIn("current_schema()", str(query))
                else:
                    expected_params["schemaname_1"] = schema
                self.assertEqual(query.compile().params, expected_params)
                self.assertEqual(len(policies), 1)
                self.assertEqual(policies[0].name, "pol1")
                self.assertEqual(policies[0].cmd, policy.Command.select)
                self.assertEqual(policies[0].policy_type, policy.PolicyType.permissive)
                self.assertEqual(policies[0].expr, "id = 1")


class TestEnableRlsOp(unittest.TestCase):
    def test_init_without_schema(self):
        op = alembic_ops.EnableRlsOp("users")
        self.assertEqual(op.tablename, "users")
        self.assertIsNone(op.schemaname)

    def test_init_with_schema(self):
        op = alembic_ops.EnableRlsOp("users", schemaname="myschema")
        self.assertEqual(op.tablename, "users")
        self.assertEqual(op.schemaname, "myschema")

    def test_classmethod_invokes_operation(self):
        ops = _mock_operations()
        alembic_ops.EnableRlsOp.enable_rls(ops, "users")
        ops.invoke.assert_called_once()
        invoked_op = ops.invoke.call_args[0][0]
        self.assertIsInstance(invoked_op, alembic_ops.EnableRlsOp)
        self.assertEqual(invoked_op.tablename, "users")

    def test_reverse_returns_disable_op(self):
        op = alembic_ops.EnableRlsOp("users", schemaname="myschema")
        rev = op.reverse()
        self.assertIsInstance(rev, alembic_ops.DisableRlsOp)
        self.assertEqual(rev.tablename, "users")
        self.assertEqual(rev.schemaname, "myschema")

    def test_reverse_restores_previous_force_setting(self):
        for previously_forced in (False, True):
            op = alembic_ops.EnableRlsOp(
                "users",
                schemaname="myschema",
                force=not previously_forced,
                previously_enabled=True,
                previously_forced=previously_forced,
            )
            rev = op.reverse()
            self.assertIsInstance(rev, alembic_ops.EnableRlsOp)
            assert isinstance(rev, alembic_ops.EnableRlsOp)
            self.assertEqual(rev.tablename, "users")
            self.assertEqual(rev.schemaname, "myschema")
            self.assertEqual(rev.force, previously_forced)


class TestDisableRlsOp(unittest.TestCase):
    def test_init_without_schema(self):
        op = alembic_ops.DisableRlsOp("users")
        self.assertEqual(op.tablename, "users")
        self.assertIsNone(op.schemaname)

    def test_init_with_schema(self):
        op = alembic_ops.DisableRlsOp("users", schemaname="myschema")
        self.assertEqual(op.tablename, "users")
        self.assertEqual(op.schemaname, "myschema")

    def test_classmethod_invokes_operation(self):
        ops = _mock_operations()
        alembic_ops.DisableRlsOp.disable_rls(ops, "items")
        ops.invoke.assert_called_once()
        invoked_op = ops.invoke.call_args[0][0]
        self.assertIsInstance(invoked_op, alembic_ops.DisableRlsOp)
        self.assertEqual(invoked_op.tablename, "items")

    def test_reverse_returns_enable_op(self):
        op = alembic_ops.DisableRlsOp("items", schemaname="s")
        rev = op.reverse()
        self.assertIsInstance(rev, alembic_ops.EnableRlsOp)
        self.assertEqual(rev.tablename, "items")
        self.assertEqual(rev.schemaname, "s")

    def test_reverse_restores_previous_force_setting(self):
        for previously_forced in (False, True):
            op = alembic_ops.DisableRlsOp("items", previously_forced=previously_forced)
            self.assertEqual(op.reverse().force, previously_forced)


class TestEnableRlsImpl(unittest.TestCase):
    def test_without_schema(self):
        ops = _mock_operations()
        operation = alembic_ops.EnableRlsOp("users")
        alembic_ops.enable_rls(ops, operation)
        self.assertEqual(
            ops.execute.call_args_list,
            [
                mock.call("ALTER TABLE users ENABLE ROW LEVEL SECURITY"),
                mock.call("ALTER TABLE users FORCE ROW LEVEL SECURITY"),
            ],
        )

    def test_with_schema(self):
        ops = _mock_operations()
        operation = alembic_ops.EnableRlsOp("users", schemaname="myschema")
        alembic_ops.enable_rls(ops, operation)
        self.assertEqual(
            ops.execute.call_args_list,
            [
                mock.call("ALTER TABLE myschema.users ENABLE ROW LEVEL SECURITY"),
                mock.call("ALTER TABLE myschema.users FORCE ROW LEVEL SECURITY"),
            ],
        )

    def test_without_force(self):
        ops = _mock_operations()
        operation = alembic_ops.EnableRlsOp("users", force=False)
        alembic_ops.enable_rls(ops, operation)
        self.assertEqual(
            ops.execute.call_args_list,
            [
                mock.call("ALTER TABLE users ENABLE ROW LEVEL SECURITY"),
                mock.call("ALTER TABLE users NO FORCE ROW LEVEL SECURITY"),
            ],
        )


class TestDisableRlsImpl(unittest.TestCase):
    def test_without_schema(self):
        ops = _mock_operations()
        operation = alembic_ops.DisableRlsOp("users")
        alembic_ops.disable_rls(ops, operation)
        self.assertEqual(
            ops.execute.call_args_list,
            [
                mock.call("ALTER TABLE users NO FORCE ROW LEVEL SECURITY"),
                mock.call("ALTER TABLE users DISABLE ROW LEVEL SECURITY"),
            ],
        )

    def test_with_schema(self):
        ops = _mock_operations()
        operation = alembic_ops.DisableRlsOp("users", schemaname="myschema")
        alembic_ops.disable_rls(ops, operation)
        self.assertEqual(
            ops.execute.call_args_list,
            [
                mock.call("ALTER TABLE myschema.users NO FORCE ROW LEVEL SECURITY"),
                mock.call("ALTER TABLE myschema.users DISABLE ROW LEVEL SECURITY"),
            ],
        )


class TestAddRlsImports(unittest.TestCase):
    def test_adds_expected_imports(self):
        ctx = _mock_autogen_context()
        alembic_ops._add_rls_imports(ctx)
        self.assertIn("import typing", ctx.imports)
        self.assertIn("from rls import alembic_ops", ctx.imports)


class TestRenderEnableRls(unittest.TestCase):
    def test_output(self):
        ctx = _mock_autogen_context()
        op = alembic_ops.EnableRlsOp("users")
        result = alembic_ops.render_enable_rls(ctx, op)
        self.assertIn("enable_rls", result)
        self.assertIn("'users'", result)
        self.assertNotIn("force", result)
        self.assertIn("import typing", ctx.imports)

    def test_output_without_force(self):
        ctx = _mock_autogen_context()
        op = alembic_ops.EnableRlsOp("users", force=False)
        result = alembic_ops.render_enable_rls(ctx, op)
        self.assertEqual(
            result,
            "typing.cast(alembic_ops.RLSOp, op).enable_rls('users', force=False)",
        )


class TestRenderDisableRls(unittest.TestCase):
    def test_output(self):
        ctx = _mock_autogen_context()
        op = alembic_ops.DisableRlsOp("items")
        result = alembic_ops.render_disable_rls(ctx, op)
        self.assertIn("disable_rls", result)
        self.assertIn("'items'", result)
        self.assertIn("import typing", ctx.imports)


class TestCreatePolicyOp(unittest.TestCase):
    def test_init(self):
        op = alembic_ops.CreatePolicyOp(
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
        )
        self.assertEqual(op.table_name, "users")
        self.assertEqual(op.policy_name, "pol1")
        self.assertEqual(op.policy_type, "PERMISSIVE")
        self.assertEqual(op.cmd, "SELECT")
        self.assertEqual(op.expr, "id = 1")

    def test_classmethod_invokes_operation(self):
        ops = _mock_operations()
        alembic_ops.CreatePolicyOp.create_policy(
            ops,
            table_name="users",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
            policy_name="pol1",
        )
        ops.invoke.assert_called_once()
        invoked_op = ops.invoke.call_args[0][0]
        self.assertIsInstance(invoked_op, alembic_ops.CreatePolicyOp)
        self.assertEqual(invoked_op.table_name, "users")
        self.assertEqual(invoked_op.policy_name, "pol1")

    def test_reverse_returns_drop_policy_op(self):
        op = alembic_ops.CreatePolicyOp(
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
        )
        rev = op.reverse()
        self.assertIsInstance(rev, alembic_ops.DropPolicyOp)
        self.assertEqual(rev.table_name, "users")
        self.assertEqual(rev.policy_name, "pol1")
        self.assertEqual(rev.policy_type, "PERMISSIVE")
        self.assertEqual(rev.cmd, "SELECT")
        self.assertEqual(rev.expr, "id = 1")


class TestDropPolicyOp(unittest.TestCase):
    def test_init(self):
        op = alembic_ops.DropPolicyOp(
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
        )
        self.assertEqual(op.table_name, "users")
        self.assertEqual(op.policy_name, "pol1")

    def test_classmethod_invokes_operation(self):
        ops = _mock_operations()
        alembic_ops.DropPolicyOp.drop_policy(
            ops,
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
        )
        ops.invoke.assert_called_once()
        invoked_op = ops.invoke.call_args[0][0]
        self.assertIsInstance(invoked_op, alembic_ops.DropPolicyOp)
        self.assertEqual(invoked_op.table_name, "users")

    def test_reverse_returns_create_policy_op(self):
        op = alembic_ops.DropPolicyOp(
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
        )
        rev = op.reverse()
        self.assertIsInstance(rev, alembic_ops.CreatePolicyOp)
        self.assertEqual(rev.table_name, "users")
        self.assertEqual(rev.policy_name, "pol1")
        self.assertEqual(rev.policy_type, "PERMISSIVE")
        self.assertEqual(rev.cmd, "SELECT")
        self.assertEqual(rev.expr, "id = 1")


class TestCreatePolicyImpl(unittest.TestCase):
    def test_executes_generated_sql(self):
        ops = _mock_operations()
        operation = alembic_ops.CreatePolicyOp(
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
        )
        alembic_ops.create_policy(ops, operation)
        ops.execute.assert_called_once()
        executed_arg = ops.execute.call_args[0][0]
        sql_text = str(executed_arg)
        self.assertIn("CREATE POLICY", sql_text)
        self.assertIn("pol1", sql_text)


class TestDropPolicyImpl(unittest.TestCase):
    def test_executes_drop_sql(self):
        ops = _mock_operations()
        operation = alembic_ops.DropPolicyOp(
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
        )
        alembic_ops.drop_policy(ops, operation)
        ops.execute.assert_called_once_with("DROP POLICY pol1 ON users")


class TestRenderCreatePolicy(unittest.TestCase):
    def test_output(self):
        ctx = _mock_autogen_context()
        op = alembic_ops.CreatePolicyOp(
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
        )
        result = alembic_ops.render_create_policy(ctx, op)
        self.assertIn("create_policy", result)
        self.assertIn("'users'", result)
        self.assertIn("'pol1'", result)
        self.assertIn("'SELECT'", result)
        self.assertIn("'PERMISSIVE'", result)
        self.assertEqual(
            result,
            "typing.cast(alembic_ops.RLSOp, op).create_policy("
            "table_name='users', policy_name='pol1', "
            "cmd='SELECT', policy_type='PERMISSIVE', expr='id = 1')",
        )
        self.assertIn("import typing", ctx.imports)


class TestRenderDropPolicy(unittest.TestCase):
    def test_output(self):
        ctx = _mock_autogen_context()
        op = alembic_ops.DropPolicyOp(
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
        )
        result = alembic_ops.render_drop_policy(ctx, op)
        self.assertIn("drop_policy", result)
        self.assertIn("'users'", result)
        self.assertIn("'pol1'", result)
        self.assertIn("import typing", ctx.imports)


class TestCmdValue(unittest.TestCase):
    def test_with_enum(self):
        self.assertEqual(alembic_ops._cmd_value(policy.Command.select), "SELECT")

    def test_with_string(self):
        self.assertEqual(alembic_ops._cmd_value("ALL"), "ALL")


class TestCompareTableLevel(unittest.TestCase):
    """Exercise the comparator with a mocked connection (no real database)."""

    def _build_context(
        self,
        table_exists=True,
        rls_enabled=False,
        db_policies=None,
        meta_policies=None,
        tablename="users",
        schemaname=None,
        rls_forced=True,
        metadata_table_present=True,
        meta_modes=None,
    ):
        """Set up mocks for one call to compare_table_level."""
        if db_policies is None:
            db_policies = []
        if meta_policies is None:
            meta_policies = {}

        conn = mock.MagicMock()
        autogen_ctx = mock.MagicMock()
        autogen_ctx.connection = conn

        # Mock metadata_table
        metadata_table = mock.MagicMock()
        metadata_table.metadata.info = {"rls_policies": meta_policies}
        if meta_modes is not None:
            metadata_table.metadata.info["rls_modes"] = meta_modes

        # Mock modify_ops (operations list)
        modify_ops = mock.MagicMock()
        modify_ops.ops = []

        # Patch the DB-checking helpers
        with (
            mock.patch.object(
                alembic_ops, "check_table_exists", return_value=table_exists
            ),
            mock.patch.object(
                alembic_ops, "check_rls_enabled", return_value=rls_enabled
            ),
            mock.patch.object(
                alembic_ops, "check_rls_policies", return_value=db_policies
            ),
            mock.patch.object(alembic_ops, "check_rls_forced", return_value=rls_forced),
        ):
            alembic_ops.compare_table_level(
                autogen_ctx,
                modify_ops,
                schemaname,
                tablename,
                mock.MagicMock(),  # conn_table
                metadata_table if metadata_table_present else None,
            )

        return modify_ops

    def test_enable_rls_when_meta_has_but_db_does_not(self):
        meta_policy = _sample_policy()
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=False,
            meta_policies={"users": [meta_policy]},
        )
        enable_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.EnableRlsOp)
        ]
        self.assertEqual(len(enable_ops), 1)

    def test_disable_rls_when_db_has_but_meta_does_not(self):
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            meta_policies={},  # users not present => rls_enabled_meta is False
        )
        disable_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.DisableRlsOp)
        ]
        self.assertEqual(len(disable_ops), 1)

    def test_disable_rls_records_previous_force_setting(self):
        """Removing the policies of a table enabled without FORCE emits a
        disable_rls whose reverse re-enables RLS without forcing it."""
        for rls_forced in (False, True):
            modify_ops = self._build_context(
                table_exists=True,
                rls_enabled=True,
                rls_forced=rls_forced,
                meta_policies={},
            )
            (disable_op,) = [
                op for op in modify_ops.ops if isinstance(op, alembic_ops.DisableRlsOp)
            ]
            self.assertEqual(disable_op.previously_forced, rls_forced)
            self.assertEqual(disable_op.reverse().force, rls_forced)

    def test_force_only_change_reverses_to_previous_force_setting(self):
        """A table enabled without FORCE whose mode forces RLS gets an
        enable_rls whose reverse removes FORCE again instead of disabling RLS."""
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            rls_forced=False,
            meta_policies={"users": [_sample_policy()]},
        )
        (enable_op,) = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.EnableRlsOp)
        ]
        self.assertTrue(enable_op.force)
        reverse = enable_op.reverse()
        self.assertIsInstance(reverse, alembic_ops.EnableRlsOp)
        assert isinstance(reverse, alembic_ops.EnableRlsOp)
        self.assertFalse(reverse.force)

    def test_no_rls_change_when_both_enabled(self):
        meta_policy = _sample_policy()
        # Simulate a matching DB policy
        db_policy = policy.Policy(
            name=meta_policy.name,
            cmd=meta_policy.cmd,
            expr=meta_policy.expr,
            policy_type=meta_policy.policy_type,
        )
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            db_policies=[db_policy],
            meta_policies={"users": [meta_policy]},
        )
        enable_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.EnableRlsOp)
        ]
        disable_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.DisableRlsOp)
        ]
        self.assertEqual(len(enable_ops), 0)
        self.assertEqual(len(disable_ops), 0)

    def test_creates_policy_when_missing_from_db(self):
        meta_policy = _sample_policy()
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            db_policies=[],
            meta_policies={"users": [meta_policy]},
        )
        create_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.CreatePolicyOp)
        ]
        self.assertEqual(len(create_ops), 1)
        self.assertEqual(create_ops[0].table_name, "users")

    def test_drops_policy_when_missing_from_metadata(self):
        db_policy = policy.Policy(
            name="orphan_policy",
            cmd=policy.Command.select,
            expr="true",
            policy_type=policy.PolicyType.permissive,
        )
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            db_policies=[db_policy],
            meta_policies={"users": []},
        )
        drop_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.DropPolicyOp)
        ]
        self.assertEqual(len(drop_ops), 1)
        self.assertEqual(drop_ops[0].policy_name, "orphan_policy")

    def test_existing_policies_not_recreated_when_rls_disabled(self):
        """Policies present on a table with RLS disabled are not re-created."""
        meta_policy = _sample_policy()
        db_policy = policy.Policy(
            name=meta_policy.name,
            cmd=meta_policy.cmd,
            expr="(id = 1)",
            policy_type=meta_policy.policy_type,
        )
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=False,
            rls_forced=False,
            db_policies=[db_policy],
            meta_policies={"users": [meta_policy]},
        )
        self.assertEqual([type(op) for op in modify_ops.ops], [alembic_ops.EnableRlsOp])

    def test_drops_stale_policies_when_rls_disabled(self):
        """Policies left on a table with RLS disabled are dropped if unwanted."""
        db_policy = policy.Policy(
            name="stale_policy",
            cmd=policy.Command.select,
            expr="true",
            policy_type=policy.PolicyType.permissive,
        )
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=False,
            rls_forced=False,
            db_policies=[db_policy],
            meta_policies={},
        )
        self.assertEqual(
            [type(op) for op in modify_ops.ops], [alembic_ops.DropPolicyOp]
        )
        self.assertEqual(modify_ops.ops[0].policy_name, "stale_policy")

    def test_no_ops_when_names_match_despite_rewritten_expression(self):
        """Postgres rewrites stored expressions; matching names means no change."""
        meta_policy = _sample_policy()
        db_policy = policy.Policy(
            name=meta_policy.name,
            cmd=meta_policy.cmd,
            expr="postgres_rewritten_expression",
            policy_type=meta_policy.policy_type,
        )

        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            db_policies=[db_policy],
            meta_policies={"users": [meta_policy]},
        )
        self.assertEqual(modify_ops.ops, [])

    def test_recreates_policy_when_changed(self):
        """A changed policy should be dropped then re-created."""
        old_policy = _sample_policy(expr=lambda x: sql.column("id") > x)
        meta_policy = _sample_policy()

        # DB policy was created from a different version of the policy, so
        # its name carries a different hash.
        db_policy = policy.Policy(
            name=old_policy.name,
            cmd=old_policy.cmd,
            expr=old_policy.expr,
            policy_type=old_policy.policy_type,
        )

        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            db_policies=[db_policy],
            meta_policies={"users": [meta_policy]},
        )
        drop_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.DropPolicyOp)
        ]
        create_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.CreatePolicyOp)
        ]
        self.assertEqual(len(drop_ops), 1)
        self.assertEqual(len(create_ops), 1)
        self.assertEqual(drop_ops[0].policy_name, old_policy.name)
        self.assertEqual(create_ops[0].policy_name, meta_policy.name)
        # Drops are emitted before creates.
        self.assertLess(
            modify_ops.ops.index(drop_ops[0]), modify_ops.ops.index(create_ops[0])
        )

    def test_multiple_policies_generate_multiple_create_ops(self):
        """Multiple metadata policies should each produce a separate create op."""
        policy_select = _sample_policy()
        policy_update = policy.Policy.from_sqla(
            condition_args=[
                policy.ConditionArg(
                    comparator_name="account_id", type=sqlalchemy.Integer
                ),
            ],
            cmd=policy.Command.update,
            expr=lambda x: sql.column("id") == x,
        )
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            db_policies=[],
            meta_policies={"users": [policy_select, policy_update]},
        )
        create_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.CreatePolicyOp)
        ]
        self.assertEqual(len(create_ops), 2)

    def test_single_cmd_creates_policy(self):
        """A policy with a single cmd should create one op."""
        meta_policy = _sample_policy()

        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            db_policies=[],
            meta_policies={"users": [meta_policy]},
        )
        create_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.CreatePolicyOp)
        ]
        self.assertEqual(len(create_ops), 1)
        self.assertEqual(create_ops[0].cmd, "SELECT")

    def test_table_not_exists_treats_rls_as_disabled(self):
        """If the table doesn't exist yet, rls_enabled_db should be False."""
        meta_policy = _sample_policy()

        modify_ops = self._build_context(
            table_exists=False,
            rls_enabled=False,
            meta_policies={"users": [meta_policy]},
        )
        # Should get an enable op since DB doesn't have RLS
        enable_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.EnableRlsOp)
        ]
        self.assertEqual(len(enable_ops), 1)

    def test_no_enable_rls_when_table_has_empty_policies(self):
        """A table present in rls_policies with an empty list must not get ENABLE ROW LEVEL SECURITY."""
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=False,
            meta_policies={"users": []},
        )
        enable_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.EnableRlsOp)
        ]
        self.assertEqual(len(enable_ops), 0)

    def test_disable_rls_when_table_has_empty_policies_but_rls_enabled_in_db(self):
        """When the DB has RLS enabled but the metadata has an empty policy list, DISABLE ROW LEVEL SECURITY must be issued."""
        modify_ops = self._build_context(
            table_exists=True,
            rls_enabled=True,
            db_policies=[],
            meta_policies={"users": []},
        )
        disable_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.DisableRlsOp)
        ]
        self.assertEqual(len(disable_ops), 1)

    def test_enable_rls_when_enabled_but_not_forced(self):
        """Tables with RLS enabled but not forced get re-enabled (and forced)."""
        meta_policy = _sample_policy()
        db_policy = policy.Policy(
            name=meta_policy.name,
            cmd=meta_policy.cmd,
            expr=meta_policy.expr,
            policy_type=meta_policy.policy_type,
        )
        modify_ops = self._build_context(
            rls_enabled=True,
            rls_forced=False,
            db_policies=[db_policy],
            meta_policies={"users": [meta_policy]},
        )
        self.assertEqual(len(modify_ops.ops), 1)
        self.assertIsInstance(modify_ops.ops[0], alembic_ops.EnableRlsOp)
        self.assertTrue(modify_ops.ops[0].force)

    def _matching_db_policy(self, meta_policy):
        return policy.Policy(
            name=meta_policy.name,
            cmd=meta_policy.cmd,
            expr=meta_policy.expr,
            policy_type=meta_policy.policy_type,
        )

    def test_enable_mode_enables_without_force(self):
        """Tables in ``enable`` mode are enabled without FORCE."""
        modify_ops = self._build_context(
            rls_enabled=False,
            meta_policies={"users": [_sample_policy()]},
            meta_modes={"users": policy.RlsMode.enable},
        )
        enable_ops = [
            op for op in modify_ops.ops if isinstance(op, alembic_ops.EnableRlsOp)
        ]
        self.assertEqual(len(enable_ops), 1)
        self.assertFalse(enable_ops[0].force)

    def test_enable_mode_unforces_forced_table(self):
        """Forced tables switched to ``enable`` mode are re-enabled without FORCE."""
        meta_policy = _sample_policy()
        modify_ops = self._build_context(
            rls_enabled=True,
            rls_forced=True,
            db_policies=[self._matching_db_policy(meta_policy)],
            meta_policies={"users": [meta_policy]},
            meta_modes={"users": policy.RlsMode.enable},
        )
        self.assertEqual(len(modify_ops.ops), 1)
        self.assertIsInstance(modify_ops.ops[0], alembic_ops.EnableRlsOp)
        self.assertFalse(modify_ops.ops[0].force)

    def test_enable_mode_no_ops_when_not_forced(self):
        meta_policy = _sample_policy()
        modify_ops = self._build_context(
            rls_enabled=True,
            rls_forced=False,
            db_policies=[self._matching_db_policy(meta_policy)],
            meta_policies={"users": [meta_policy]},
            meta_modes={"users": "ENABLE"},
        )
        self.assertEqual(modify_ops.ops, [])

    def test_enable_and_force_mode_explicit(self):
        modify_ops = self._build_context(
            rls_enabled=False,
            meta_policies={"users": [_sample_policy()]},
            meta_modes={"users": policy.RlsMode.enable_and_force},
        )
        self.assertIsInstance(modify_ops.ops[0], alembic_ops.EnableRlsOp)
        self.assertTrue(modify_ops.ops[0].force)

    def test_schema_qualified_table_matches_metadata(self):
        """Policies registered under ``schema.table`` are found for that table."""
        meta_policy = _sample_policy()
        db_policy = policy.Policy(
            name=meta_policy.name,
            cmd=meta_policy.cmd,
            expr=meta_policy.expr,
            policy_type=meta_policy.policy_type,
        )
        modify_ops = self._build_context(
            rls_enabled=True,
            db_policies=[db_policy],
            meta_policies={"myschema.users": [meta_policy]},
            schemaname="myschema",
        )
        self.assertEqual(modify_ops.ops, [])

    def test_schema_qualified_ops_carry_schema(self):
        """Ops generated for a schema-qualified table carry the schema."""
        meta_policy = _sample_policy()
        orphan = policy.Policy(
            name="orphan_policy",
            cmd=policy.Command.select,
            expr="true",
            policy_type=policy.PolicyType.permissive,
        )
        modify_ops = self._build_context(
            rls_enabled=False,
            meta_policies={"myschema.users": [meta_policy]},
            schemaname="myschema",
        )
        self.assertEqual(
            [op.schemaname for op in modify_ops.ops], ["myschema", "myschema"]
        )
        modify_ops = self._build_context(
            rls_enabled=True,
            db_policies=[orphan],
            meta_policies={"myschema.users": [meta_policy]},
            schemaname="myschema",
        )
        self.assertEqual(
            [op.schemaname for op in modify_ops.ops], ["myschema", "myschema"]
        )

    def test_no_ops_for_dropped_table_without_rls(self):
        """A table being dropped without RLS on it produces no RLS ops."""
        modify_ops = self._build_context(
            rls_enabled=False, metadata_table_present=False
        )
        self.assertEqual(modify_ops.ops, [])

    def test_dropped_table_records_rls_state(self):
        """Dropping a table with RLS on emits a disable_rls whose reverse
        enables RLS again, with the table's previous FORCE setting."""
        for rls_forced in (False, True):
            modify_ops = self._build_context(
                rls_enabled=True,
                rls_forced=rls_forced,
                metadata_table_present=False,
            )
            (disable_op,) = modify_ops.ops
            self.assertIsInstance(disable_op, alembic_ops.DisableRlsOp)
            self.assertEqual(disable_op.reverse().force, rls_forced)

    def test_external_policy_is_not_dropped(self):
        """External policies that exist in the database are left untouched."""
        db_policy = policy.Policy(
            name="legacy_policy",
            cmd=policy.Command.select,
            expr="true",
            policy_type=policy.PolicyType.permissive,
        )
        modify_ops = self._build_context(
            rls_enabled=True,
            db_policies=[db_policy],
            meta_policies={"users": [policy.ExternalPolicy(name="legacy_policy")]},
        )
        self.assertEqual(modify_ops.ops, [])

    def test_external_policy_is_not_created(self):
        """External policies missing from the database are not created."""
        modify_ops = self._build_context(
            rls_enabled=True,
            meta_policies={"users": [policy.ExternalPolicy(name="legacy_policy")]},
        )
        self.assertEqual(modify_ops.ops, [])

    def test_external_policy_alongside_native_policies(self):
        """Native policies are managed while external ones are kept."""
        meta_policy = _sample_policy()
        external_db_policy = policy.Policy(
            name="legacy_policy",
            cmd=policy.Command.select,
            expr="true",
            policy_type=policy.PolicyType.permissive,
        )
        stale_db_policy = policy.Policy(
            name="stale_policy",
            cmd=policy.Command.select,
            expr="true",
            policy_type=policy.PolicyType.permissive,
        )
        modify_ops = self._build_context(
            rls_enabled=True,
            db_policies=[external_db_policy, stale_db_policy],
            meta_policies={
                "users": [policy.ExternalPolicy(name="legacy_policy"), meta_policy]
            },
        )
        self.assertEqual(
            [(type(op), op.policy_name) for op in modify_ops.ops],
            [
                (alembic_ops.DropPolicyOp, "stale_policy"),
                (alembic_ops.CreatePolicyOp, meta_policy.name),
            ],
        )

    def test_only_external_policies_keeps_rls_enabled(self):
        """A table with only external policies still has RLS enabled."""
        meta = {"users": [policy.ExternalPolicy(name="legacy_policy")]}
        modify_ops = self._build_context(rls_enabled=False, meta_policies=meta)
        self.assertEqual([type(op) for op in modify_ops.ops], [alembic_ops.EnableRlsOp])
        modify_ops = self._build_context(rls_enabled=True, meta_policies=meta)
        self.assertEqual(modify_ops.ops, [])

    def test_suppressed_by_env_var(self):
        """RLS_SUPPRESS_ALEMBIC_GENERATION disables all RLS autogenerate ops."""
        orphan = policy.Policy(
            name="orphan_policy",
            cmd=policy.Command.select,
            expr="true",
            policy_type=policy.PolicyType.permissive,
        )
        for value in ("1", "true", "TRUE", "yes", "on"):
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"RLS_SUPPRESS_ALEMBIC_GENERATION": value}
                ):
                    modify_ops = self._build_context(
                        rls_enabled=True,
                        db_policies=[orphan],
                        meta_policies={"users": [_sample_policy()]},
                    )
                self.assertEqual(modify_ops.ops, [])
        for value in ("", "0", "false", "no"):
            with self.subTest(value=value):
                with mock.patch.dict(
                    os.environ, {"RLS_SUPPRESS_ALEMBIC_GENERATION": value}
                ):
                    modify_ops = self._build_context(
                        rls_enabled=True,
                        db_policies=[orphan],
                        meta_policies={"users": [_sample_policy()]},
                    )
                self.assertEqual(len(modify_ops.ops), 2)


class TestSchemaQualifiedPolicyOps(unittest.TestCase):
    def _create_op(self) -> alembic_ops.CreatePolicyOp:
        return alembic_ops.CreatePolicyOp(
            table_name="users",
            policy_name="pol1",
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
            schemaname="myschema",
        )

    def test_create_policy_uses_schema(self):
        ops = _mock_operations()
        alembic_ops.create_policy(ops, self._create_op())
        self.assertIn("ON myschema.users", str(ops.execute.call_args[0][0]))

    def test_drop_policy_uses_schema(self):
        ops = _mock_operations()
        alembic_ops.drop_policy(ops, self._create_op().reverse())
        ops.execute.assert_called_once_with("DROP POLICY pol1 ON myschema.users")

    def test_reverse_keeps_schema(self):
        rev = self._create_op().reverse()
        self.assertEqual(rev.schemaname, "myschema")
        self.assertEqual(rev.reverse().schemaname, "myschema")

    def test_renderers_include_schema(self):
        ctx = _mock_autogen_context()
        create_op = self._create_op()
        for result in (
            alembic_ops.render_create_policy(ctx, create_op),
            alembic_ops.render_drop_policy(ctx, create_op.reverse()),
            alembic_ops.render_enable_rls(
                ctx, alembic_ops.EnableRlsOp("users", schemaname="myschema")
            ),
            alembic_ops.render_disable_rls(
                ctx, alembic_ops.DisableRlsOp("users", schemaname="myschema")
            ),
        ):
            self.assertIn("schemaname='myschema'", result)


class TestIdentifierQuoting(unittest.TestCase):
    """Reserved words, mixed case and special characters must be quoted."""

    def _policy_op(self, **kw) -> alembic_ops.CreatePolicyOp:
        return alembic_ops.CreatePolicyOp(
            table_name=kw.get("table_name", "user"),
            policy_name=kw.get("policy_name", "My Policy"),
            policy_type="PERMISSIVE",
            cmd="SELECT",
            expr="id = 1",
            schemaname=kw.get("schemaname", "MySchema"),
        )

    def test_enable_rls_quotes_identifiers(self):
        for tablename, schemaname, expected in (
            ("user", None, '"user"'),
            ("Order", None, '"Order"'),
            ("Docs", "MySchema", '"MySchema"."Docs"'),
            ("users", "myschema", "myschema.users"),
        ):
            with self.subTest(tablename=tablename, schemaname=schemaname):
                ops = _mock_operations()
                alembic_ops.enable_rls(
                    ops, alembic_ops.EnableRlsOp(tablename, schemaname=schemaname)
                )
                self.assertEqual(
                    ops.execute.call_args_list,
                    [
                        mock.call(f"ALTER TABLE {expected} ENABLE ROW LEVEL SECURITY"),
                        mock.call(f"ALTER TABLE {expected} FORCE ROW LEVEL SECURITY"),
                    ],
                )

    def test_disable_rls_quotes_identifiers(self):
        ops = _mock_operations()
        alembic_ops.disable_rls(
            ops, alembic_ops.DisableRlsOp("user", schemaname="MySchema")
        )
        self.assertEqual(
            ops.execute.call_args_list,
            [
                mock.call('ALTER TABLE "MySchema"."user" NO FORCE ROW LEVEL SECURITY'),
                mock.call('ALTER TABLE "MySchema"."user" DISABLE ROW LEVEL SECURITY'),
            ],
        )

    def test_create_policy_quotes_identifiers(self):
        ops = _mock_operations()
        alembic_ops.create_policy(ops, self._policy_op())
        self.assertIn(
            'CREATE POLICY "My Policy" ON "MySchema"."user"',
            str(ops.execute.call_args[0][0]),
        )

    def test_drop_policy_quotes_identifiers(self):
        ops = _mock_operations()
        alembic_ops.drop_policy(ops, self._policy_op().reverse())
        ops.execute.assert_called_once_with(
            'DROP POLICY "My Policy" ON "MySchema"."user"'
        )

    def test_colons_in_identifiers_are_not_bind_params(self):
        ops = _mock_operations()
        alembic_ops.drop_policy(
            ops, self._policy_op(policy_name="a :b", table_name="t:x").reverse()
        )
        stmt = sqlalchemy.text(ops.execute.call_args[0][0])
        self.assertEqual(stmt.compile().params, {})
        self.assertEqual(str(stmt), 'DROP POLICY "a :b" ON "MySchema"."t:x"')


class TestCheckExprAndRoles(unittest.TestCase):
    def _op_kwargs(self, **kwargs: typing.Any) -> dict[str, typing.Any]:
        return {
            "table_name": "users",
            "policy_name": "pol1",
            "policy_type": "PERMISSIVE",
            "cmd": "UPDATE",
            "expr": "id = 1",
            **kwargs,
        }

    def test_reads_roles_and_check_expr_from_db(self) -> None:
        conn = mock.MagicMock()
        conn.execute.return_value.fetchall.return_value = [
            ("all_pol", "PERMISSIVE", "ALL", ["public"], "a", None),
            ("upd_pol", "PERMISSIVE", "UPDATE", ["app", "admin"], "a", "b"),
            ("upd_same", "PERMISSIVE", "UPDATE", ["public"], "a", "a"),
            ("ins_pol", "RESTRICTIVE", "INSERT", ["app"], None, "c"),
        ]
        policies = {
            p.name: p for p in alembic_ops.check_rls_policies(conn, None, "users")
        }
        self.assertIsNone(policies["all_pol"].roles)
        self.assertIsNone(policies["all_pol"].check_expr)
        self.assertEqual(policies["upd_pol"].roles, ("app", "admin"))
        self.assertEqual(policies["upd_pol"].expr, "a")
        self.assertEqual(policies["upd_pol"].check_expr, "b")
        self.assertIsNone(policies["upd_same"].check_expr)
        self.assertEqual(policies["ins_pol"].expr, "c")
        self.assertIsNone(policies["ins_pol"].check_expr)
        self.assertEqual(policies["ins_pol"].roles, ("app",))

    def test_create_policy_renders_check_expr_and_roles(self) -> None:
        ops = _mock_operations()
        alembic_ops.create_policy(
            ops,
            alembic_ops.CreatePolicyOp(
                **self._op_kwargs(check_expr="id = 2", roles=["app"])
            ),
        )
        self.assertEqual(
            str(ops.execute.call_args[0][0]),
            "CREATE POLICY pol1 ON users AS PERMISSIVE FOR UPDATE TO app "
            "USING (id = 1) WITH CHECK (id = 2)",
        )

    def test_reverse_keeps_check_expr_and_roles(self) -> None:
        op = alembic_ops.CreatePolicyOp(
            **self._op_kwargs(check_expr="id = 2", roles=["app"])
        )
        rev = op.reverse()
        self.assertIsInstance(rev, alembic_ops.DropPolicyOp)
        self.assertEqual(rev.check_expr, "id = 2")
        self.assertEqual(rev.roles, ("app",))
        back = rev.reverse()
        self.assertIsInstance(back, alembic_ops.CreatePolicyOp)
        self.assertEqual(back.roles, ("app",))

    def test_renderers_include_check_expr_and_roles_only_when_set(self) -> None:
        renderers: list[tuple[typing.Callable[..., str], type[typing.Any]]] = [
            (alembic_ops.render_create_policy, alembic_ops.CreatePolicyOp),
            (alembic_ops.render_drop_policy, alembic_ops.DropPolicyOp),
        ]
        for render, op_class in renderers:
            with self.subTest(render=render.__name__):
                plain = render(_mock_autogen_context(), op_class(**self._op_kwargs()))
                self.assertNotIn("check_expr", plain)
                self.assertNotIn("roles", plain)
                full = render(
                    _mock_autogen_context(),
                    op_class(
                        **self._op_kwargs(check_expr="id = 2", roles=["app"]),
                        schemaname="s",
                    ),
                )
                self.assertTrue(
                    full.endswith(
                        "expr='id = 1', check_expr='id = 2', roles=['app'], "
                        "schemaname='s')"
                    )
                )

    def test_compare_creates_policy_with_check_expr_and_roles(self) -> None:
        meta_policy = policy.Policy.from_sqla(
            expr=lambda x: sql.column("id") == x,
            check_expr=lambda x: sql.column("id") > x,
            condition_args=[
                policy.ConditionArg(
                    comparator_name="account_id", type=sqlalchemy.Integer
                ),
            ],
            cmd=policy.Command.update,
            roles=["app"],
        )
        modify_ops = TestCompareTableLevel()._build_context(
            table_exists=True,
            rls_enabled=True,
            meta_policies={"users": [meta_policy]},
        )
        (create_op,) = modify_ops.ops
        self.assertIsInstance(create_op, alembic_ops.CreatePolicyOp)
        self.assertEqual(create_op.check_expr, meta_policy.check_expr)
        self.assertEqual(create_op.roles, ("app",))

    def test_compare_rejects_duplicate_policy_names(self) -> None:
        with self.assertRaises(ValueError):
            TestCompareTableLevel()._build_context(
                meta_policies={"users": [_sample_policy(), _sample_policy()]},
            )


if __name__ == "__main__":
    unittest.main()
