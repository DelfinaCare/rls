# Alembic Rls Docs
This is a guide on how to setup and use alembic with the rls package.

## Setting up alembic
Alembic is an optional dependency, installed with `pip install "rls[alembic]"`.

alembic must be initialized by our extended metadata first to be used when creating policies.

the rls policies are registered as metadata info and can be used with alembic

in the `env.py` file you can use `register` to register your base, which is the recommended approach:

```python
from rls import base_wrapper

register.base_wrapper(Base)
target_metadata = Base.metadata
```

## Creating Policies in alembic revisions


To create a policy in alembic revision `manually` you have to keep in mind the following custom alembic operations:
- `op.create_policy` : to create a policy for a table
- `op.drop_policy` : to drop a policy for a table
- `op.enable_rls` : to enable (and force) row level security on a table
- `op.disable_rls` : to disable row level security on a table

All four operations accept an optional `schemaname` argument for tables outside the default schema. Autogenerate fills it in for schema-qualified tables (e.g. `__table_args__ = {"schema": "myschema"}`).

Table, schema and policy names are passed unquoted and are quoted as needed, so reserved words (e.g. `user`, `order`), mixed-case names and policy names with spaces work as expected.

Tables without a schema are looked up in the connection's `current_schema()` (the first existing schema on its `search_path`), not assumed to be in `public`.

Autogenerate compares against the policies that exist on a table even when RLS is currently disabled on it, so existing policies are not re-created and stale ones are dropped.

When a migration drops a table that has RLS enabled, autogenerate also emits `op.disable_rls(...)` for it before the drop, recording whether RLS was forced. The downgrade re-creates the table and then enables (and, if it was, forces) RLS on it again, before re-creating its policies.

Policies declared as `ExternalPolicy` are managed outside of this package: autogenerate never creates or drops them. Setting the `RLS_SUPPRESS_ALEMBIC_GENERATION` environment variable to `1` (or `true`, `yes`, `on`) disables all RLS autogenerate operations. Both are intended for migrating an existing RLS codebase, see the [migration guide](./migration.md).

Policies declared with `Policy.from_column` or `Policy.delegated_access` are built from the relationships' join conditions when autogenerate runs, which configures the SQLAlchemy mappers. Like any other policy, their name ends with a hash of the generated expression, so changing the relationship's join (e.g. renaming the foreign key column) drops and re-creates the policy.

Policies can read other tables and their columns, so when a migration also changes the schema, autogenerate drops policies at the start of the migration and creates them at its end, with all other operations in between. That way a policy never reads a table or column that does not exist yet, and never blocks dropping one. A migration that only changes RLS keeps each table's operations together.

**Warning**: autogenerate drops any policy on a table in your metadata that is not declared in `__rls_policies__`, and disables RLS on tables that declare no policies.

**Note**: `automatically` creating policies in alembic is supported by the package but it is recommended to always check them before running the upgrade head command

**Note**: by default, generated policy names end with a short base-36 hash (`0-9a-z`) of the policy definition (e.g. `permissive_account_id_select_k3x9q2m7`). Postgres rewrites policy expressions when storing them, so autogenerate detects changes by comparing policy names rather than expressions: when a policy's definition changes, its name changes, and autogenerate drops the old policy and creates the new one.

### Plain policy names

With `register.base_wrapper(Base, hash_policy_names=False)`, names have no hash (see [Policy names](./README.md#policy-names)), so autogenerate compares the definitions of policies that have the same name. Since Postgres rewrites expressions when storing them, it creates each declared policy under a temporary name in a savepoint, reads it back, and rolls back. If the two differ, the migration drops the policy and creates it again under the same name.

- This only happens where autogenerate runs (`alembic revision --autogenerate`, `alembic check`), never when a migration is applied.
- The connection must be allowed to create policies, so it must own the tables or be a superuser.
- Creating a policy locks its table (`ACCESS EXCLUSIVE`) until the rollback right after, so run autogenerate against a development database rather than one in use.
- A policy that uses a table, column or function the database does not have yet counts as changed.
- Switching an existing database from hashed to plain names, or back, drops and re-creates every policy once.

### op.create_policy(table_name: str, policy_name: str, policy_type: str, cmd: str, expr: str, schemaname: str | None = None, check_expr: str | None = None, roles: list[str] | None = None)
Creates a policy for a table with the given name, policy type, policy name, command, and expression. The expressions are used as-is, so any `rls.bypass_rls` clause must already be part of them. `check_expr` is an optional separate `WITH CHECK` expression for `UPDATE` and `ALL` policies, and `roles` the roles the policy applies to (`TO ...`, all roles if omitted). Autogenerate only renders `check_expr` and `roles` when they are set.

```python
from alembic import op

op.create_policy(
    table_name="accounts",
    policy_type="PERMISSIVE",
    policy_name="accounts_select",
    cmd="SELECT",
    expr="true",
)
```

### op.drop_policy(table_name: str, policy_name: str, policy_type: str, cmd: str, expr: str, schemaname: str | None = None, check_expr: str | None = None, roles: list[str] | None = None)
Drops a policy for a table with the given name, policy name, command, and expression

```python
from alembic import op

op.drop_policy(
    table_name="accounts",
    policy_type="PERMISSIVE",
    policy_name="accounts_select",
    cmd="SELECT",
    expr="true",
)
```

**Note**: the `expr`, `cmd`, `policy_type` (and the optional `check_expr` and `roles`) are not used in the drop operation but are kept so the operation can be reversed


### op.create_rls_row_visible_function(table_name: str, column_name: str, key_type: str, schemaname: str | None = None, replaces: bool = False) / op.drop_rls_row_visible_function(table_name: str, column_name: str, key_type: str, schemaname: str | None = None)

Create (or replace) and drop the helper function `rls_visible_<table>_<column>_<hash>(<key_type>)`, in the table's schema (the connection's `current_schema()` for a table without one), that the policies generated by `Policy.delegated_access(..., link_policies=True)` call to check whether the session can see a row of `table_name`. Autogenerate emits `create_rls_row_visible_function(...)` before the policies it creates, and after the migration's other schema changes (e.g. the types its argument uses), for each function a policy uses that the database lacks or has an outdated version of, and `drop_rls_row_visible_function(...)` at the end for each generated function no longer used (the generated functions are recognized by a marker comment in their body). A function is only dropped if its table passes the migration's `include_name` filter and every policy still calling it is on a table of the metadata, so a function used by another base's policies is left alone. The downgrade of a create drops the function only if the migration created it (`replaces=False`).

### op.create_rls_path_view(name: str, definition: str, schemaname: str | None = None) / op.drop_rls_path_view(name: str, definition: str, schemaname: str | None = None)

Create and drop a view `rls_path_<table>_<hash>` that the policies generated by `Policy.from_column` and `Policy.delegated_access` (with `strategy="auto"`) read the tables of their path through (see the [README](./README.md#how-they-are-written)). Create runs `CREATE VIEW ... WITH (security_barrier) AS <definition>` and grants `SELECT` on the view to `PUBLIC` (the definition calls the privilege check below, so a role that may not read the columns of its path gets `permission denied`); the definition is kept on the drop so it can be reversed. The name ends with a hash of the schema and definition, so a view is never altered: a changed path gets a new view.

Autogenerate emits `create_rls_path_view(...)` for each view a policy uses that the database lacks, before the policies it creates and after the migration's other schema changes, and `drop_rls_path_view(...)` for each `rls_path_*` view that no declared policy uses, right after the migration drops the policies, and only if every policy that depends on it is dropped by the same migration. A view is left alone while a policy not managed by the migration (e.g. of another base) still reads it.

**Note**: a view reads the columns of its path, so Postgres refuses to drop or change the type of one of these columns while the view exists. Change the path's policies in one migration (which drops the old view) and the column in the next, or drop the view first by hand.

### op.create_rls_privilege_check(name: str, body: str, schemaname: str | None = None) / op.drop_rls_privilege_check(name: str, body: str, schemaname: str | None = None)

Create and drop the function `rls_require_select_<hash>(regclass, text[])` that path policies and their views call to raise `permission denied for table ...` (SQLSTATE `42501`) when the role running the statement may not `SELECT` the columns of a table they do not read themselves (see the [README](./README.md#how-they-are-written)). Create runs `CREATE OR REPLACE FUNCTION` with the PL/pgSQL `body` (in `current_schema()` without `schemaname`); the body is kept on the drop so it can be reversed. The name ends with a hash of the body, so the function is never replaced by a different one.

Autogenerate emits `create_rls_privilege_check(...)` for each schema that needs the function and lacks it, before the views and policies it creates, and `drop_rls_privilege_check(...)` for each `rls_require_select_*` function nothing declared calls, at the end of the migration, and only if every policy and view that depends on it is dropped by the same migration.

### op.enable_rls(tablename: str, schemaname: str | None = None, force: bool = True)
Enables and forces row level security on a table with the given name (`ENABLE ROW LEVEL SECURITY` followed by `FORCE ROW LEVEL SECURITY`). Forcing RLS means the table owner, which is usually the role that runs migrations and often the role the application connects as, is also subject to the policies.

With `force=False` RLS is enabled but not forced (`ENABLE ROW LEVEL SECURITY` followed by `NO FORCE ROW LEVEL SECURITY`), so the table owner bypasses the policies. Autogenerate uses this for models with `__rls_mode__ = RlsMode.enable`.

Autogenerate also emits `op.enable_rls` for tables whose `FORCE` setting does not match the model's `__rls_mode__`, for example tables migrated with an older version of this package, which enabled RLS without forcing it.

```python
from alembic import op

op.enable_rls("accounts")
op.enable_rls("audit_log", force=False)
```

### op.disable_rls(tablename: str, schemaname: str | None = None)
Disables row level security (and removes `FORCE`) on a table with the given name

```python
from alembic import op

op.disable_rls("accounts")
```


## Limitations
- All custom operations are not picked up by mypy and will throw an error when type checked.
