# Alembic Rls Docs
This is a guide on how to setup and use alembic with the rls package.

## Setting up alembic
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
- `op.create_rls_access_set` / `op.drop_rls_access_set` : to create and drop the helper function or view of an access set

All four operations accept an optional `schemaname` argument for tables outside the default schema. Autogenerate fills it in for schema-qualified tables (e.g. `__table_args__ = {"schema": "myschema"}`).

Table, schema and policy names are passed unquoted and are quoted as needed, so reserved words (e.g. `user`, `order`), mixed-case names and policy names with spaces work as expected.

Tables without a schema are looked up in the connection's `current_schema()` (the first existing schema on its `search_path`), not assumed to be in `public`.

Autogenerate compares against the policies that exist on a table even when RLS is currently disabled on it, so existing policies are not re-created and stale ones are dropped.

Policies declared as `ExternalPolicy` are managed outside of this package: autogenerate never creates or drops them. Setting the `RLS_SUPPRESS_ALEMBIC_GENERATION` environment variable to `1` (or `true`, `yes`, `on`) disables all RLS autogenerate operations. Both are intended for migrating an existing RLS codebase, see the [migration guide](./migration.md).

Policies declared with `Policy.from_relationship` are built from the relationship's join condition when autogenerate runs, which configures the SQLAlchemy mappers. Like any other policy, their name ends with a hash of the generated expression, so changing the relationship's join (e.g. renaming the foreign key column) drops and re-creates the policy.

Policies can read other tables and their columns, so when a migration also changes the schema, autogenerate drops policies at the start of the migration and creates them at its end, with all other operations in between. That way a policy never reads a table or column that does not exist yet, and never blocks dropping one. A migration that only changes RLS keeps each table's operations together.

**Warning**: autogenerate drops any policy on a table in your metadata that is not declared in `__rls_policies__`, and disables RLS on tables that declare no policies.

**Note**: `automatically` creating policies in alembic is supported by the package but it is recommended to always check them before running the upgrade head command

**Note**: generated policy names end with a short base-36 hash (`0-9a-z`) of the policy definition (e.g. `permissive_account_id_select_k3x9q2m7`). Postgres rewrites policy expressions when storing them, so autogenerate detects changes by comparing policy names rather than expressions: when a policy's definition changes, its name changes, and autogenerate drops the old policy and creates the new one.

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

Create (or replace) and drop the helper function `rls_visible_<table>_<column>_<hash>(<key_type>)`, in the table's schema (the connection's `current_schema()` for a table without one), that the policies generated by `Policy.from_relationship(..., link_policies=True)` call to check whether the session can see a row of `table_name`. Autogenerate emits `create_rls_row_visible_function(...)` before the policies it creates, and after the migration's other schema changes (e.g. the types its argument uses), for each function a policy uses that the database lacks or has an outdated version of, and `drop_rls_row_visible_function(...)` at the end for each generated function no longer used (the generated functions are recognized by a marker comment in their body). A function is only dropped if its table passes the migration's `include_name` filter and every policy still calling it is on a table of the metadata, so a function used by another base's policies is left alone. The downgrade of a create drops the function only if the migration created it (`replaces=False`).

### op.create_rls_access_set(kind: str, name: str, create: list[str], drop: str, schemaname: str | None = None) / op.drop_rls_access_set(kind: str, name: str, create: list[str], drop: str, schemaname: str | None = None)

Create and drop the database object (`kind` is `FUNCTION` or `VIEW`) of a [access set](./README.md#access-sets). `create` holds the statements that create it (the `CREATE`, then its grants and owner) and `drop` the statement that drops it, so a migration does not depend on the declarations it was generated from. `create_rls_access_set` also runs a `COMMENT` that marks the object as managed by this package and stores both. The helper's name ends with a hash of its whole definition, so a helper is never altered: changing an access set creates a helper with a new name, renames the policies that use it, and drops the old one. Autogenerate emits `create_rls_access_set(...)` for each helper a policy uses that the database lacks, before the policies it creates (and after the migration's other schema changes, such as the tables the helper reads), and `drop_rls_access_set(...)` for each marked helper, in any schema, that the metadata no longer uses, once every policy that uses it is dropped by the migration: right after the policy drops (before the tables it reads may be dropped), or, if some of those policies go with their table, after the table drops. A helper still used by a policy the migration keeps (e.g. on a table excluded by `include_name`, or of another base) is left alone, as is one whose schema the `include_name` filter excludes. The downgrade of a drop recreates the helper from the statements stored in its comment.

### op.check_rls_access_set_owners(views: list[str], objects=(), tables=(), keys=(), policies=(), comments=())

Check, at the end of a migration, what access sets and path policies rely on:

- `views`: raise `rls.access_set.AccessSetOwnerError` if the owner of one of them is subject to the row level security of a table it reads (see [ownership](./README.md#access-sets));
- `objects` (`[kind, name, owner or None]`): raise `AccessSetOwnerError` if an existing access set object is not owned by its `owner`, or, without one, by an administrator or the migrating role. Helper names are predictable, so another role able to create objects could otherwise create one first;
- `tables` (`[table, declares policies]`) and `keys` (`[table, column, referenced table, referenced column]`): raise `rls.paths.PathAssumptionError` if a table a path policy left out or reads through a view has a restrictive `SELECT`/`ALL` policy, or row level security without declared policies, or if a foreign key a path left a table out by is missing, `NOT VALID` or deferrable (Alembic does not compare constraint validity);
- `policies` (`[table, policy name, statement]`): raise `PathAssumptionError` if a permissive policy that proves the session sees the rows of such a table is not in the database as declared (for instance, because `include_object` excluded its table from the migration, or it was altered). The statement creates the declared policy under a temporary name derived from its name (`paths.proof_check_name`); the check compares the two as Postgres stores them (type, command, roles and expression) and drops the temporary one.
- `comments` (`[table, policy name, comment]`): writes each path policy's comment, which stores what it assumes. Online, the check then verifies what every path policy in the database assumes (`rls.paths.check_installed_path_policies`), declared or not, so a policy a migration left in place (its table excluded by a filter, say) refuses a later restriction on its path. Offline scripts write the comments, but only check the policies the migration declares.

Autogenerate puts it at the end of a migration that changes policies, row level security, access sets, foreign keys or tables, with everything the metadata uses (and whenever the database has path policies), so it checks the final state; a migration without changes stays empty. In offline (`--sql`) mode it writes the same checks into the script, as `DO` blocks that raise an exception if one fails, so the script refuses a database it was not generated for. Its downgrade checks nothing.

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
