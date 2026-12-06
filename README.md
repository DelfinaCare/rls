# rls

Adds PostgreSQL row-level security (RLS) support to your Python application by extending `sqlalchemy` and `alembic`.

### Goals and threat model

The goal of this package is to protect against **application logic mistakes**, such as a query that forgets to filter by the current account, by making data access rules declarative, easy to understand and easy to audit. Policies live next to the models they protect, and every query run through an `RlsSession` is filtered by them.

It is **not** a defense against hostile SQL (for example SQL injection or untrusted users with direct database access). RLS context values, including `rls.bypass_rls`, are ordinary PostgreSQL settings that any SQL running on the connection can change, by design.

> **Warning: migrating an existing RLS setup.** Once registered with alembic, this package manages RLS for every table in your metadata: autogenerate (and `create_policies_no_commit`) **drops existing policies** that are not declared in `__rls_policies__` and **disables RLS** on tables that declare no policies. If your database already has RLS policies, read the [migration guide](./migration.md) before using the alembic integration.

### Assumptions

What this package guarantees, in particular that `Policy.from_path` only leaves a table out of a path or reads it through a view when that shows the session exactly the rows the inline subquery would, holds under these assumptions. It does not check them against the database.

1. **Only this package changes row level security on the tables of the metadata.** Policies are created, altered and dropped by its Alembic integration or `create_policies_no_commit`, which drop undeclared policies and disable RLS on tables that declare none; policies managed elsewhere are declared as `ExternalPolicy` (which no path proof relies on). Hand-written policies, including ones built from [access sets](#access-sets), are declared too, and never count toward a path proof.
2. **The data satisfies its declared constraints.** Foreign keys are valid, immediate and enforced for every row: never `NOT VALID`, never bypassed (`session_replication_role = replica`, as `pg_restore --disable-triggers` and logical replication use, or triggers disabled and enabled again), and a referenced table has no inheritance children (whose rows a foreign key does not check). Unique columns are unique.
3. **Declarations do not change after they are registered.** `__rls_policies__` is read once, when the class is mapped (and `table_policies` when called), into a tuple of frozen policies: later changes to the list are not seen until `register.base_wrapper(Base)` registers the mapped classes again. A class mapped or a table registered later makes every table resolve again. The SQLAlchemy types of `ConditionArg`s must not be changed in place.
4. **Untrusted roles cannot create objects in the schemas that hold the tables or the access set helpers**, nor own them. Helper names are predictable, so the package also checks that an object found under one is owned by its configured owner, an administrator or the migrating role.

---

## Installation

```bash
pip install rls
```

## Usage

### Defining Policies

Attach `__rls_policies__` to any SQLAlchemy model to declare which RLS policies should apply to it. For a full working example see [`test/models.py`](test/models.py).

```python
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)

    __rls_policies__ = [
        Policy.from_sqla(
            expr=lambda x: column("id") == x,
            condition_args=[
                ConditionArg(comparator_name="account_id", type=Integer),
            ],
            cmd=Command.all,
        ),
    ]


class Item(Base):
    __tablename__ = "items"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, index=True)
    description = Column(String)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"))

    owner = relationship("User")

    __rls_policies__ = [
        Policy.from_sqla(
            expr=lambda x: column("owner_id") == x,
            condition_args=[
                ConditionArg(comparator_name="account_id", type=Integer),
            ],
            cmd=Command.all,
        ),
        Policy.from_sqla(
            expr=lambda x: column("owner_id") > x,
            condition_args=[
                ConditionArg(comparator_name="account_id", type=Integer),
            ],
            cmd=Command.select,
            name="greater_than_account_id",
        ),
    ]
```

#### RLS mode

By default, row level security is both enabled and forced on every table with policies (`ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`), so the table owner is also subject to the policies. Set `__rls_mode__` on a model to choose the mode per table:

```python
from rls import policy


class AuditLog(Base):
    __tablename__ = "audit_log"

    __rls_policies__ = [...]
    __rls_mode__ = policy.RlsMode.enable  # or "ENABLE"
```

| Value | Effect |
|---|---|
| `RlsMode.enable_and_force` (`"ENABLE_AND_FORCE"`, default) | RLS is enabled and forced; the table owner is subject to the policies |
| `RlsMode.enable` (`"ENABLE"`) | RLS is enabled but not forced; the table owner bypasses the policies |

Changing the mode of an existing table is picked up by alembic autogenerate.

#### Inheritance

Policies are registered against the table that the declaring model maps to:

- **Joined-table inheritance**: a subclass with its own table may declare its own `__rls_policies__` (and `__rls_mode__`), which apply to the subclass's table. The parent's policies stay on the parent's table. A subclass that does not declare `__rls_policies__` adds no policies to its table.
- **Single-table inheritance**: subclasses share the parent's table, so declaring `__rls_policies__` on them raises a `TypeError`. Declare the policies on the class that defines the table.

Policies declared on an unmapped mixin apply to every model using the mixin.

#### Policy.from_sqla

`Policy.from_sqla` compiles a SQLAlchemy expression into a single policy:

- `expr`: a lambda returning a SQLAlchemy boolean expression (see [Expressions](#expressions))
- `condition_args`: the `ConditionArg`s passed to `expr`
- `cmd`: the `Command` the policy applies to (one policy per command)
- `name`: optional name prefix; defaults to `<policy_type>_<comparator names>_<cmd>`
- `policy_type`: `PolicyType.permissive` (default) or `PolicyType.restrictive`
- `allow_bypass_rls`: whether the policy can be bypassed with `bypass_rls()` (default `True`)
- `check_expr`: optional separate `WITH CHECK` expression for `update` and `all` policies, called with the same `condition_args` as `expr`. `expr` is the `USING` expression, which selects the existing rows the policy applies to, while `check_expr` validates the new rows written. Without it, new rows are checked with `expr`. Passing it for other commands raises `ValueError`.
- `roles`: optional list of roles the policy applies to (`TO ...`); defaults to all roles (`PUBLIC`). `PUBLIC`, `CURRENT_USER`, `CURRENT_ROLE` and `SESSION_USER` are rendered as keywords, other names are quoted as needed.

```python
Policy.from_sqla(
    expr=lambda x: column("owner_id") == x,  # rows that can be updated
    check_expr=lambda x: and_(column("owner_id") == x, column("locked") == false()),
    condition_args=[ConditionArg(comparator_name="account_id", type=Integer)],
    cmd=Command.update,
    roles=["app_user"],
)
```

The final policy name always ends with a short hash of the policy definition (type, command, expressions and roles), so changing a policy changes its name (see the [alembic docs](./alembic.md)). Two identical policies with the same name on one table would get the same name, so registering a table whose policies share a name raises `ValueError`; give one of them a different `name` or remove the duplicate.

#### Policy.from_relationship

Most policies follow a relationship: a book belongs to whoever its author belongs to. `Policy.from_relationship` builds such a policy from a `relationship()` of the model, so the join condition does not have to be repeated in a `Policy.from_sqla` expression.

```python
class Author(Base):
    __tablename__ = "authors"

    id = Column(Integer, primary_key=True)

    __rls_policies__ = [
        Policy.from_sqla(
            expr=lambda x: column("id") == x,
            condition_args=[ConditionArg(comparator_name="account_id", type=Integer)],
            cmd=Command.all,
        ),
    ]


class Book(Base):
    __tablename__ = "books"

    id = Column(Integer, primary_key=True)
    author_id = Column(Integer, ForeignKey("authors.id"))

    author = relationship("Author")
    tags = relationship("Tag", secondary=book_tags)

    __rls_policies__ = [
        # A book is accessible when its author is.
        Policy.from_relationship("author"),
    ]
```

The first argument is the name of the relationship attribute. There are two kinds of relationship policy, depending on whether `condition_arg` is passed:

| | Many-to-one (`Book.author`) | Many-to-many (`Book.tags`) |
|---|---|---|
| `from_relationship("...")` | `EXISTS (SELECT 1 FROM authors WHERE authors.id = books.author_id)` | `EXISTS (SELECT 1 FROM book_tags JOIN tags ON tags.id = book_tags.tag_id WHERE books.id = book_tags.book_id)` |
| `from_relationship("...", condition_arg=...)` | `books.author_id = <context value>` | `EXISTS (SELECT 1 FROM book_tags WHERE books.id = book_tags.book_id AND book_tags.tag_id = <context value>)` |

**Without `condition_arg`**, a row is accessible when it is related to at least one row the session can see. Postgres applies the `SELECT` policies of the related table (and of the association table) inside the `EXISTS`, so the book above is accessible exactly when the session can see its author, and a many-to-many row is accessible when the session can see at least one of the rows it is linked to. Policies chain: a `Chapter` with `Policy.from_relationship("book")` follows the book, which follows the author. This also works for one-to-many relationships.

- The related table must declare `__rls_policies__`. Otherwise every row with a related row would be accessible, so a `ValueError` is raised. (For many-to-many it is the association table that must be protected, see [below](#many-to-many-and-one-to-many-relationships).)
- The related table's policies only apply if the querying role is subject to them: it needs `SELECT` on the related (and association) table and must not bypass their RLS (a table owner does when the table's [RLS mode](#rls-mode) is `enable`).
- A row with no related row (e.g. a `NULL` foreign key) is only accessible with `bypass_rls()`.
- Relationship policies must not read each other's tables in a cycle (e.g. `Book` following `author` while `Author` follows `books`), and a self-referential relationship cannot be followed. Postgres rejects both as infinite recursion, so they raise a `ValueError`. The cycle check does not take `roles` into account.
- A relationship to a single table inheritance subclass raises a `ValueError`: SQLAlchemy limits it to that subclass with a criterion that is not part of the join condition, so the policy would also match rows of the other classes sharing the table.

> **Warning: a policy without `condition_arg` costs more the longer its chain is.** Postgres evaluates the related table's policy inside the `EXISTS`, and that table's related table's policy inside that, for every level up to a table whose policy does not follow a relationship. In the [load test](loadtest/README.md#number-of-policies):
>
> - **Planning and start-up roughly double with every level.** Postgres plans each `EXISTS` twice (as an index probe and as a hash) and each of those plans contains the next level. Planning a primary key access set takes about 0.1 ms two levels from the owning table, 0.4 ms at four, 2 ms at six and 7 ms at eight, for every statement that reads the table. Prepared statements skip the planning after a few executions, but not the start-up.
> - **Scans pay for every level.** Counting the rows at the end of a three-table chain is 6–8x slower than with a policy that compares a column of the table itself.
>
> One or two levels are cheap, and convenient. From about four, give tables in the middle of the chain a policy that does not consult another table: `from_relationship(..., condition_arg=...)` on a foreign key that points directly at the row the context value identifies (below), or a `Policy.from_sqla` on a column of the table itself. Either ends the chain there for every table that follows it. Unlike the chained policy, such a policy trusts the column it compares, so the column has to be kept correct (e.g. by a composite foreign key that includes it).

**With `condition_arg`**, a row is accessible when it is related to the row whose primary key equals that context value, without consulting the related table's policies:

```python
account_id = ConditionArg(comparator_name="account_id", type=Integer)

# Many-to-one: books.author_id = <account_id>
Policy.from_relationship("author", condition_arg=account_id)

# Many-to-many: the association table links the row to <account_id>
Policy.from_relationship("members", condition_arg=account_id)
```

This is supported for many-to-one and many-to-many relationships that join on the related model's single-column primary key, and only when that key equality is the whole join condition (for many-to-many, the whole `secondaryjoin`): extra criteria such as `Book.enabled == true()` would be dropped from the policy. Anything else raises a `ValueError` and needs `Policy.from_sqla`. Without `condition_arg`, the full join condition is kept.

##### Many-to-many and one-to-many relationships

A many-to-one relationship is stored on the row itself (its foreign key), so the policy also checks the rows that are written: a book can only be inserted for, or moved to, an author the session can access. The links of the other relationships are stored elsewhere, which has two consequences.

**The association table must be protected.** Whoever can write to the association table of a many-to-many relationship decides who can access the rows it links: a session that could insert a link from somebody else's row to one of its own tags would gain access to that row. `from_relationship` therefore raises a `ValueError` unless the association table has policies of its own. The simplest way is to generate them with `link_policies=True`:

```python
class Book(Base):
    __tablename__ = "books"
    id = Column(Integer, primary_key=True)
    tags = relationship("Tag", secondary=book_tags)
    __rls_policies__ = [Policy.from_relationship("tags", link_policies=True)]
```

This adds these policies to `book_tags`:

| command | a session may … | expression |
|---|---|---|
| `SELECT` | see a link when it can see the tag | `EXISTS (SELECT 1 FROM tags WHERE tags.id = book_tags.tag_id)` |
| `INSERT`, `UPDATE`, `DELETE` | create, change or delete a link when it can see both the book and the tag | `rls_visible_books_id_<hash>(book_tags.book_id) AND EXISTS (…tags…)` |

They take the relationship's `allow_bypass_rls` and `roles`, and they are added to any policies declared with `register.table_policies`.

Checking that the session can see the book needs a helper function. An association-table policy that reads `books` directly is rejected by Postgres with `infinite recursion detected in policy`: the books' policy reads `book_tags`, and Postgres refuses such cycles when it rewrites the query, even though nothing would recurse when it runs. `rls_visible_books_id_<hash>(key)` is a plain `SECURITY INVOKER` PL/pgSQL function, generated for the books table in its schema, that runs `SELECT EXISTS (SELECT 1 FROM public.books WHERE public.books.id = key)` as the session, so the books' own policies decide. Its body is planned separately, which avoids the cycle check, and its query is fixed, so Postgres caches its plan (a link costs about 35 µs more than no check in a batch, and 0.5–0.8 ms on its own, in the [load test](loadtest/README.md)). Each table on the near side of such a relationship gets one function, named `rls_visible_<table>_<key column>_<hash>` (lowercase, at most 63 bytes; the hash keeps different table and column pairs apart). The table is always schema-qualified, so a temporary table cannot shadow it: for a table without a schema, the function is created in, and reads the table from, the `current_schema()` of the connection that creates it, just as policies resolve table names when they are created. Alembic autogenerate creates or updates the functions (`create_rls_row_visible_function(...)`) before the policies that use them and drops the ones no longer used, and `create_policies_no_commit` creates them too. The function is only called when links are written, not when rows are read.

Things to keep in mind with generated link policies:

- A new book has no tags yet, so it is not visible and cannot get its first link: create it and its first link with `bypass_rls()`, or give books another way to be visible (e.g. an owner column).
- Linking a book to a tag makes it visible to everyone who can see that tag. If tags are shared more widely than books, a session can share a book it can see with that wider audience.
- They are only generated for a relationship without `condition_arg` that joins each side to the association table on a single column.

To write the association table's policies yourself, declare them with `register.table_policies`, the equivalent of `__rls_policies__` for a table without a mapped class:

```python
book_tags = Table(
    "book_tags",
    Base.metadata,
    Column("book_id", ForeignKey("books.id"), primary_key=True),
    Column("tag_id", ForeignKey("tags.id"), primary_key=True),
)


def bypass_only(cmd):
    # Nobody passes the expression, so only bypass_rls() sessions do.
    return Policy.from_sqla(
        expr=lambda: false(), condition_args=[], cmd=cmd, name="bypass_only"
    )


register.table_policies(
    book_tags,
    [
        # Sessions can read the links to the tags they can see ...
        Policy.from_sqla(
            expr=lambda: exists().where(Tag.id == column("tag_id")),
            condition_args=[],
            cmd=Command.select,
        ),
        # ... but only change links with bypass_rls().
        bypass_only(Command.insert),
        bypass_only(Command.delete),
    ],
)
```

`table_policies(table, policies, rls_mode=...)` must be called after `register.base_wrapper(Base)` and accepts `Policy` and `ExternalPolicy` objects. `Policy.from_sqla` compiles its expression right away, so a policy that refers to a model (like `Tag` above) has to be declared after it. An association table that is mapped to a class is protected by that class's `__rls_policies__` instead.

Having policies on the association table is necessary, not sufficient: what they allow is up to you. Be careful with write policies that only look at one side of the link, such as "a session may insert links to tags it can see" or "a session may add itself as a member", since they let a session link itself to any row whose id it knows. Because RLS is forced by default and `bypass_rls()` works by being part of each policy's expression, a command with no policy at all is denied even with `bypass_rls()`, which is why the example declares bypass-only write policies rather than none.

**A new row has no links yet.** With a many-to-many or one-to-many relationship policy, a newly inserted row cannot pass the policy's `INSERT` check, so it can only be inserted with `bypass_rls()`. To let ordinary sessions create rows, add an `INSERT` policy saying who may (permissive policies are combined with `OR`):

```python
__rls_policies__ = [
    Policy.from_relationship("tags"),
    Policy.from_sqla(expr=lambda: true(), condition_args=[], cmd=Command.insert),
]
```

This only works when the relationship policy is permissive (the default). Restrictive policies are combined with `AND`, so a restrictive relationship policy that applies to `INSERT` (e.g. with the default `Command.all`) still rejects every unlinked row, whatever other `INSERT` policies allow; limit it to the other commands with `cmd` if new rows should be allowed.

The new row stays inaccessible to its creator until it is linked, and Postgres applies the `SELECT` policies to `INSERT ... RETURNING`, so such inserts cannot return the row (e.g. a server-generated primary key). Creating the row and its first links inside `bypass_rls()`, or adding a policy on a column of the row itself (such as a `created_by` column), avoids both.

`from_relationship` also accepts `link_policies` (see [above](#many-to-many-and-one-to-many-relationships)), `cmd` (default `Command.all`), `name` (default `<policy_type>_<relationship>_<comparator name>_<cmd>`), `policy_type`, `allow_bypass_rls` and `roles`, which behave as in [`Policy.from_sqla`](#policyfrom_sqla). It can be mixed with other policies in `__rls_policies__`.

The join condition is only known once SQLAlchemy has configured the mappers, so `from_relationship` returns a `RelationshipPolicy` declaration rather than a `Policy`. Alembic autogenerate and `create_policies_no_commit` resolve it for you (which configures the mappers, so the related model can be defined later in the file or in another module), and that is when the errors above are raised. Call `rls.policy.resolved_policies(Base.metadata)` to resolve and inspect the policies yourself, for example in a test. The policy has to be declared on the model whose table holds the relationship's columns, which matters for joined-table inheritance.

#### Policy.from_path and Policy.from_primary_key

Most policies that read other tables follow relationships to the row the session's identity points at: a note belongs to an account, which belongs to practices, which have staff, one of whom is the current staff member. `Policy.from_path` declares such a policy by its relationships, which lets the library choose how to write it (see [Access sets](#access-sets) for why that matters):

```python
staff_id = ConditionArg(
    comparator_name="staff_id", type=Integer
)  # the current staff member
account_id = ConditionArg(comparator_name="account_id", type=Integer)


class Note(Base):
    __tablename__ = "notes"
    ...
    account: Mapped[Account] = relationship()

    __rls_policies__ = [
        # notes.account_id = <account_id>
        Policy.from_path("account", condition_arg=account_id, name="owner"),
        # the account is in a practice whose staff includes the current staff member
        Policy.from_path(
            "account", "practices", "staff", condition_arg=staff_id, name="staff"
        ),
    ]


class Account(Base):
    __tablename__ = "accounts"
    ...
    __rls_policies__ = [
        Policy.from_primary_key(account_id, name="owner")
    ]  # id = <account_id>
```

Each name is a relationship of the model the previous one leads to (many-to-one, one-to-many or many-to-many through an association table, each joining on one column). The last model's primary key is compared with the context value, or its `column`: on `Book`, whose `author` relationship leads to `Author`, which has an `owner_id` column, `Policy.from_path("author", condition_arg=owner_id, column="owner_id")` makes a book accessible when `Author.owner_id` equals the context value `owner_id`. With no path, the table's own primary key (`from_primary_key`) or `column` is compared.

A path policy grants what the subquery you would write by hand grants: the rows from which the path's rows lead to the context value, with every table on the path read under its own policies (unlike `from_relationship(..., condition_arg=...)`, which compares the foreign key alone). Whatever strategy the library chooses, it never grants more (privileges aside, when the table is read through a view owned by another role: see below). A strategy given explicitly is used as is: `strategy=Strategy.view` skips the proof below, so the view reads the tables in between without their policies, and checking that this shows the session nothing they would hide is up to you. The library turns the path into equalities and leaves out tables that only pass a key through, which changes nothing: tables entered and left by their primary key, whose row a foreign key guarantees (an immediate, validated, single-column one) and which the session provably sees, by the same rule as views below (no policies, or no restrictive policy and a permissive one granting every row, `true`, or following the same rest of the path). `notes → accounts → practices → staff` reads only `user_practice ⋈ provider_practice` (practices are readable by everyone), and `Policy.from_path("account", ...)` is just `notes.account_id = <account_id>` when accounts have `Policy.from_primary_key(account_id)`; a restrictive policy on accounts (say, hiding archived ones) keeps the table in the subquery, so it still applies. Then, unless `strategy=` is given:

| The path... | Written as | Because |
|---|---|---|
| needs no other table | a comparison on the row (`account_id = <value>`) | nothing to look up |
| reads one table, whose policies (for `SELECT` or `ALL`) only compare its own columns with context values (a `from_path` or `from_primary_key` policy that needs no other table), or which has none | the inline subquery (`EXISTS (SELECT 1 FROM authors WHERE authors.id = books.author_id AND authors.owner_id = <value>)`) | the table's policies add a comparison each, which plans faster than a function or view (0.15 against 0.23 ms in the load test) |
| yields at most one key per session (every table read is joined toward the context value on a unique column: a linked account's patient) | a `SECURITY INVOKER` function, if the path is provably exact (below) | no planning cost, and a one-key set costs nothing to compute |
| can yield many keys (the patients of a provider's practices) | a `security_barrier` view, if the path is provably exact (below) | cost independent of the set's size |
| otherwise | the inline subquery, with a `rls.paths.PathPolicyWarning` | correct, without the planning benefit |

A view ignores the policies of the tables it reads (its owner bypasses them, see [ownership](#access-sets)), and a function reads them as the session's role, whereas Postgres evaluates the inline subquery as the owner of a plain view the policy's table is read through. So the library only uses either when that cannot show the session a row those policies hide: every table the view reads must have a permissive `from_path` policy (for `SELECT` or `ALL`, applying to every role the new policy applies to) that follows the same rest of the path to the same context value (the same setting, cast to the same type), and no restrictive or `ExternalPolicy` policy. The helper is granted to the policy's `roles` (or `PUBLIC` for a policy that applies to everyone). A column counts as unique for the one-key rule if it is the primary key or has a unique constraint or a unique index without a `WHERE`; a path that reads a table twice raises `ValueError`. In the example, `user_practice` needs `Policy.from_path("practice", "staff", condition_arg=staff_id)` and `provider_practice` needs `Policy.from_path("staff_member", condition_arg=staff_id)`: then they let the staff member see exactly the rows the view reads. Declare the tables in between with `from_path` to get views; anything else falls back to inline with a warning saying which table blocked it. Privileges match the subquery too: a view returns no keys to a role that may not select the columns it reads (a table or column grant; a column of no known table needs table-wide `SELECT` on every table it reads, and literal SQL other than a context value or a number, which could read any table, is refused), and a path that leaves a table out requires `SELECT` on that table's key, in its policy and in its helper alike (a role granted the helper can read it directly). These privilege checks are the session role's: when the policy's table is read through a plain view owned by another role, Postgres checks the inline subquery's privileges as that owner, so a session may get rows the inline policy would refuse with an error; prefer `security_invoker` views over tables with path policies. Objects found under a helper's name are only used if their owner is the configured `owner`, an administrator or the role running the migration (names are predictable, so another role could create one first). These proofs read the models' declarations, not the database: they hold under the [assumptions](#assumptions) above, in particular that leaving a table out trusts its foreign key for every row. One more difference, in writes only: a statement that inserts the referenced row in a data-modifying CTE (`WITH a AS (INSERT INTO account ...) INSERT INTO note ...`) passes a policy that left `account` out, while the inline subquery, reading the statement's snapshot, does not see that row; the same rows written by two statements pass both. A table mapped by several classes is never left out nor read by a view. `create_policies_no_commit` also drops the helpers no policy uses any more, in any schema: a view a policy no longer uses (because `auto` now chooses another strategy, say) would otherwise still be granted and return its keys. Alembic autogenerate drops them too.

`test/test_path_fuzz.py` checks these claims against the database rather than the code. It is a differential fuzz test: it generates random schemas, path and other policies, rows (including dangling foreign key values the declarations allow), grants and policies left in the database by hand, and then compares the library's policies with hand-written subqueries over every table. Every session must read, update and insert the same rows under both. Half the cases then deploy a later version of the policies (some added, removed, renamed, or restricting a table a path reads) to the same database, and compare again. It checks the library under the [assumptions](#assumptions), which it does not break. A test run covers 40 cases; `RLS_FUZZ_CASES=1000` runs more, and `RLS_FUZZ_SEED` reruns a failing case.

The helpers of policies with the same path are shared, and the policies are resolved (and checked for cycles) with the mappers, like `from_relationship`'s. In the [load tests](loadtest/README.md#path-policies), the care platform schema declared with paths chooses what a hand-tuned version would and plans 7–45x faster than hand-written policies (a one-row `UPDATE`: 1.4 + 0.3 ms against 9.5 + 2.3), whatever the session; on a chain of eight relationships, paths plan in 3.3 ms against 17 ms, read one row in 0.13 ms against 4 ms and count in 29 ms against 298 ms; and one or two relationships cost about the same as `from_relationship`. Policies that follow what the session can see of a related row (`from_relationship` without `condition_arg`) are unchanged.

#### Access sets

An **access set** is the set of keys that the session's identity (its context values) gives access to: "the ids of the patients of the current provider's practices", "the account this linked account may act for". Many policies are membership tests against such a set: a note is accessible when its `user_id` is in the provider's patients. An `AccessSet` declares the set once, and a policy tests membership with `access_set.contains(column)`.

Declaring the set, instead of writing its subquery into every policy, does two things:

- **The library chooses how Postgres evaluates it** (the `strategy`, below), and can change that without touching the policies. This matters for performance: a policy whose subquery reads another table also applies that table's policies inside the subquery, recursively, and Postgres plans the whole tree for every statement on the table. In the [load test](loadtest/README.md#access-sets), a one-row `UPDATE` of a table with six permissive policies, three of which read other tables, plans more than 200 subplans: about 8 ms of planning against 2 ms of execution, for every session, including `bypass_rls()` sessions (bypassing is checked when the statement runs, after it is planned). Applications rarely reuse plans (psycopg only prepares a statement after five executions on the same connection), so most statements pay this.
- **One set serves every policy that uses it**: the provider's patients guard notes, accounts, linkages and permissions alike, and the database object that evaluates the set (a function or a view) is created, granted and changed once. The set is part of the policy declarations; migrations are generated from them, like the policies.

```python
import sqlalchemy as sa
from rls import access_set
from rls.policy import Command, ConditionArg, Policy

user_practice = sa.table(
    "user_practice",
    sa.column("user_id", sa.Integer),
    sa.column("practice_id", sa.Integer),
)
provider_practice = sa.table(
    "provider_practice",
    sa.column("provider_id", sa.Integer),
    sa.column("practice_id", sa.Integer),
)
notes = sa.table("notes", sa.column("user_id", sa.Integer))

# The patients of the current provider's practices.
provider_patients = access_set.AccessSet.from_sqla(
    "provider_patients",
    query=lambda provider_id: (
        sa.select(user_practice.c.user_id)
        .join(
            provider_practice,
            provider_practice.c.practice_id == user_practice.c.practice_id,
        )
        .where(provider_practice.c.provider_id == provider_id)
    ),
    condition_args=[ConditionArg(comparator_name="provider_id", type=sa.Integer)],
    strategy=access_set.Strategy.view,
)


class Note(Base):
    __tablename__ = "notes"
    ...
    __rls_policies__ = [
        Policy.from_sqla(
            expr=lambda: provider_patients.contains(notes.c.user_id),
            condition_args=[],
            cmd=Command.all,
            name="provider",
        ),
    ]
```

`query` receives the context values and returns a `SELECT` of one column. `contains` returns an expression that can be combined like any other (`and_`, `or_`, `not_`, built outside the policy's lambda...); it needs a column bound to the policy's table (here through `sa.table`, or `Note.__table__.c.user_id` where the table exists), so it is rendered qualified with the table's name. A policy records the access sets it uses, and `create_policies_no_commit` and Alembic autogenerate create their database objects before the policies (see the [alembic docs](./alembic.md)). Policies that use no access set are unchanged.

The `strategy` decides how the access set is written:

| `Strategy` | Policy | Database object |
|---|---|---|
| `inline` | `EXISTS (SELECT 1 FROM <query> ... = notes.user_id)` | none: what you would write by hand |
| `function` | `coalesce(notes.user_id IN (SELECT rls_access_set_<name>_<hash>()), false)` | `STABLE` SQL function returning the set |
| `view` | `EXISTS (SELECT 1 FROM rls_access_set_<name>_<hash> WHERE set_key = notes.user_id)` | `security_barrier` view of the set |

- **`function`** computes the set once per statement, in a function planned on its own, so the statement's plan holds one subplan instead of the access set's tree. Planning drops to a fraction of a millisecond. The set is materialized, so its cost grows with its size: it suits sets that are small per session (a linked account's one patient, a provider with a few patients, a provider's few practices) and loses badly on large ones (a provider who sees 100k patients paid 0.2–1 s on every point access set in the load test). By default it is `SECURITY INVOKER`: the tables it reads apply their policies inside it, as in the inline subquery, for the session's role. (When a statement reads the policy's table through a plain view owned by another role, Postgres evaluates the inline subquery as that view's owner instead, so the two can differ; prefer `security_invoker` views over tables with such policies.) That nested tree is planned when the function runs, once per statement, and cheaply, since it is no longer multiplied by the statement's other policies. `security_definer=True` reads the tables with the function owner's privileges instead (see below): only `grant_to` limits who can call it, since the function cannot check its caller's privileges on the tables (a view returns no keys to a role that may not select the columns it reads).
- **`view`** is inlined by the planner, so the access set stays a correlated index probe and costs the same at any set size. It reads the tables with the view owner's privileges, and only shrinks the plan if the owner is not subject to their policies; otherwise the whole tree is planned again. Since it reads them with its owner's privileges, it returns no keys to a role that may not select from every table its query reads (table-wide `SELECT`: a column grant is not enough), and its query may only read tables, directly or through aliases, joins and subqueries: literal SQL (`text`, `literal_column` other than a number), `order_by`/`group_by` by name and other sources in `FROM` (a function, `VALUES`) raise `ValueError`, since their reads cannot be checked. Planning is a few times that of `function` but a fraction of `inline`.
- **`inline`** is the policy you would write by hand, plus the unset-value check below. It does not reduce planning, and is useful to compare with the others or to switch an access set back.

Rules of thumb, which the [load test](loadtest/README.md#access-sets) bears out:

1. Use `function` (`SECURITY INVOKER`) when the set is small for every session: up to a few dozen keys (already ~570 keys cost 1–5 ms per statement in the load test). It needs no privileges, and rows are visible exactly as with the inline subquery.
2. Use `view` when the set can be large for some sessions (staff of many practices), with an owner that is not subject to RLS on the tables it reads (see below).
3. Mix them: the strategy is per access set, and a table's policies can use access sets of both kinds.
4. `security_definer=True` saves little over `SECURITY INVOKER` (within 0.1 ms for small sets, about 20% for large ones). Consider it only when the tables the function reads have expensive policies of their own.

**Ownership.** A view reads the tables with its owner's privileges, and only shrinks the plan if its owner is not subject to their policies. This package assumes migrations run as an administrator (a superuser or a role with `BYPASSRLS`), who then owns the views, and checks it: creating policies with `create_policies_no_commit`, or running a migration that creates views or changes row level security, raises `rls.access_set.AccessSetOwnerError` if a view's owner is subject to the row level security of a table it reads (checked once the tables have their final settings; owning a table through an inherited role counts as owning it). This matters because, by default, this package enables *and forces* RLS on every table ([`RlsMode`](#rls-mode)), so a table's owner is subject to its policies like anyone else. If migrations do not run as such a role:

- pass `owner="<role>"` (or `register.base_wrapper(Base, access_set_owner="<role>")` for the views `Policy.from_path` chooses) with a role that has `BYPASSRLS` (and `SELECT` on the tables it reads; the migration role must be a member of it), or
- set `__rls_mode__ = RlsMode.enable` on the tables the access set reads, so that their owner, who also owns the helper, bypasses their policies.

A `SECURITY DEFINER` function is not checked: if its owner is subject to the policies of the tables it reads, it still removes the planning cost, but evaluates them as its owner, not as the session's role. With policies limited to some `roles` (`TO ...`), that can change the result either way (a permissive policy for the application role does not let the owner see those rows, a restrictive one does not restrict the owner), so check that it returns the same rows for every kind of session (see below).

**Security.** A `SECURITY INVOKER` function runs the access set's query as the session, with the session's settings and policies; it changes nothing about who sees what unless the policy's table is read through a plain view owned by another role (see above). Its body is SQL-standard (`BEGIN ATOMIC`), so tables and functions are resolved when it is created, as in views and policies, and its `search_path` is pinned (`pg_catalog, pg_temp`).

A view, or a `SECURITY DEFINER` function, whose owner bypasses RLS on the tables it reads replaces their policies with the access set's own filter. That is only correct if the access set returns nothing the tables' policies would hide from the session:

- **Filter on the session identity those policies compare.** `provider_patients` filters on `provider_practice.provider_id = <provider_id>`, which is what `provider_practice`'s own policy allows a provider to see; joining `user_practice` on it returns the patients of practices the provider belongs to. An access set that filters on anything the session controls but the policies do not check would widen access.
- **Test it.** Compare what every kind of session (unset, bypass, admin, staff, patient, linked account, ...) can read, update and insert with and without the access set, as `test/test_access_set_db.py` does for every strategy.
- **Settings are not a security boundary** (see [Goals and threat model](#goals-and-threat-model)): anyone who can use the helper can call it with any settings, as they could set them for any policy. `security_barrier` keeps a caller's own (possibly leaky) functions from seeing the view's rows before its filter. Grant the helper only to the roles that need it with `grant_to` if other roles should not read the keys.

**Grants.** Postgres checks a policy's subqueries with the privileges of the role running the statement, so every role that queries a table with a policy using the access set needs `EXECUTE` on the function or `SELECT` on the view (only for the commands the policy applies to); otherwise the statement fails with "permission denied". `grant_to` (default `["PUBLIC"]`) lists the roles granted that; the function's default `EXECUTE` for `PUBLIC` is revoked first. Because the helper is recreated with its grants whenever it changes, roles created later get access as long as `grant_to` covers them (`PUBLIC` always does).

**Details.**

- `contains` is false while any of the access set's context values is unset (`NULL`): the policy checks `<value> IS NOT NULL AND <membership>`. The check comes first, so Postgres does not run the access set at all (index scans in it never see the `NULL`, which some, like GIN array searches, reject, and a query that returns a row from no input rows, like an aggregate, cannot grant anything). The function or view checks as well, so that a role granted it gets no keys by selecting from it directly while a value is unset, even from a query that is not strict in the value (one using `coalesce(<value>, ...)`, say). Its check is written through the key, `CASE WHEN <value> IS NOT NULL THEN key END IS NOT NULL`: in a query that joins several tables, a condition without column references makes Postgres plan the joins far longer (20x for eight tables in the load test), while this one costs nothing.
- All strategies answer `false`, never `NULL`, for a key that is not in the set (`IN` alone would be `NULL` when the set or the column holds `NULL`s), so a negated access set (`not_(access_set.contains(...))`) also allows the same rows whatever the strategy.
- The helper is named `rls_access_set_<name>_<hash>`, where the hash covers its whole definition (query, strategy, owner, grants, schema). Changing an access set creates a new helper and renames the policies that use it, and autogenerate drops the old one; nothing is altered in place. Pass `schema=` to create it in a schema other than the connection's `current_schema()`.
- Like policies, a helper's query names its tables as declared: unqualified tables are resolved, once, by the `search_path` of the connection that creates the helper (and a downgrade that recreates a dropped helper resolves them again). Run migrations with the same `search_path` they were generated with, or declare the tables' `schema`, when several schemas hold tables of the same name.
- An access set's query cannot use another access set (`contains()`); write that condition into the query.
- Helpers need PostgreSQL 14 or later (`BEGIN ATOMIC`). Functions are `PARALLEL SAFE`.
- Postgres ORs a table's permissive policies together in an order of its own (reverse alphabetical by name, in our observation, but not documented). The `bypass_rls` check comes first within each generated policy, but a cheap policy does not stop an expensive one placed before it from running, so do not rely on the order to keep a policy's subquery from running.

#### ExternalPolicy

`ExternalPolicy` declares a policy that already exists on the table and is managed outside of this package (e.g. by hand-written migrations). Alembic autogenerate never creates or drops it, and `rls.create_policies.create_policies_no_commit` skips it. It can be mixed with native policies in `__rls_policies__`:

```python
__rls_policies__ = [
    policy.ExternalPolicy(name="legacy_owner_policy"),
    Policy.from_sqla(...),
]
```

`name` must match the policy's name in Postgres exactly. See the [migration guide](./migration.md) for how to use it to adopt existing policies.

#### ConditionArg

`ConditionArg` describes a variable that will be set on the PostgreSQL session before a query runs, allowing the policy expression to reference it.

- `comparator_name`: the name of the context field the value is read from (sent as the `rls.<comparator_name>` setting). It must be a valid Python identifier other than `bypass_rls`.
- `type`: the SQLAlchemy type the variable is cast to, as a class or, for types that take arguments, an instance

```python
from sqlalchemy import DateTime, Enum, Integer

ConditionArg(comparator_name="account_id", type=Integer)
ConditionArg(comparator_name="now", type=DateTime(timezone=True))  # timestamptz
ConditionArg(
    comparator_name="role",
    type=Enum(Role, name="role", values_callable=lambda e: [m.value for m in e]),
)
```

The cast type should match the column the variable is compared with:

| Context field type | `ConditionArg` type |
|---|---|
| `int` | `Integer` (or `BigInteger`, ...) |
| `float` | `Float` |
| `Decimal` | `Numeric` |
| `str` | `String` / `Text` |
| `bool` | `Boolean` |
| `UUID` | `Uuid` |
| `date` | `Date` |
| `time` | `Time`, or `Time(timezone=True)` for `timetz` |
| `datetime` | `DateTime`, or `DateTime(timezone=True)` for `timestamptz` |
| enum | the column's type, e.g. `Integer`, `String` or a native `Enum(..., name=...)` |

Casting an aware `datetime`/`time` to a type without time zone (`DateTime`, `Time`) discards its UTC offset, so use the `timezone=True` variants for aware values. Context enums are sent by `.value`, while SQLAlchemy's `Enum` stores member names by default, so pass `values_callable` (as above) when names and values differ.

#### Commands

`Command` is an enum of SQL operations a policy can target:

| Value | Applies to |
|---|---|
| `select` | SELECT |
| `insert` | INSERT |
| `update` | UPDATE |
| `delete` | DELETE |
| `all` | all of the above |

#### Expressions

Policy expressions are lambdas that receive the `ConditionArg` value(s) and return a SQLAlchemy boolean expression. For example:

```python
from sqlalchemy import column

lambda x: column("owner_id") == x
```

This restricts rows to those whose `owner_id` matches the value of `account_id` supplied in the session context.

The policy is rendered as:

```sql
(SELECT CAST(nullif(current_setting('rls.bypass_rls', true), '') AS BOOLEAN))
OR owner_id = (SELECT CAST(nullif(current_setting('rls.account_id', true), '') AS INTEGER))
```

Two details of this keep policies cheap as their number grows (see the [load test](loadtest/README.md#number-of-policies)):

- Each setting is read in a scalar subquery, which Postgres evaluates once per statement. A bare `current_setting(...)` is evaluated again for every row the policy is checked on.
- The `bypass_rls` check comes first. Postgres stops at the first true argument of an `OR`, so a `bypass_rls()` session does not evaluate the rest of the policy, including any subquery in it (such as the `EXISTS` of a [relationship policy](#policyfrom_relationship)).

Array settings are additionally cast (`CAST((SELECT ...) AS INTEGER[])`), so that `column == any_(x)` compares with the array's elements.

**Upgrading**: versions before this rendered `<expression> OR <bypass_rls>` with bare `current_setting` calls. Because a policy's name contains a hash of its expression, the first Alembic autogenerate after upgrading drops and recreates every generated policy under a new name. The policies allow the same rows; apply the migration in one transaction (Alembic's default on Postgres) so that no table is left without policies in between.

#### Alembic

RLS policies are stored as SQLAlchemy metadata and managed through Alembic migrations. In your `env.py`, call `register` to wire up your base:

```python
from rls import register

register.base_wrapper(Base)
target_metadata = Base.metadata
```

To catch a `comparator_name` that does not match a context field (which would otherwise silently hide every row, since unset settings read as `NULL`), pass your context model: `register.base_wrapper(Base, context_model=MyContext)` checks every model's policies, including models mapped later, and raises `ValueError` on a mismatch. `register.validate_context(Base, MyContext)` runs the same check on demand.

You can then generate a revision and run `alembic upgrade head` as normal — the policies will be created or dropped automatically.
For details on the custom Alembic operations used internally, see the [alembic docs](./alembic.md).
Set the `RLS_SUPPRESS_ALEMBIC_GENERATION` environment variable to `1` to stop autogenerate from emitting any RLS operations (see the [migration guide](./migration.md)).
If you are not using alembic, you can call `rls.create_policies.create_policies_no_commit` directly.

```python
register.base_wrapper(Base)
Base.metadata.create_all(engine)
with engine.begin() as connection:
    create_policies.create_policies_no_commit(Base, connection)
```

`create_policies_no_commit` raises a `ValueError` if `Base` was not registered with `register.base_wrapper`. It drops and re-creates each declared policy, so it is safe to call again, and it owns every table of the metadata: it drops policies that are not declared (keeping `ExternalPolicy` names), disables RLS on tables that declare none, and drops the access set helpers no policy uses any more (see [assumptions](#assumptions)). It does not commit: transaction control is left to the caller.

---

### Using Policies at Runtime

Policies are enforced through `RlsSession`, a drop-in replacement for SQLAlchemy's `Session`. You supply a Pydantic context object whose fields match the `comparator_name` values in your policies, plus a bound engine:

```python
class MyContext(BaseModel):
    account_id: int
    provider_id: int


context = MyContext(account_id=1, provider_id=2)
session = RlsSession(context=context, bind=engine)

res = session.execute(text("SELECT * FROM users")).fetchall()

# Temporarily bypass RLS with a context manager
with session.bypass_rls() as session:
    res2 = session.execute(text("SELECT * FROM items")).fetchall()
```

The context is applied to everything the session sends to the database: `execute`/`scalar(s)`, `get`, `refresh`, lazy loads, ORM flushes and `session.connection()` (including later changes to the context or `bypass_rls()` state for statements run directly on that connection). `AsyncRlsSession` behaves the same way.

Context field values are sent to PostgreSQL as text and cast by the policy expression. Supported field types are `str`, `int`, `float`, `bool`, `Decimal`, `UUID`, `datetime`, `date`, `time`, and enums whose values are `str` or `int` (sent by their `.value`, e.g. `"admin"` rather than `"Role.admin"`), as well as `Optional`/`Union` combinations of these. Constrained or aliased forms of these types (e.g. `Annotated[int, ...]`, `pydantic.PositiveInt`, `NewType`, `type` aliases) are also supported, including inside `Optional`. A `None` value matches no rows. Other types (e.g. lists, dicts, `Literal`, nested models, or a field that can only be `None`) raise `TypeError` when the session is created.

Settings are applied with `set_config(..., is_local => true)`, so they only last until the end of the current transaction and never leak to the next user of a pooled connection. They are sent once at the start of each transaction, and again only when they change: entering or exiting `bypass_rls()`, changing a mutable context, or rolling back a savepoint.

#### RlsSessioner

For applications that build a session per request or operation, `RlsSessioner` wraps a `sessionmaker` and a `ContextGetter` to produce ready-to-use `RlsSession` instances.

- `sessionmaker`: a SQLAlchemy `sessionmaker` configured with `class_=RlsSession`
- `context_getter`: a subclass of `ContextGetter` that constructs the context object from arbitrary `args`/`kwargs`

```python
from sqlalchemy.orm import sessionmaker
from rls.session import RlsSession
from rls.rls_sessioner import RlsSessioner, ContextGetter
from pydantic import BaseModel
from test.engines import sync_engine as engine
from sqlalchemy import text


class ExampleContext(BaseModel):
    account_id: int
    provider_id: int


class ExampleContextGetter(ContextGetter):
    def get_context(self, *args, **kwargs) -> ExampleContext:
        return ExampleContext(
            account_id=kwargs.get("account_id", 1),
            provider_id=kwargs.get("provider_id", 2),
        )


session_maker = sessionmaker(
    class_=RlsSession, autoflush=False, autocommit=False, bind=engine
)
my_sessioner = RlsSessioner(
    sessionmaker=session_maker, context_getter=ExampleContextGetter()
)

with my_sessioner(account_id=22, provider_id=99) as session:
    res = session.execute(text("SELECT * FROM users")).fetchall()
    print(res)  # users scoped to account_id=22, provider_id=99

with my_sessioner(account_id=11, provider_id=44) as session:
    res = session.execute(text("SELECT * FROM users")).fetchall()
    print(res)  # users scoped to account_id=11, provider_id=44
```

---

### Frameworks

#### FastAPI

In a FastAPI application every endpoint that touches the database needs the correct RLS context derived from the incoming request (e.g. the authenticated user's `account_id`). Without a structured approach it is easy for individual routes to set the context inconsistently, or to forget to set it at all.

`fastapi_dependency_function` wraps an `RlsSessioner` as a FastAPI dependency so that the RLS context is populated from the request automatically and uniformly for every endpoint that declares it. The session injected into the handler already has the correct PostgreSQL session variables set, ensuring all queries are transparently scoped to the caller's data without any per-endpoint boilerplate.

For a complete runnable example see [`test/fastapi_sample.py`](test/fastapi_sample.py).

---

## LICENSE
[MIT](./LICENSE)
