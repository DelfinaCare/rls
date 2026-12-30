# Policy expressions as Postgres stores them (``pg_policies.qual``).
_BYPASS = (
    "( SELECT (NULLIF(current_setting('rls.bypass_rls'::text, true), ''::text))"
    '::boolean AS "nullif")'
)
_ACCOUNT_ID = (
    "( SELECT (NULLIF(current_setting('rls.account_id'::text, true), ''::text))"
    '::integer AS "nullif")'
)


def _qual(column: str, operator: str) -> str:
    return f"({_BYPASS} OR ({column} {operator} {_ACCOUNT_ID}))"


EXPECTED_POLICIES = [
    {
        "tablename": "users",
        "policyname": "permissive_account_id_all",
        "permissive": "PERMISSIVE",
        "cmd": "ALL",
        "qual": _qual("id", "="),
    },
    {
        "tablename": "items",
        "policyname": "permissive_account_id_all",
        "permissive": "PERMISSIVE",
        "cmd": "ALL",
        "qual": _qual("owner_id", "="),
    },
    {
        "tablename": "items",
        "policyname": "permissive_account_id_select",
        "permissive": "PERMISSIVE",
        "cmd": "SELECT",
        "qual": _qual("owner_id", ">"),
    },
    {
        "tablename": "items",
        "policyname": "up_to_account_id",
        "permissive": "PERMISSIVE",
        "cmd": "ALL",
        "qual": _qual("owner_id", "<="),
    },
]
