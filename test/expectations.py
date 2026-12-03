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
        "policyname": "permissive_account_id_all_se18jfd8",
        "permissive": "PERMISSIVE",
        "cmd": "ALL",
        "qual": _qual("id", "="),
    },
    {
        "tablename": "items",
        "policyname": "permissive_account_id_all_3crmcndx",
        "permissive": "PERMISSIVE",
        "cmd": "ALL",
        "qual": _qual("owner_id", "="),
    },
    {
        "tablename": "items",
        "policyname": "permissive_account_id_select_5s6of0px",
        "permissive": "PERMISSIVE",
        "cmd": "SELECT",
        "qual": _qual("owner_id", ">"),
    },
    {
        "tablename": "items",
        "policyname": "permissive_account_id_all_474botms",
        "permissive": "PERMISSIVE",
        "cmd": "ALL",
        "qual": _qual("owner_id", "<="),
    },
]
