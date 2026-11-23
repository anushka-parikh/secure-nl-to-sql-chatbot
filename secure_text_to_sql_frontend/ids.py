import re
DANGEROUS_KEYWORDS = [
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "GRANT",
    "REVOKE"
]
SUSPICIOUS_PATTERNS = [
    r"--",                           
    r"/\*",                          
    r"\*/",                           
    r";\s*(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE)",
    r"\bUNION\s+SELECT\b",
    r"\bOR\s+1\s*=\s*1\b",
    r"\bAND\s+1\s*=\s*1\b",
]

def check_sql(sql):
    if not sql or not sql.strip():
        return False

    sql = sql.strip()
    sql_upper = sql.upper()
    if not sql_upper.startswith(("SELECT", "WITH")):
        return False

    for keyword in DANGEROUS_KEYWORDS:

        pattern = r"\b" + keyword + r"\b"

        if re.search(pattern, sql_upper):
            return False

    for pattern in SUSPICIOUS_PATTERNS:

        if re.search(pattern, sql_upper):
            return False
    return True


if __name__ == "__main__":

    test_queries = [

        "SELECT * FROM ecommerce",
        "DELETE FROM ecommerce",
        "DROP TABLE ecommerce",
        "SELECT * FROM ecommerce WHERE order_id = 1 OR 1=1",
        "SELECT * FROM ecommerce UNION SELECT * FROM users",
        "SELECT * FROM ecommerce -- comment"
    ]

    for sql in test_queries:

        result = check_sql(sql)

        print("\nSQL:")
        print(sql)

        if result:
            print("IDS: SAFE")
        else:
            print("IDS: BLOCKED")