
import mysql.connector
from decimal import Decimal
from datetime import date, datetime

from prompt_guard import classify_prompt
from text_to_sql import (
    connect_to_mysql,
    get_schema,
    generate_sql,
    validate_sql,
    execute_sql
)


def make_json_safe(value):
    """Convert database values into JSON-compatible values."""

    if isinstance(value, Decimal):
        return float(value)

    if isinstance(value, (date, datetime)):
        return value.isoformat()

    return value


def process_question(question):
    """
    Process a user question through both IDS layers,
    generate SQL and execute it only when approved.
    """

    connection = None

    try:
        # ==========================================
        # LAYER 1: PROMPT GUARD
        # ==========================================

        guard_result = classify_prompt(question)

        if guard_result["malicious"]:

            return {
                "stage": "prompt_guard",
                "prompt_guard": guard_result
            }

        # ==========================================
        # CONNECT TO DATABASE
        # ==========================================

        connection = connect_to_mysql()

        if connection is None:
            raise ConnectionError("Could not connect to MySQL.")

        schema = get_schema(connection)

        # ==========================================
        # SQL GENERATION
        # ==========================================

        sql = generate_sql(question, schema)

        if not sql:
            raise ValueError("No SQL query was generated.")

        # ==========================================
        # LAYER 2: SQL VALIDATION
        # ==========================================
        try:
            validate_sql(sql)

        except ValueError as error:
            return {
                "stage": "sql_ids",
                "prompt_guard": guard_result,
                "sql": sql,
                "sql_ids": {
                    "safe": False
                },
                "error": str(error)
            }

        # EXECUTE APPROVED SQL
        columns, rows = execute_sql(connection, sql)

        safe_rows = [
            [make_json_safe(value) for value in row]
            for row in rows
        ]

        return {
            "stage": "executed",
            "prompt_guard": guard_result,
            "sql": sql,
            "sql_ids": {
                "safe": True
            },
            "columns": columns,
            "rows": safe_rows
        }

    except Exception as error:

        return {
            "stage": "error",
            "error": str(error)
        }

    finally:

        if connection is not None and connection.is_connected():
            connection.close()
