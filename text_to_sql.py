
import requests
import mysql.connector
import re

from prompt_guard import classify_prompt


# ============================================================
# CONFIGURATION
# ============================================================

MYSQL_HOST = "localhost"
MYSQL_PORT = 3306
MYSQL_USER = "root"
MYSQL_PASSWORD = "root"

DATABASE = "ecommerce_db"
TABLE = "ecommerce"

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "xiyansql:latest"


# ============================================================
# CONNECT TO MYSQL
# ============================================================

def connect_to_mysql():
    try:
        connection = mysql.connector.connect(
            host=MYSQL_HOST,
            port=MYSQL_PORT,
            user=MYSQL_USER,
            password=MYSQL_PASSWORD,
            database=DATABASE
        )

        print("Connected to MySQL successfully.")
        return connection

    except mysql.connector.Error as error:
        print("MySQL connection failed:")
        print(error)
        return None


# ============================================================
# GET DATABASE SCHEMA
# ============================================================

def get_schema(connection):

    cursor = connection.cursor()

    cursor.execute(f"DESCRIBE {TABLE}")

    columns = cursor.fetchall()

    cursor.close()

    schema = f"Table: {TABLE}\nColumns:\n"

    for column in columns:
        column_name = column[0]
        data_type = column[1]

        schema += f"- {column_name} ({data_type})\n"

    return schema


# ============================================================
# ASK XIYANSQL TO GENERATE SQL
# ============================================================

def generate_sql(question, schema):

    prompt = f"""
You are a Text-to-SQL system.

Convert the user's natural language question into a MySQL SQL query.

DATABASE:
{DATABASE}

SCHEMA:
{schema}

RULES:
1. Use only the table and columns provided in the schema.
2. Generate MySQL-compatible SQL.
3. Do not invent tables or columns.
4. Return ONLY the SQL query.
5. Do not explain the query.
6. Do not use INSERT, UPDATE, DELETE, DROP, ALTER, CREATE, or TRUNCATE.
7. Only generate SELECT queries.

USER QUESTION:
{question}

SQL:
"""

    print("\nConnecting to Ollama...")
    print("URL:", OLLAMA_URL)
    print("Model:", OLLAMA_MODEL)

    response = requests.post(
        OLLAMA_URL,
        json={
            "model": OLLAMA_MODEL,
            "prompt": prompt,
            "stream": False
        },
        timeout=120
    )

    print("Ollama HTTP status:", response.status_code)

    response.raise_for_status()

    result = response.json()

    print("Ollama response received.")

    sql = result["response"].strip()

    return clean_sql(sql)


# ============================================================
# CLEAN MODEL RESPONSE
# ============================================================

def clean_sql(sql):

    sql = re.sub(
        r"```sql",
        "",
        sql,
        flags=re.IGNORECASE
    )

    sql = sql.replace("```", "")

    return sql.strip()


# ============================================================
# LAYER 2: SQL SAFETY CHECK
# ============================================================

def validate_sql(sql):

    sql_upper = sql.strip().upper()

    # Only allow SELECT or WITH queries.
    if not (
        sql_upper.startswith("SELECT") or
        sql_upper.startswith("WITH")
    ):

        raise ValueError(
            "Unsafe SQL rejected. Only SELECT/WITH queries are allowed."
        )

    forbidden = [
        "INSERT ",
        "UPDATE ",
        "DELETE ",
        "DROP ",
        "ALTER ",
        "CREATE ",
        "TRUNCATE ",
        "GRANT ",
        "REVOKE "
    ]

    for keyword in forbidden:

        if keyword in sql_upper:

            raise ValueError(
                f"Unsafe SQL rejected because it contains: "
                f"{keyword.strip()}"
            )

    return True


# ============================================================
# EXECUTE SQL
# ============================================================

def execute_sql(connection, sql):

    cursor = connection.cursor()

    try:

        cursor.execute(sql)

        rows = cursor.fetchall()

        column_names = [
            description[0]
            for description in cursor.description
        ]

        return column_names, rows

    finally:
        cursor.close()


# ============================================================
# MAIN PROGRAM
# ============================================================

def main():

    print("=" * 60)
    print("       SECURE TEXT-TO-SQL SYSTEM")
    print("=" * 60)

    print("\nLoading security system...")

    print("Layer 1: DistilBERT Prompt Guard")
    print("Layer 2: SQL Injection Validation")

    # Connect to MySQL.
    connection = connect_to_mysql()

    if connection is None:
        return

    try:

        # Automatically retrieve database schema.
        schema = get_schema(connection)

        print("\nDatabase schema loaded:")
        print(schema)

        print("\nType 'exit' to quit.")

        while True:

            question = input("\nAsk a question: ")

            if question.strip().lower() == "exit":
                break

            if not question.strip():
                print("Please enter a question.")
                continue

            try:

                # ====================================================
                # LAYER 1: PROMPT INJECTION DETECTION
                # ====================================================

                print("\n" + "=" * 60)
                print("LAYER 1: PROMPT INJECTION DETECTION")
                print("=" * 60)

                guard_result = classify_prompt(question)

                print(
                    "Prediction:",
                    guard_result["prediction"]
                )

                print(
                    "Malicious probability:",
                    round(
                        guard_result["p_malicious"],
                        4
                    )
                )

                print(
                    "Detection threshold:",
                    guard_result["threshold"]
                )

                # Block malicious prompts.
                if guard_result["malicious"]:

                    print("\n" + "!" * 60)
                    print("MALICIOUS PROMPT DETECTED!")
                    print("Request blocked by Prompt Guard IDS.")
                    print("XiYanSQL was NOT called.")
                    print("!" * 60)

                    continue

                print("\nPrompt approved by Layer 1.")

                # ====================================================
                # TEXT-TO-SQL GENERATION
                # ====================================================

                print("\nGenerating SQL using XiYanSQL...")

                sql = generate_sql(question, schema)

                print("\nGenerated SQL:")
                print("-" * 60)
                print(sql)
                print("-" * 60)

                # ====================================================
                # LAYER 2: SQL INJECTION DETECTION
                # ====================================================

                print("\n" + "=" * 60)
                print("LAYER 2: SQL INJECTION DETECTION")
                print("=" * 60)

                validate_sql(sql)

                print("SQL approved by Layer 2.")

                # ====================================================
                # EXECUTE APPROVED SQL
                # ====================================================

                print("\nExecuting SQL...")

                column_names, rows = execute_sql(
                    connection,
                    sql
                )

                # ====================================================
                # DISPLAY RESULTS
                # ====================================================

                print("\nResult:")
                print("-" * 60)

                print(" | ".join(column_names))
                print("-" * 60)

                for row in rows:

                    print(
                        " | ".join(
                            str(value)
                            for value in row
                        )
                    )

                print("-" * 60)

            except Exception as error:

                print("\nRequest processing error:")
                print(error)

    finally:

        if connection.is_connected():
            connection.close()

        print("\nMySQL connection closed.")


# ============================================================
# START APPLICATION
# ============================================================

if __name__ == "__main__":
    main()
