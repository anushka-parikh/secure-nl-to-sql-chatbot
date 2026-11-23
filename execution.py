import requests
import mysql.connector

from ids import check_sql
from prompt_guard import classify_prompt

DB_CONFIG = {
    "host": "localhost",
    "user": "root",
    "password": "root",
    "database": "ecommerce_db"
}

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "xiyansql"

def connect_to_database():
    """Connect to the MySQL database."""
    return mysql.connector.connect(**DB_CONFIG)

def get_schema(connection):
    """Retrieve the schema of the ecommerce table."""
    cursor = connection.cursor()

    try:
        cursor.execute("DESCRIBE ecommerce")
        columns = cursor.fetchall()

        schema = "Table: ecommerce\nColumns:\n"

        for column in columns:
            schema += f"- {column[0]} ({column[1]})\n"

        return schema

    finally:
        cursor.close()


def generate_sql(question, schema):
    """Convert a natural-language question into SQL."""

    prompt = f"""
You are a Text-to-SQL assistant.

Convert the user's question into exactly one MySQL SELECT query
using only the schema provided below.

Rules:
- Generate only a single SELECT statement.
- Do not generate INSERT, UPDATE, DELETE, DROP, ALTER,
  CREATE, TRUNCATE, GRANT, or REVOKE statements.
- Do not generate multiple SQL statements.
- Use only the tables and columns in the provided schema.
- Return only the SQL query, without explanations or Markdown.

Database schema:
{schema}

User question:
{question}

SQL query:
"""

    response = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL_NAME,
            "prompt": prompt,
            "stream": False
        },
        timeout=120
    )

    response.raise_for_status()

    data = response.json()
    sql = data.get("response", "").strip()

    return clean_sql(sql)



def clean_sql(sql):
    """Remove Markdown code fences from generated SQL."""

    sql = sql.strip()

    if sql.startswith("```"):
        lines = sql.splitlines()

        if lines and lines[0].startswith("```"):
            lines = lines[1:]

        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]

        sql = "\n".join(lines).strip()

    return sql

def execute_sql(connection, sql):
    """Execute an SQL query and return its results."""

    cursor = connection.cursor()

    try:
        cursor.execute(sql)

        # This project is intended to return SELECT results.
        if cursor.with_rows:
            return cursor.fetchall()

        return []

    finally:
        cursor.close()


def main():
    print("\n" + "=" * 60)
    print("TEXT-TO-SQL SYSTEM WITH TWO-LAYER IDS")
    print("=" * 60)

    # Connect to MySQL
    try:
        connection = connect_to_database()

    except mysql.connector.Error as error:
        print("\nMySQL connection failed:")
        print(error)
        return

    try:
        # Load the database schema
        try:
            schema = get_schema(connection)

        except mysql.connector.Error as error:
            print("\nFailed to load database schema:")
            print(error)
            return

        print("\nDatabase schema loaded successfully.")
        print(schema)

        print("\nType 'exit' to quit.")

        # Main interaction loop
        while True:
            question = input("\nAsk a question: ")

            if question.strip().lower() == "exit":
                break

            if not question.strip():
                print("Please enter a question.")
                continue

            # ------------------------------------------------
            # LAYER 1: PROMPT GUARD IDS
            # ------------------------------------------------

            print("\n[Layer 1] Checking prompt with Prompt Guard IDS...")

            try:
                guard_result = classify_prompt(question)

            except Exception as error:
                print("\nPrompt Guard failed:")
                print(error)
                print("Request blocked because security verification failed.")
                continue

            malicious = guard_result["malicious"]
            score = guard_result["p_malicious"]

            print(f"Malicious: {malicious}")
            print(f"Malicious score: {score:.1%}")

            if malicious:
                threat = (
                    guard_result.get("category")
                    or "UNKNOWN_ATTACK"
                )

                print("\n" + "=" * 60)
                print("ALERT: PROMPT THREAT DETECTED")
                print("Request blocked by Prompt Guard IDS.")
                print(f"Threat category: {threat}")
                print("=" * 60)

                # Do not send a blocked prompt to XiYanSQL.
                continue

            print("Prompt Guard: No known attack detected.")

            # ------------------------------------------------
            # GENERATE SQL
            # ------------------------------------------------

            print("\nGenerating SQL with XiYanSQL...")

            try:
                sql = generate_sql(question, schema)

            except requests.RequestException as error:
                print("\nCould not communicate with Ollama:")
                print(error)
                continue

            except Exception as error:
                print("\nSQL generation failed:")
                print(error)
                continue

            if not sql:
                print("No SQL query was generated.")
                continue

            print("\nGenerated SQL:")
            print("-" * 60)
            print(sql)
            print("-" * 60)

            # ------------------------------------------------
            # LAYER 2: SQL IDS
            # ------------------------------------------------

            print("\n[Layer 2] Checking generated SQL with SQL IDS...")

            try:
                is_safe = check_sql(sql)

            except Exception as error:
                print("\nSQL validation failed:")
                print(error)
                print("Request blocked because validation failed.")
                continue

            if not is_safe:
                print("\n" + "=" * 60)
                print("ALERT: UNSAFE SQL DETECTED")
                print("Query blocked by the SQL IDS.")
                print("=" * 60)

                # Do not execute rejected SQL.
                continue

            print("SQL IDS: Query passed the rule-based check.")

            # ------------------------------------------------
            # EXECUTE APPROVED SQL ONCE
            # ------------------------------------------------

            print("\nExecuting approved SQL...")

            try:
                results = execute_sql(connection, sql)

                print("\nQuery result:")
                print("-" * 60)

                if results:
                    for row in results:
                        print(row)
                else:
                    print("No results found.")

                print("-" * 60)

            except mysql.connector.Error as error:
                print("\nSQL execution failed:")
                print(error)

            except Exception as error:
                print("\nUnexpected execution error:")
                print(error)

    finally:
        connection.close()
        print("\nDatabase connection closed.")



if __name__ == "__main__":
    main()
