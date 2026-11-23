import requests
import mysql.connector
import re


# ============================================================
# CONFIGURATION
# ============================================================

MYSQL_HOST = "localhost"
MYSQL_PORT = 3306
MYSQL_USER = "root"

# CHANGE THIS to your MySQL password
MYSQL_PASSWORD = "root"

DATABASE = "ecommerce_db"
TABLE = "ecommerce"

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "xiyansql"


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

    response = requests.post(
        OLLAMA_URL,
        json={
            "model": OLLAMA_MODEL,
            "prompt": prompt,
            "stream": False
        },
        timeout=120
    )

    response.raise_for_status()

    result = response.json()

    sql = result["response"].strip()

    return clean_sql(sql)


# ============================================================
# CLEAN MODEL RESPONSE
# ============================================================

def clean_sql(sql):

    # Remove markdown code fences if the model adds them
    sql = re.sub(r"```sql", "", sql, flags=re.IGNORECASE)
    sql = sql.replace("```", "")

    sql = sql.strip()

    return sql


# ============================================================
# BASIC SQL SAFETY CHECK
# ============================================================

def validate_sql(sql):

    sql_upper = sql.strip().upper()

    # Only allow SELECT or WITH queries
    if not (sql_upper.startswith("SELECT") or
            sql_upper.startswith("WITH")):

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
                f"Unsafe SQL rejected because it contains: {keyword.strip()}"
            )

    return True


# ============================================================
# EXECUTE SQL
# ============================================================

def execute_sql(connection, sql):

    cursor = connection.cursor()

    cursor.execute(sql)

    rows = cursor.fetchall()

    # Column names
    column_names = [description[0] for description in cursor.description]

    cursor.close()

    return column_names, rows


# ============================================================
# MAIN PROGRAM
# ============================================================

def main():

    print("=" * 60)
    print("       TEXT-TO-SQL SYSTEM")
    print("=" * 60)

    # Connect to MySQL
    connection = connect_to_mysql()

    if connection is None:
        return

    # Automatically get schema
    schema = get_schema(connection)

    print("\nDatabase schema loaded:")
    print(schema)

    print("\nType 'exit' to quit.")

    while True:

        question = input("\nAsk a question: ")

        if question.lower() == "exit":
            break

        try:

            # Generate SQL using XiYanSQL
            print("\nGenerating SQL...")

            sql = generate_sql(question, schema)

            print("\nGenerated SQL:")
            print("-" * 60)
            print(sql)
            print("-" * 60)

            # Safety check
            validate_sql(sql)

            # Execute SQL
            print("\nExecuting SQL...")

            column_names, rows = execute_sql(
                connection,
                sql
            )

            # Display results
            print("\nResult:")
            print("-" * 60)

            print(" | ".join(column_names))
            print("-" * 60)

            for row in rows:
                print(" | ".join(str(value) for value in row))

            print("-" * 60)

        except Exception as error:

            print("\nError:")
            print(error)

    connection.close()

    print("\nMySQL connection closed.")


if __name__ == "__main__":
    main()

