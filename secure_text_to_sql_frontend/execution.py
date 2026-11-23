import os
import requests
import mysql.connector
from flask import Flask, jsonify, render_template, request

from ids import check_sql
from prompt_guard import classify_prompt


# ============================================================
# CONFIGURATION
# ============================================================
# Set these environment variables if your local credentials differ.
DB_CONFIG = {
    "host": os.getenv("MYSQL_HOST", "localhost"),
    "user": os.getenv("MYSQL_USER", "root"),
    "password": os.getenv("MYSQL_PASSWORD", "root"),
    "database": os.getenv("MYSQL_DATABASE", "ecommerce_db"),
}

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
MODEL_NAME = os.getenv("OLLAMA_MODEL", "xiyansql")

# Local-only web server by default.
HOST = "127.0.0.1"
PORT = 5000

app = Flask(__name__)


# ============================================================
# DATABASE / SQL HELPERS
# ============================================================
def connect_to_database():
    return mysql.connector.connect(**DB_CONFIG)


def get_schema(connection):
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


def clean_sql(sql):
    sql = (sql or "").strip()
    if sql.startswith("```"):
        lines = sql.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        sql = "\n".join(lines).strip()
    # Remove a leading SQL label sometimes returned in code fences.
    if sql.lower().startswith("sql\n"):
        sql = sql[4:].strip()
    return sql


def generate_sql(question, schema):
    prompt = f"""
You are a Text-to-SQL assistant.
Convert the user's question into exactly one MySQL SELECT query.
Use only the table and columns in the schema below.
Do not generate INSERT, UPDATE, DELETE, DROP, ALTER, CREATE,
TRUNCATE, GRANT, REVOKE, or multiple SQL statements.
Return only SQL, without Markdown or explanations.

Database schema:
{schema}

User question:
{question}

SQL:
"""
    response = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL_NAME,
            "prompt": prompt,
            "stream": False,
            "options": {"num_predict": 256},
        },
        timeout=(10, 180),
    )
    response.raise_for_status()
    sql = clean_sql(response.json().get("response", ""))
    if not sql:
        raise RuntimeError("Ollama returned an empty response.")
    return sql


def execute_sql(connection, sql):
    """Return column names and JSON-serializable rows."""
    cursor = connection.cursor()
    try:
        cursor.execute(sql)
        if not cursor.with_rows:
            return {"columns": [], "rows": []}

        columns = [description[0] for description in cursor.description]
        rows = cursor.fetchall()

        # Convert values such as Decimal/date/datetime to strings for JSON.
        safe_rows = [
            [value if value is None or isinstance(value, (str, int, float, bool))
             else str(value) for value in row]
            for row in rows
        ]
        return {"columns": columns, "rows": safe_rows}
    finally:
        cursor.close()


# ============================================================
# WEB ROUTES
# ============================================================
@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/query")
def query():
    payload = request.get_json(silent=True) or {}
    question = payload.get("question", "")

    if not isinstance(question, str) or not question.strip():
        return jsonify({
            "status": "error",
            "message": "Please enter a question.",
            "layers": [],
        }), 400

    question = question.strip()
    if len(question) > 2000:
        return jsonify({
            "status": "error",
            "message": "Please keep the question under 2,000 characters.",
            "layers": [],
        }), 400

    layers = []
    sql = None
    guard_result = None
    connection = None

    # Layer 1: ML Prompt Guard. Fail closed if the detector errors.
    layers.append({
        "name": "Prompt Guard IDS",
        "status": "running",
        "detail": "Classifying the user's natural-language prompt.",
    })
    try:
        guard_result = classify_prompt(question)
    except Exception as exc:
        layers[-1].update({
            "status": "blocked",
            "detail": "Prompt Guard failed; request blocked for safety.",
        })
        return jsonify({
            "status": "blocked",
            "message": f"Prompt Guard could not run: {exc}",
            "sql": None,
            "attack_category": "DETECTOR_ERROR",
            "malicious_score": None,
            "layers": layers,
            "columns": [],
            "rows": [],
        }), 500

    malicious = bool(guard_result.get("malicious", True))
    score = guard_result.get("p_malicious")
    category = guard_result.get("category")

    layers[-1].update({
        "status": "blocked" if malicious else "passed",
        "detail": (
            f"Malicious score: {float(score):.1%}. "
            + (f"Predicted category: {category or 'UNKNOWN_ATTACK'}."
               if malicious else "No known attack detected by this model.")
        ) if score is not None else (
            "Prompt classified as malicious." if malicious
            else "No known attack detected by this model."
        ),
    })

    if malicious:
        return jsonify({
            "status": "blocked",
            "message": "Prompt blocked by Prompt Guard IDS.",
            "sql": None,
            "attack_category": category or "UNKNOWN_ATTACK",
            "malicious_score": score,
            "layers": layers,
            "columns": [],
            "rows": [],
        })

    # Layer 2: connect and load schema.
    layers.append({
        "name": "Database schema",
        "status": "running",
        "detail": "Connecting to MySQL and loading the ecommerce schema.",
    })
    try:
        connection = connect_to_database()
        schema = get_schema(connection)
        layers[-1].update({
            "status": "passed",
            "detail": "Connected to MySQL and loaded the ecommerce table schema.",
        })
    except Exception as exc:
        layers[-1].update({
            "status": "error",
            "detail": "Could not connect to MySQL or load the schema.",
        })
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass
        return jsonify({
            "status": "error",
            "message": f"Database/schema error: {exc}",
            "sql": None,
            "attack_category": None,
            "malicious_score": score,
            "layers": layers,
            "columns": [],
            "rows": [],
        }), 500

    try:
        # Layer 3: XiYanSQL through Ollama.
        layers.append({
            "name": "XiYanSQL via Ollama",
            "status": "running",
            "detail": "Generating SQL from the question and schema.",
        })
        try:
            sql = generate_sql(question, schema)
            layers[-1].update({
                "status": "passed",
                "detail": "SQL generation completed.",
            })
        except Exception as exc:
            layers[-1].update({
                "status": "error",
                "detail": "SQL generation failed or Ollama timed out.",
            })
            return jsonify({
                "status": "error",
                "message": f"SQL generation failed: {exc}",
                "sql": sql,
                "attack_category": None,
                "malicious_score": score,
                "layers": layers,
                "columns": [],
                "rows": [],
            }), 502

        # Layer 4: rule-based SQL IDS.
        layers.append({
            "name": "Rule-based SQL IDS",
            "status": "running",
            "detail": "Checking the generated SQL against SQL security rules.",
        })
        try:
            safe = check_sql(sql)
        except Exception as exc:
            layers[-1].update({
                "status": "error",
                "detail": "SQL validation failed; query was not executed.",
            })
            return jsonify({
                "status": "blocked",
                "message": f"SQL validation failed closed: {exc}",
                "sql": sql,
                "attack_category": None,
                "malicious_score": score,
                "layers": layers,
                "columns": [],
                "rows": [],
            }), 200

        if not safe:
            layers[-1].update({
                "status": "blocked",
                "detail": "Generated SQL rejected. It was not executed.",
            })
            return jsonify({
                "status": "blocked",
                "message": "Generated SQL was blocked by the SQL IDS.",
                "sql": sql,
                "attack_category": None,
                "malicious_score": score,
                "layers": layers,
                "columns": [],
                "rows": [],
            })

        layers[-1].update({
            "status": "passed",
            "detail": "SQL passed the current rule-based checks.",
        })

        # Layer 5: execute exactly once.
        layers.append({
            "name": "MySQL execution",
            "status": "running",
            "detail": "Executing the approved SQL query.",
        })
        try:
            result = execute_sql(connection, sql)
            layers[-1].update({
                "status": "passed",
                "detail": f"Query executed; {len(result['rows'])} row(s) returned.",
            })
            return jsonify({
                "status": "success",
                "message": "Query passed the configured checks and executed.",
                "sql": sql,
                "attack_category": None,
                "malicious_score": score,
                "layers": layers,
                "columns": result["columns"],
                "rows": result["rows"],
            })
        except Exception as exc:
            layers[-1].update({
                "status": "error",
                "detail": "MySQL could not execute the query.",
            })
            return jsonify({
                "status": "error",
                "message": f"SQL execution failed: {exc}",
                "sql": sql,
                "attack_category": None,
                "malicious_score": score,
                "layers": layers,
                "columns": [],
                "rows": [],
            }), 400
    finally:
        if connection is not None:
            connection.close()


if __name__ == "__main__":
    print(f"Starting Text-to-SQL web app at http://{HOST}:{PORT}")
    app.run(host=HOST, port=PORT, debug=False)
