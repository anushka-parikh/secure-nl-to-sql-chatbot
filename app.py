
from flask import Flask, render_template, request, jsonify
from execution import process_question

app = Flask(__name__)


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():
    return render_template("index.html")


# ==========================================
# TEXT-TO-SQL API
# ==========================================

@app.route("/api/query", methods=["POST"])
def query():

    data = request.get_json(silent=True) or {}

    question = data.get("question", "").strip()

    if not question:
        return jsonify({
            "stage": "error",
            "error": "Please enter a question."
        }), 200

    try:
        result = process_question(question)
        return jsonify(result)

    except Exception as error:
        return jsonify({
            "stage": "error",
            "error": str(error)
        }), 200


# ==========================================
# START FLASK SERVER
# ==========================================

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
