# Secure Text-to-SQL frontend

## Included files
- `execution.py`: Flask backend and pipeline entry point
- `templates/index.html`: frontend page
- `static/style.css`: styling
- `static/app.js`: frontend interactions and results rendering
- `requirements.txt`: Python dependencies

Keep your existing `ids.py`, `prompt_guard.py`, and `prompt_guard.joblib` alongside `execution.py`.

## Important model compatibility note
This backend expects your current `prompt_guard.py` to expose:
`classify_prompt(text) -> {"malicious": bool, "category": str|None, "p_malicious": float}`

It expects `ids.py` to expose:
`check_sql(sql) -> bool`

It uses the existing `ecommerce_db` database and `ecommerce` table by default.

## Setup
1. Copy `execution.py` into the same folder as `ids.py`, `prompt_guard.py`, and `prompt_guard.joblib`.
2. Copy the `templates` and `static` folders into that same folder.
3. Install dependencies:
   `python -m pip install -r requirements.txt`
4. Ensure MySQL is running and Ollama has `xiyansql:latest` available.
5. Verify database settings in `execution.py`. Defaults are host `localhost`, user `root`, password `root`, database `ecommerce_db`. You can override them with environment variables `MYSQL_HOST`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE`.
6. Start the app:
   `python execution.py`
7. Open `http://127.0.0.1:5000` in your browser.

## Pipeline shown in the UI
1. Prompt Guard IDS (ML classifier)
2. MySQL schema loading
3. XiYanSQL via Ollama (SQL generation)
4. Rule-based SQL IDS
5. MySQL execution (only if SQL IDS approves)

## Security notes
- The server binds to `127.0.0.1` so it is local-only by default.
- This is a project/demo interface, not a production security boundary.
- The SQL IDS is a simple keyword/regex filter and can produce false positives or miss attacks.
- Use a dedicated MySQL account with read-only privileges for this application. Do not expose the Flask app publicly without authentication, request limits, CSRF considerations, and stronger SQL validation.
- The SQL output is displayed even when blocked; the frontend uses `textContent` to avoid interpreting returned text as HTML.
