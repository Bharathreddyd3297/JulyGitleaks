"""
Inventory API - INTENTIONALLY INSECURE training application.

Security issues planted on purpose:
  1. Hard-coded credentials in config.py, .env and deploy/id_rsa   (detected by gitleaks)
  2. /debug/config endpoint that returns every secret             (NOT detected by gitleaks - needs SAST/DAST)
  3. SQL injection in /items/search                                (NOT detected by gitleaks - needs SAST)
  4. Flask debug mode enabled and bound to 0.0.0.0                 (NOT detected by gitleaks - needs SAST)
"""
import sqlite3

from flask import Flask, jsonify, request

import config

app = Flask(__name__)


def get_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE items (id INTEGER, name TEXT, qty INTEGER)")
    conn.executemany(
        "INSERT INTO items VALUES (?, ?, ?)",
        [(1, "laptop", 12), (2, "monitor", 30), (3, "keyboard", 55)],
    )
    return conn


@app.get("/health")
def health():
    return jsonify(status="ok", secrets_loaded=bool(config.DB_PASSWORD))


@app.get("/items")
def list_items():
    rows = get_db().execute("SELECT id, name, qty FROM items").fetchall()
    return jsonify([{"id": r[0], "name": r[1], "qty": r[2]} for r in rows])


@app.get("/items/search")
def search_items():
    name = request.args.get("name", "")
    # ISSUE: user input concatenated straight into SQL
    query = f"SELECT id, name, qty FROM items WHERE name = '{name}'"
    rows = get_db().execute(query).fetchall()
    return jsonify([{"id": r[0], "name": r[1], "qty": r[2]} for r in rows])


@app.get("/debug/config")
def debug_config():
    # ISSUE: exposes every credential to anyone who calls the endpoint
    return jsonify({k: v for k, v in vars(config).items() if k.isupper()})


if __name__ == "__main__":
    # ISSUE: debug mode + all interfaces = remote code execution via Werkzeug console
    app.run(host="0.0.0.0", port=5000, debug=True)
