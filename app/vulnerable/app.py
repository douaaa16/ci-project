import os
import sqlite3
import subprocess
import tempfile
from flask import Flask, request, jsonify

app = Flask(__name__)

# FAIBLESSE VOLONTAIRE : configuration faible et secret par défaut
APP_CONFIG_SECRET = "flask-shop-weak-dev-secret-2026"
DB_PATH = os.path.join(tempfile.gettempdir(), "shop.db")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL)"
    )
    cur.execute("DELETE FROM products")
    cur.execute("INSERT INTO products (name, price) VALUES ('Laptop', 999.99)")
    cur.execute("INSERT INTO products (name, price) VALUES ('Keyboard', 79.50)")
    conn.commit()
    conn.close()


@app.route("/health")
def health():
    return jsonify({"status": "ok", "mode": "vulnerable"})


@app.route("/search")
def search():
    # FAIBLESSE VOLONTAIRE (SAST / SQLi) : concaténation directe dans la requête SQL
    q = request.args.get("q", "")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    query = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'"
    rows = cur.execute(query).fetchall()
    conn.close()
    return jsonify({"results": rows})


@app.route("/ping")
def ping():
    # FAIBLESSE VOLONTAIRE (SAST / Command Injection) : shell=True sur entrée utilisateur
    host = request.args.get("host", "127.0.0.1")
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
    return jsonify({"output": output})


if __name__ == "__main__":
    init_db()
    # FAIBLESSE VOLONTAIRE (SAST) : mode debug activé sur 0.0.0.0
    app.run(host="0.0.0.0", port=5001, debug=True)
