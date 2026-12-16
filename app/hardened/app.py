import ipaddress
import os
import sqlite3
import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)

# DURCISSEMENT : secret lu depuis l'environnement, jamais codé en dur
APP_CONFIG_SECRET = os.environ.get("APP_CONFIG_SECRET", "")
DB_PATH = os.environ.get("DB_PATH", "/tmp/shop.db")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL)"
    )
    cur.execute("DELETE FROM products")
    cur.execute("INSERT INTO products (name, price) VALUES (?, ?)", ("Laptop", 999.99))
    cur.execute("INSERT INTO products (name, price) VALUES (?, ?)", ("Keyboard", 79.50))
    conn.commit()
    conn.close()


@app.route("/health")
def health():
    return jsonify({"status": "ok", "mode": "hardened"})


@app.route("/search")
def search():
    # DURCISSEMENT : requête SQL paramétrée contre les injections SQL
    q = request.args.get("q", "")[:64]
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    rows = cur.execute(
        "SELECT id, name, price FROM products WHERE name LIKE ?", (f"%{q}%",)
    ).fetchall()
    conn.close()
    return jsonify({"results": rows})


@app.route("/ping")
def ping():
    # DURCISSEMENT : validation stricte d'adresse IP + shell=False
    host = request.args.get("host", "127.0.0.1")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return jsonify({"error": "Invalid IP address"}), 400
    output = subprocess.check_output(
        ["ping", "-c", "1", host], shell=False, text=True, timeout=5
    )
    return jsonify({"output": output})


if __name__ == "__main__":
    init_db()
    # DURCISSEMENT : debug désactivé, bind contrôlé
    app.run(host="127.0.0.1", port=5001, debug=False)
