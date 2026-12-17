import ipaddress
import os
import socket
import sqlite3
import tempfile
from flask import Flask, request, jsonify

app = Flask(__name__)

# DURCISSEMENT : secret lu depuis l'environnement, jamais codé en dur
APP_CONFIG_SECRET = os.environ.get("APP_CONFIG_SECRET", "")
DB_PATH = os.environ.get("DB_PATH", os.path.join(tempfile.gettempdir(), "shop.db"))


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL)"
    )
    if cur.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
        cur.execute("INSERT INTO products (name, price) VALUES (?, ?)", ("Laptop", 999.99))
        cur.execute("INSERT INTO products (name, price) VALUES (?, ?)", ("Keyboard", 79.50))
    conn.commit()
    conn.close()


init_db()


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
    # DURCISSEMENT : validation stricte d'adresse IP + vérification TCP sans sous-processus shell
    host = request.args.get("host", "127.0.0.1")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return jsonify({"error": "Invalid IP address"}), 400
    try:
        with socket.create_connection((host, 5001), timeout=2):
            return jsonify({"host": host, "reachable": True})
    except TimeoutError:
        return jsonify({"host": host, "reachable": False, "error": "Timed out"}), 504
    except OSError:
        return jsonify({"host": host, "reachable": False, "error": "Host unreachable"}), 502


if __name__ == "__main__":
    # DURCISSEMENT : debug désactivé, bind contrôlé
    app.run(host="127.0.0.1", port=5001, debug=False)
