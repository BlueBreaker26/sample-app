from flask import Flask, request
import sqlite3
import hashlib

app = Flask(__name__)

DB_NAME = "credenciales.db"


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT UNIQUE NOT NULL,
            clave_hash TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def hash_clave(clave):
    return hashlib.sha256(clave.encode("utf-8")).hexdigest()


@app.route("/")
def home():
    return "<h1>Control de Credenciales</h1><p>Servidor Flask operativo en puerto 5000.</p>"


@app.route("/registro", methods=["POST"])
def registro():
    usuario = request.args.get("usuario") or request.form.get("usuario")
    clave = request.args.get("clave") or request.form.get("clave")

    if not usuario or not clave:
        return "Faltan parametros: usuario y clave\n", 400

    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO usuarios (usuario, clave_hash) VALUES (?, ?)",
            (usuario, hash_clave(clave)),
        )
        conn.commit()
        return f"Usuario '{usuario}' registrado correctamente.\n"
    except sqlite3.IntegrityError:
        return f"El usuario '{usuario}' ya existe.\n", 409
    finally:
        conn.close()


@app.route("/login", methods=["GET", "POST"])
def login():
    usuario = request.args.get("usuario") or request.form.get("usuario")
    clave = request.args.get("clave") or request.form.get("clave")

    if not usuario or not clave:
        return "Faltan parametros: usuario y clave\n", 400

    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("SELECT clave_hash FROM usuarios WHERE usuario = ?", (usuario,))
    fila = cur.fetchone()
    conn.close()

    if fila is None:
        return f"Usuario '{usuario}' no existe.\n", 404

    if fila[0] == hash_clave(clave):
        return f"Acceso concedido a '{usuario}'.\n"
    return "Credenciales invalidas.\n", 401


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
