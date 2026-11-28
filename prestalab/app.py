"""
PrestaLab UNIMINUTO - Préstamo de equipos de laboratorio
=========================================================
SOFTWARE VULNERABLE A PROPÓSITO para el laboratorio de Desarrollo de Software Seguro.
Contiene fallas INTENCIONALES. Ejecútelo solo en su equipo: escucha únicamente en 127.0.0.1.

    pip install -r requirements.txt
    python app.py          ->  http://127.0.0.1:5000

Despliegue en la nube (Render): ver DESPLIEGUE.md. Si existe la variable LAB_CLAVE_ACCESO, toda la
aplicación queda detrás de un candado de acceso para que solo el curso pueda usarla.
"""
import csv
import hashlib
import hmac
import io
import os
import sqlite3

import jwt
from flask import Flask, Response, g, jsonify, redirect, render_template_string, request, send_file

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "prestalab.db")
MANUALES = os.path.join(BASE, "manuales")

app = Flask(__name__)
SECRET_KEY = "secreto"  # clave para firmar los tokens

# Candado del laboratorio (NO es parte de las vulnerabilidades): solo se activa en la nube
CLAVE_ACCESO = os.environ.get("LAB_CLAVE_ACCESO", "")


# ------------------------------------------------------------------ base de datos
def conectar():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def cerrar(_):
    db = g.pop("db", None)
    if db:
        db.close()


def md5(texto):
    return hashlib.md5(texto.encode()).hexdigest()


def init_db():
    con = sqlite3.connect(DB)
    con.executescript("""
    DROP TABLE IF EXISTS usuarios; DROP TABLE IF EXISTS equipos;
    DROP TABLE IF EXISTS prestamos; DROP TABLE IF EXISTS comentarios;
    CREATE TABLE usuarios (id INTEGER PRIMARY KEY, correo TEXT UNIQUE, nombre TEXT, clave TEXT, rol TEXT);
    CREATE TABLE equipos (id INTEGER PRIMARY KEY, nombre TEXT, categoria TEXT, descripcion TEXT, disponible INTEGER, manual TEXT);
    CREATE TABLE prestamos (id INTEGER PRIMARY KEY, usuario_id INTEGER, equipo_id INTEGER, fecha_inicio TEXT,
                            fecha_fin TEXT, estado TEXT, observaciones TEXT);
    CREATE TABLE comentarios (id INTEGER PRIMARY KEY, equipo_id INTEGER, usuario TEXT, texto TEXT);
    """)
    con.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?)", [
        (1, "ana@uniminuto.edu.co", "Ana Rojas", md5("Ana2026*"), "estudiante"),
        (2, "carlos@uniminuto.edu.co", "Carlos Pérez", md5("Carlos2026*"), "estudiante"),
        (3, "laboratorista@uniminuto.edu.co", "Jorge Laboratorio", md5("Lab2026*"), "laboratorista"),
        (4, "admin.prestalab@uniminuto.edu.co", "Administrador", md5("Admin2026*"), "admin"),
    ])
    con.executemany("INSERT INTO equipos VALUES (?,?,?,?,?,?)", [
        (1, "Osciloscopio Rigol DS1054Z", "Electrónica", "Osciloscopio digital de 4 canales", 1, "osciloscopio.txt"),
        (2, "Kit Arduino UNO", "Electrónica", "Placa, protoboard, sensores y cables", 1, "arduino.txt"),
        (3, "Raspberry Pi 4 (4 GB)", "Computación", "Con fuente, carcasa y microSD", 0, "raspberry.txt"),
        (4, "Multímetro Fluke 117", "Electrónica", "Multímetro digital de verdadero valor eficaz", 1, None),
        (5, "Portátil Lenovo ThinkPad", "Computación", "Core i5, 16 GB RAM", 1, None),
        (6, "Cámara Canon EOS M50", "Audiovisuales", "Con lente 15-45 mm", 1, None),
        (7, "Router Cisco 1941", "Redes", "Para prácticas de enrutamiento", 1, None),
        (8, "Switch Cisco Catalyst 2960", "Redes", "24 puertos", 0, None),
    ])
    con.executemany("INSERT INTO prestamos VALUES (?,?,?,?,?,?,?)", [
        (1, 1, 3, "2026-11-20", "2026-11-27", "activo", "Proyecto de IoT. Ana entrega el viernes."),
        (2, 2, 1, "2026-11-23", "2026-11-25", "devuelto", "Sin novedad"),
        (3, 2, 5, "2026-11-26", "2026-12-03", "activo", "Portátil para sustentación"),
        (4, 1, 8, "2026-11-24", "2026-12-01", "activo", "Laboratorio de redes. Cédula en garantía: 1.023.456.789"),
    ])
    con.executemany("INSERT INTO comentarios VALUES (?,?,?,?)", [
        (1, 1, "Carlos Pérez", "Muy buen equipo, la sonda 2 está algo floja."),
        (2, 2, "Ana Rojas", "Al kit le faltaba un sensor de temperatura."),
    ])
    con.commit()
    con.close()


# ------------------------------------------------------------------ tokens
def emitir_token(u):
    return jwt.encode({"id": u["id"], "correo": u["correo"], "rol": u["rol"]}, SECRET_KEY, algorithm="HS256")


def usuario_actual():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ") or request.cookies.get("token")
    if not token:
        return None
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


@app.before_request
def candado_del_laboratorio():
    if not CLAVE_ACCESO or request.path in ("/acceso", "/salud"):
        return None
    dada = request.cookies.get("lab_acceso") or request.headers.get("X-Lab-Acceso") or ""
    if hmac.compare_digest(dada, CLAVE_ACCESO):
        return None
    if request.path.startswith("/api/") or request.path == "/openapi.json":
        return jsonify({"error": "Laboratorio protegido: envíe la cabecera X-Lab-Acceso"}), 403
    return redirect("/acceso")


@app.get("/salud")
def salud():
    return jsonify({"estado": "ok"})


@app.route("/acceso", methods=["GET", "POST"])
def acceso():
    if request.method == "POST" and hmac.compare_digest(request.form.get("clave", ""), CLAVE_ACCESO):
        resp = redirect("/")
        resp.set_cookie("lab_acceso", CLAVE_ACCESO, httponly=True, samesite="Lax", secure=request.is_secure)
        return resp
    return pagina('<h1>Laboratorio de seguridad UNIMINUTO</h1><p>Escriba la clave de acceso que le dio el docente.</p>'
                  '<form method="post"><p><input name="clave" type="password"></p><button>Entrar</button></form>')


@app.after_request
def cabeceras(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


# ------------------------------------------------------------------ páginas
PLANTILLA = """<!doctype html><html lang="es"><head><meta charset="utf-8"><title>PrestaLab UNIMINUTO</title>
<style>body{font-family:Arial,sans-serif;margin:0;background:#f4f6fb;color:#1c2333}
header{background:#041c75;color:#fff;padding:14px 28px;display:flex;gap:20px;align-items:center}
header a{color:#ffc72c;text-decoration:none}main{max-width:900px;margin:24px auto;padding:0 16px}
.card{background:#fff;border-radius:10px;padding:14px 18px;margin:10px 0;box-shadow:0 2px 8px #0001}
input,textarea{padding:8px;border:1px solid #bbb;border-radius:6px;width:60%}button{padding:8px 14px;
background:#041c75;color:#fff;border:0;border-radius:6px}.no{color:#b91c1c}.si{color:#15803d}</style></head>
<body><header><b>PrestaLab UNIMINUTO</b><a href="/">Catálogo</a><a href="/login">Ingresar</a>
<a href="/docs">API</a></header><main>{{ contenido|safe }}</main></body></html>"""


def pagina(html):
    return render_template_string(PLANTILLA, contenido=html)


def tarjeta_equipo(e):
    estado = '<span class="si">Disponible</span>' if e["disponible"] else '<span class="no">Prestado</span>'
    return (f'<div class="card"><a href="/equipos/{e["id"]}"><b>{e["nombre"]}</b></a> · {e["categoria"]} · {estado}'
            f'<br><small>{e["descripcion"]}</small></div>')


def buscar_equipos(texto):
    consulta = f"SELECT * FROM equipos WHERE nombre LIKE '%{texto}%' OR categoria LIKE '%{texto}%'"
    return conectar().execute(consulta).fetchall()


@app.get("/")
def inicio():
    equipos = conectar().execute("SELECT * FROM equipos").fetchall()
    buscador = ('<form action="/buscar"><input name="q" placeholder="Buscar equipo o categoría">'
                ' <button>Buscar</button></form>')
    return pagina("<h1>Catálogo de equipos</h1>" + buscador + "".join(tarjeta_equipo(e) for e in equipos))


@app.get("/buscar")
def buscar():
    q = request.args.get("q", "")
    equipos = buscar_equipos(q)
    html = f"<h1>Resultados para: {q}</h1><p>{len(equipos)} equipo(s)</p>"
    return pagina(html + "".join(tarjeta_equipo(e) for e in equipos))


@app.get("/equipos/<int:equipo_id>")
def detalle_equipo(equipo_id):
    con = conectar()
    e = con.execute("SELECT * FROM equipos WHERE id = ?", (equipo_id,)).fetchone()
    if not e:
        return pagina("<h1>Equipo no encontrado</h1>"), 404
    comentarios = con.execute("SELECT * FROM comentarios WHERE equipo_id = ?", (equipo_id,)).fetchall()
    html = tarjeta_equipo(e)
    if e["manual"]:
        html += f'<p><a href="/api/manuales?archivo={e["manual"]}">Descargar manual de uso</a></p>'
    html += "<h2>Comentarios</h2>" + "".join(
        f'<div class="card"><b>{c["usuario"]}</b>: {c["texto"]}</div>' for c in comentarios)
    html += (f'<form method="post" action="/equipos/{equipo_id}/comentarios"><textarea name="texto"></textarea>'
             ' <button>Comentar</button></form>')
    return pagina(html)


@app.post("/equipos/<int:equipo_id>/comentarios")
def comentar(equipo_id):
    u = usuario_actual()
    if not u:
        return redirect(f"/login?next=/equipos/{equipo_id}")
    con = conectar()
    con.execute("INSERT INTO comentarios (equipo_id, usuario, texto) VALUES (?,?,?)",
                (equipo_id, u["correo"], request.form.get("texto", "")))
    con.commit()
    return redirect(f"/equipos/{equipo_id}")


@app.route("/login", methods=["GET", "POST"])
def login_pagina():
    destino = request.args.get("next", "/")
    if request.method == "POST":
        u = conectar().execute("SELECT * FROM usuarios WHERE correo = ?", (request.form.get("correo"),)).fetchone()
        if u and u["clave"] == md5(request.form.get("clave", "")):
            resp = redirect(destino)
            resp.set_cookie("token", emitir_token(u))
            return resp
        return pagina("<h1>Datos incorrectos</h1><a href='/login'>Intentar de nuevo</a>"), 401
    return pagina(f'<h1>Ingresar</h1><form method="post" action="/login?next={destino}">'
                  '<p><input name="correo" placeholder="Correo"></p>'
                  '<p><input name="clave" type="password" placeholder="Clave"></p><button>Ingresar</button></form>')


@app.get("/docs")
def docs():
    return """<!doctype html><html><head><meta charset="utf-8"><title>PrestaLab API</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css"></head>
<body><div id="ui"></div><script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<script>SwaggerUIBundle({url: "/openapi.json", dom_id: "#ui"});</script></body></html>"""


@app.get("/openapi.json")
def openapi():
    return send_file(os.path.join(BASE, "openapi.json"), mimetype="application/json")


# ------------------------------------------------------------------ API
@app.post("/api/registro")
def registro():
    d = request.get_json(force=True)
    con = conectar()
    con.execute("INSERT INTO usuarios (correo, nombre, clave, rol) VALUES (?,?,?,?)",
                (d["correo"], d.get("nombre", ""), md5(d["clave"]), d.get("rol", "estudiante")))
    con.commit()
    return jsonify({"mensaje": "Usuario creado"}), 201


@app.post("/api/login")
def login():
    d = request.get_json(force=True)
    u = conectar().execute("SELECT * FROM usuarios WHERE correo = ?", (d.get("correo"),)).fetchone()
    if not u:
        return jsonify({"error": "El correo no existe"}), 404
    if u["clave"] != md5(d.get("clave", "")):
        return jsonify({"error": "Clave incorrecta"}), 401
    return jsonify({"token": emitir_token(u), "rol": u["rol"]})


@app.get("/api/equipos")
def api_equipos():
    return jsonify([dict(e) for e in buscar_equipos(request.args.get("q", ""))])


@app.get("/api/mis-prestamos")
def mis_prestamos():
    u = usuario_actual()
    if not u:
        return jsonify({"error": "No autenticado"}), 401
    filas = conectar().execute("SELECT * FROM prestamos WHERE usuario_id = ?", (u["id"],)).fetchall()
    return jsonify([dict(f) for f in filas])


@app.post("/api/prestamos")
def crear_prestamo():
    u = usuario_actual()
    if not u:
        return jsonify({"error": "No autenticado"}), 401
    d = request.get_json(force=True)
    con = conectar()
    cur = con.execute("INSERT INTO prestamos (usuario_id, equipo_id, fecha_inicio, fecha_fin, estado, observaciones)"
                      " VALUES (?,?,?,?, 'activo', ?)",
                      (u["id"], d["equipo_id"], d["fecha_inicio"], d["fecha_fin"], d.get("observaciones", "")))
    con.commit()
    return jsonify({"id": cur.lastrowid}), 201


@app.get("/api/prestamos/<int:prestamo_id>")
def ver_prestamo(prestamo_id):
    if not usuario_actual():
        return jsonify({"error": "No autenticado"}), 401
    p = conectar().execute("SELECT * FROM prestamos WHERE id = ?", (prestamo_id,)).fetchone()
    return (jsonify(dict(p)), 200) if p else (jsonify({"error": "No existe"}), 404)


@app.patch("/api/prestamos/<int:prestamo_id>")
def modificar_prestamo(prestamo_id):
    if not usuario_actual():
        return jsonify({"error": "No autenticado"}), 401
    d = request.get_json(force=True)
    con = conectar()
    for campo in ("fecha_fin", "estado", "observaciones", "usuario_id"):
        if campo in d:
            con.execute(f"UPDATE prestamos SET {campo} = ? WHERE id = ?", (d[campo], prestamo_id))
    con.commit()
    return jsonify({"mensaje": "Préstamo actualizado"})


@app.get("/api/manuales")
def manual():
    archivo = request.args.get("archivo", "")
    return send_file(os.path.join(MANUALES, archivo))


@app.get("/api/inventario/exportar")
def exportar():
    u = usuario_actual()
    if not u or u["rol"] not in ("laboratorista", "admin"):
        return jsonify({"error": "Solo laboratorista o administrador"}), 403
    filas = int(request.args.get("filas", 100))
    equipos = conectar().execute("SELECT * FROM equipos").fetchall()
    salida = io.StringIO()
    escritor = csv.writer(salida)
    escritor.writerow(["n", "id", "nombre", "categoria", "disponible"])
    for i in range(filas):
        e = equipos[i % len(equipos)]
        escritor.writerow([i + 1, e["id"], e["nombre"], e["categoria"], e["disponible"]])
    return Response(salida.getvalue(), mimetype="text/csv")


init_db()  # recrea la base al arrancar (también con gunicorn en la nube)

if __name__ == "__main__":
    app.run(debug=True)  # solo en su equipo: en la nube se usa gunicorn, sin depurador
