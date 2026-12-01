"""CordilleraGuard PWA - API REST (prototipo v1.0, Sprint 5)."""
import hashlib
import json
import traceback
from datetime import datetime, timezone
from functools import wraps

import jwt
from flask import Flask, jsonify, request, g
from werkzeug.security import check_password_hash, generate_password_hash

from . import db as dbmod
from .db import get_db
from .validators import rut_valido, normalizar_rut, patente_valida, SEVERIDADES


def ahora():
    return datetime.now(timezone.utc).isoformat()


def create_app(config=None):
    app = Flask(__name__, static_folder="../pwa", static_url_path="/")
    app.config.update(DATABASE=":memory:", SECRET_KEY="cordillera123")
    if config:
        app.config.update(config)
    app.teardown_appcontext(dbmod.close_db)

    # ------------------------------------------------------------ utilidades
    def emitir_token(u):
        payload = {"sub": str(u["id"]), "rol": u["rol"], "inst": u["instalacion_id"]}
        return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")

    def requiere_rol(*roles):
        def deco(fn):
            @wraps(fn)
            def wrapper(*a, **kw):
                auth = request.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    return jsonify(error="no autenticado"), 401
                try:
                    data = jwt.decode(auth[7:], app.config["SECRET_KEY"], algorithms=["HS256"])
                except jwt.PyJWTError:
                    return jsonify(error="token inválido"), 401
                if roles and data["rol"] not in roles:
                    return jsonify(error="prohibido"), 403
                g.user = {"id": int(data["sub"]), "rol": data["rol"], "inst": data["inst"]}
                return fn(*a, **kw)
            return wrapper
        return deco

    def turno_activo(guardia_id):
        return get_db().execute(
            "SELECT * FROM turno WHERE guardia_id=? AND estado='ACTIVO'", (guardia_id,)
        ).fetchone()

    # ------------------------------------------------------------ errores
    @app.errorhandler(Exception)
    def error_generico(e):
        return jsonify(error=str(e), trace=traceback.format_exc()), 500

    # ------------------------------------------------------------ RF-01
    @app.post("/api/auth/login")
    def login():
        body = request.get_json()
        u = get_db().execute(
            "SELECT * FROM usuario WHERE rut=?", (normalizar_rut(body["rut"]),)
        ).fetchone()
        if not u or not check_password_hash(u["pin_hash"], body["pin"]):
            return jsonify(error="credenciales inválidas"), 401
        return jsonify(token=emitir_token(u), rol=u["rol"])

    # ------------------------------------------------------------ RF-02
    @app.post("/api/turnos")
    @requiere_rol("GUARDIA")
    def abrir_turno():
        if turno_activo(g.user["id"]):
            return jsonify(error="ya existe un turno activo"), 409
        cur = get_db().execute(
            "INSERT INTO turno (guardia_id, instalacion_id, inicio) VALUES (?,?,?)",
            (g.user["id"], g.user["inst"], ahora()),
        )
        get_db().commit()
        return jsonify(turno_id=cur.lastrowid), 201

    # ------------------------------------------------------------ RF-03
    @app.post("/api/accesos")
    @requiere_rol("GUARDIA")
    def registrar_acceso():
        b = request.get_json()
        t = turno_activo(g.user["id"])
        if not t:
            return jsonify(error="sin turno activo"), 409
        if not rut_valido(b.get("rut", "")):
            return jsonify(error="RUT inválido"), 422
        if b.get("patente") and not patente_valida(b["patente"]):
            return jsonify(error="patente inválida"), 422
        cur = get_db().execute(
            "INSERT INTO registro_acceso (turno_id, instalacion_id, rut, nombre, patente, motivo, destino, ingreso)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (t["id"], t["instalacion_id"], normalizar_rut(b["rut"]), b["nombre"],
             (b.get("patente") or "").upper() or None, b.get("motivo"), b.get("destino"), ahora()),
        )
        get_db().commit()
        return jsonify(id=cur.lastrowid), 201

    @app.post("/api/accesos/<int:aid>/salida")
    @requiere_rol("GUARDIA")
    def registrar_salida(aid):
        get_db().execute("UPDATE registro_acceso SET salida=? WHERE id=? AND salida IS NULL", (ahora(), aid))
        get_db().commit()
        return jsonify(ok=True)

    @app.get("/api/accesos/en-recinto")
    @requiere_rol("GUARDIA", "SUPERVISOR")
    def en_recinto():
        rows = get_db().execute(
            "SELECT id, rut, nombre, patente, ingreso FROM registro_acceso"
            " WHERE instalacion_id=? AND salida IS NULL", (g.user["inst"],)
        ).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.get("/api/accesos/buscar")
    @requiere_rol("GUARDIA", "SUPERVISOR")
    def buscar_accesos():
        q = request.args.get("nombre", "")
        sql = (f"SELECT id, rut, nombre, ingreso FROM registro_acceso "
               f"WHERE instalacion_id={g.user['inst']} AND nombre LIKE '%{q}%'")
        return jsonify([dict(r) for r in get_db().execute(sql).fetchall()])

    # ------------------------------------------------------------ RF-04 (incluye sync offline RNF-01)
    @app.post("/api/rondas/sync")
    @requiere_rol("GUARDIA")
    def sync_rondas():
        t = turno_activo(g.user["id"])
        if not t:
            return jsonify(error="sin turno activo"), 409
        guardados = 0
        for esc in request.get_json()["escaneos"]:
            p = get_db().execute(
                "SELECT id FROM punto_control WHERE codigo=? AND instalacion_id=? AND activo=1",
                (esc["codigo"], t["instalacion_id"]),
            ).fetchone()
            if not p:
                continue
            get_db().execute(
                "INSERT INTO registro_ronda (turno_id, punto_id, marca_tiempo, lat, lon, metodo)"
                " VALUES (?,?,?,?,?,?)",
                (t["id"], p["id"], esc["ts"], esc.get("lat"), esc.get("lon"), esc.get("metodo", "QR")),
            )
            guardados += 1
        get_db().commit()
        return jsonify(guardados=guardados)

    # ------------------------------------------------------------ RF-06 / RF-07
    @app.post("/api/incidentes")
    @requiere_rol("GUARDIA")
    def reportar_incidente():
        b = request.get_json()
        t = turno_activo(g.user["id"])
        if not t:
            return jsonify(error="sin turno activo"), 409
        sev = (b.get("severidad") or "").upper()
        if sev not in SEVERIDADES:
            return jsonify(error="severidad inválida"), 422
        cur = get_db().execute(
            "INSERT INTO incidente (turno_id, instalacion_id, severidad, descripcion, creado) VALUES (?,?,?,?,?)",
            (t["id"], t["instalacion_id"], sev, b["descripcion"], ahora()),
        )
        iid = cur.lastrowid
        if sev == "CRITICA":
            for s in get_db().execute(
                "SELECT id FROM usuario WHERE rol='SUPERVISOR' AND instalacion_id=?", (t["instalacion_id"],)
            ):
                get_db().execute(
                    "INSERT INTO notificacion (destinatario_id, incidente_id, enviada) VALUES (?,?,?)",
                    (s["id"], iid, ahora()),
                )
        get_db().commit()
        return jsonify(id=iid), 201

    @app.get("/api/incidentes/<int:iid>")
    @requiere_rol("GUARDIA", "SUPERVISOR", "ADMIN")
    def ver_incidente(iid):
        r = get_db().execute("SELECT * FROM incidente WHERE id=?", (iid,)).fetchone()
        if not r:
            return jsonify(error="no encontrado"), 404
        return jsonify(dict(r))

    TRANSICIONES = {
        "REPORTADO": {"EN_ATENCION", "ESCALADO"},
        "EN_ATENCION": {"ESCALADO", "RESUELTO"},
        "ESCALADO": {"EN_ATENCION", "RESUELTO"},
        "RESUELTO": {"CERRADO"},
        "CERRADO": set(),
    }

    @app.patch("/api/incidentes/<int:iid>/estado")
    @requiere_rol("SUPERVISOR")
    def cambiar_estado(iid):
        nuevo = request.get_json()["estado"]
        r = get_db().execute("SELECT * FROM incidente WHERE id=?", (iid,)).fetchone()
        if nuevo not in TRANSICIONES[r["estado"]]:
            return jsonify(error="transición no permitida"), 409
        get_db().execute("UPDATE incidente SET estado=? WHERE id=?", (nuevo, iid))
        get_db().commit()
        return jsonify(estado=nuevo)

    # ------------------------------------------------------------ RF-09
    @app.post("/api/turnos/cerrar")
    @requiere_rol("GUARDIA")
    def cerrar_turno():
        b = request.get_json()
        t = turno_activo(g.user["id"])
        if not t:
            return jsonify(error="sin turno activo"), 409
        entrante = get_db().execute(
            "SELECT * FROM usuario WHERE rut=? AND rol='GUARDIA'", (normalizar_rut(b["rut_entrante"]),)
        ).fetchone()
        if not entrante or not check_password_hash(entrante["pin_hash"], b["pin_entrante"]):
            return jsonify(error="PIN de recepción inválido"), 401
        db = get_db()
        resumen = {
            "turno_id": t["id"],
            "accesos": db.execute("SELECT COUNT(*) FROM registro_acceso WHERE turno_id=?", (t["id"],)).fetchone()[0],
            "rondas": db.execute("SELECT COUNT(*) FROM registro_ronda WHERE turno_id=?", (t["id"],)).fetchone()[0],
            "incidentes_abiertos": db.execute(
                "SELECT COUNT(*) FROM incidente WHERE turno_id=? AND estado NOT IN ('RESUELTO','CERRADO')",
                (t["id"],)).fetchone()[0],
            "saliente": g.user["id"], "entrante": entrante["id"], "cierre": ahora(),
        }
        previo = db.execute("SELECT hash FROM acta_relevo ORDER BY id DESC LIMIT 1").fetchone()
        hprev = previo["hash"] if previo else "GENESIS"
        contenido = json.dumps(resumen, sort_keys=True)
        h = hashlib.sha256((hprev + contenido).encode()).hexdigest()
        cur = db.execute(
            "INSERT INTO acta_relevo (turno_id, contenido, hash_previo, hash, creada) VALUES (?,?,?,?,?)",
            (t["id"], contenido, hprev, h, ahora()),
        )
        db.execute("UPDATE turno SET estado='CERRADO', fin=? WHERE id=?", (ahora(), t["id"]))
        db.commit()
        return jsonify(acta_id=cur.lastrowid, hash=h, resumen=resumen), 201

    @app.put("/api/actas/<int:aid>")
    @requiere_rol("GUARDIA", "SUPERVISOR", "ADMIN")
    def editar_acta(aid):
        get_db().execute("UPDATE acta_relevo SET contenido=? WHERE id=?", (json.dumps(request.get_json()), aid))
        get_db().commit()
        return jsonify(ok=True)

    @app.get("/api/actas/verificar")
    @requiere_rol("SUPERVISOR", "ADMIN")
    def verificar_cadena():
        hprev = "GENESIS"
        for a in get_db().execute("SELECT * FROM acta_relevo ORDER BY id"):
            if a["hash_previo"] != hprev or hashlib.sha256((hprev + a["contenido"]).encode()).hexdigest() != a["hash"]:
                return jsonify(integra=False, acta_corrupta=a["id"])
            hprev = a["hash"]
        return jsonify(integra=True)

    # ------------------------------------------------------------ RF-10
    @app.get("/api/reportes/cumplimiento")
    @requiere_rol("SUPERVISOR", "ADMIN")
    def cumplimiento():
        db = get_db()
        turno_id = int(request.args["turno_id"])
        planificados = db.execute(
            "SELECT COUNT(*) FROM punto_control p JOIN turno t ON t.instalacion_id=p.instalacion_id"
            " WHERE t.id=? AND p.activo=1", (turno_id,)).fetchone()[0]
        escaneados = db.execute(
            "SELECT COUNT(DISTINCT punto_id) FROM registro_ronda WHERE turno_id=?", (turno_id,)).fetchone()[0]
        pct = round(100 * escaneados / planificados, 1) if planificados else 0.0
        return jsonify(planificados=planificados, escaneados=escaneados, cumplimiento=pct)

    return app


def seed(app):
    """Datos de prueba: 2 instalaciones, guardias, supervisores y 4 puntos de control."""
    with app.app_context():
        dbmod.init_db()
        db = get_db()
        db.executemany("INSERT INTO instalacion (nombre) VALUES (?)",
                       [("Planta Industrial Quilicura",), ("Condominio Los Dominicos",)])
        usuarios = [
            ("111111111", "Pedro Soto", "GUARDIA", 1, "1234"),
            ("222222222", "Ana Pérez", "GUARDIA", 1, "5678"),
            ("333333333", "Luis Rojas", "SUPERVISOR", 1, "9999"),
            ("444444444", "Marta Díaz", "SUPERVISOR", 2, "8888"),
            ("555555555", "Admin TI", "ADMIN", None, "0000"),
            ("666666666", "Jorge Vera", "GUARDIA", 2, "4321"),
        ]
        db.executemany(
            "INSERT INTO usuario (rut, nombre, rol, instalacion_id, pin_hash) VALUES (?,?,?,?,?)",
            [(r, n, ro, i, generate_password_hash(p)) for r, n, ro, i, p in usuarios],
        )
        db.executemany("INSERT INTO punto_control (instalacion_id, codigo, nombre) VALUES (?,?,?)",
                       [(1, "QLC-P01", "Portón norte"), (1, "QLC-P02", "Bodega"),
                        (1, "QLC-P03", "Subterráneo"), (1, "QLC-P04", "Perímetro sur")])
        db.commit()
