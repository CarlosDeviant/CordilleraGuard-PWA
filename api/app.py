"""CordilleraGuard PWA - API REST (prototipo v1.0, Sprint 5)."""
import hashlib
import json
import logging
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import Flask, jsonify, request, g
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from . import db as dbmod
from .db import get_db
from .validators import rut_valido, normalizar_rut, patente_valida, SEVERIDADES


def ahora():
    return datetime.now(timezone.utc).isoformat()


MAX_INTENTOS = 5            # ISO 27002 5.17 / ASVS V2.2: limitación de intentos
BLOQUEO_SEG = 15 * 60
TOKEN_TTL = timedelta(hours=8)  # duración de un turno
MAX_DESCRIPCION = 2000
MAX_LOTE_SYNC = 500
log = logging.getLogger("cordilleraguard.seguridad")


def create_app(config=None):
    app = Flask(__name__, static_folder="../pwa", static_url_path="/")
    # Corrección H-05: el secreto se obtiene del entorno (gestor de secretos en la nube)
    # y nunca se usa un valor por defecto embebido en el código.
    app.config.update(DATABASE=":memory:",
                      SECRET_KEY=os.environ.get("CG_SECRET_KEY") or secrets.token_hex(32),
                      MAX_CONTENT_LENGTH=2 * 1024 * 1024)
    if config:
        app.config.update(config)
    if len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("CG_SECRET_KEY debe tener al menos 32 caracteres")
    app.teardown_appcontext(dbmod.close_db)

    # ------------------------------------------------------------ utilidades
    def emitir_token(u):
        now = datetime.now(timezone.utc)
        payload = {"sub": str(u["id"]), "rol": u["rol"], "inst": u["instalacion_id"],
                   "iat": now, "exp": now + TOKEN_TTL}
        return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")

    def requiere_rol(*roles):
        def deco(fn):
            @wraps(fn)
            def wrapper(*a, **kw):
                auth = request.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    return jsonify(error="no autenticado"), 401
                try:
                    data = jwt.decode(auth[7:], app.config["SECRET_KEY"], algorithms=["HS256"],
                                      options={"require": ["exp", "sub"]})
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

    def auditar(evento, detalle="", usuario=None):
        get_db().execute("INSERT INTO auditoria (ts, usuario, evento, detalle) VALUES (?,?,?,?)",
                         (ahora(), usuario, evento, detalle))
        get_db().commit()
        log.warning("%s usuario=%s %s", evento, usuario, detalle)

    def cuerpo_json():
        b = request.get_json(silent=True)
        if not isinstance(b, dict):
            raise ValueError("cuerpo JSON inválido")
        return b

    # ------------------------------------------------------------ errores (corrección H-08)
    @app.errorhandler(ValueError)
    @app.errorhandler(KeyError)
    def error_validacion(e):
        return jsonify(error="solicitud inválida"), 400

    @app.errorhandler(HTTPException)
    def error_http(e):
        return jsonify(error=e.name), e.code

    @app.errorhandler(Exception)
    def error_generico(e):
        ref = secrets.token_hex(4)
        app.logger.exception("error interno ref=%s", ref)   # detalle solo en el log del servidor
        return jsonify(error="error interno", referencia=ref), 500

    # ------------------------------------------------------------ cabeceras (corrección H-09)
    @app.after_request
    def cabeceras_seguridad(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Permissions-Policy"] = "geolocation=(self), camera=(self)"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------------ RF-01
    @app.post("/api/auth/login")
    def login():
        body = cuerpo_json()
        rut = normalizar_rut(str(body.get("rut", "")))
        db = get_db()
        u = db.execute("SELECT * FROM usuario WHERE rut=?", (rut,)).fetchone()
        # Corrección H-03: bloqueo temporal tras MAX_INTENTOS fallidos
        if u and u["bloqueado_hasta"] > time.time():
            auditar("LOGIN_BLOQUEADO", f"rut={rut}", u["id"])
            return jsonify(error="cuenta bloqueada temporalmente"), 429
        if not u or not check_password_hash(u["pin_hash"], str(body.get("pin", ""))):
            if u:
                intentos = u["intentos_fallidos"] + 1
                hasta = time.time() + BLOQUEO_SEG if intentos >= MAX_INTENTOS else 0
                db.execute("UPDATE usuario SET intentos_fallidos=?, bloqueado_hasta=? WHERE id=?",
                           (0 if hasta else intentos, hasta, u["id"]))
                db.commit()
            auditar("LOGIN_FALLIDO", f"rut={rut} ip={request.remote_addr}")   # corrección H-10
            return jsonify(error="credenciales inválidas"), 401
        db.execute("UPDATE usuario SET intentos_fallidos=0 WHERE id=?", (u["id"],))
        auditar("LOGIN_OK", "", u["id"])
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
        b = cuerpo_json()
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
        get_db().execute("UPDATE registro_acceso SET salida=? WHERE id=? AND instalacion_id=? AND salida IS NULL",
                         (ahora(), aid, g.user["inst"]))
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
        # Corrección H-02: consulta parametrizada (el motor trata el texto como dato, no como SQL)
        q = request.args.get("nombre", "")[:80]
        rows = get_db().execute(
            "SELECT id, rut, nombre, ingreso FROM registro_acceso"
            " WHERE instalacion_id=? AND nombre LIKE ?", (g.user["inst"], f"%{q}%")).fetchall()
        return jsonify([dict(r) for r in rows])

    # ------------------------------------------------------------ RF-04 (incluye sync offline RNF-01)
    @app.post("/api/rondas/sync")
    @requiere_rol("GUARDIA")
    def sync_rondas():
        t = turno_activo(g.user["id"])
        if not t:
            return jsonify(error="sin turno activo"), 409
        escaneos = cuerpo_json().get("escaneos", [])
        if not isinstance(escaneos, list) or len(escaneos) > MAX_LOTE_SYNC:
            return jsonify(error="lote inválido"), 422
        guardados = 0
        for esc in escaneos:
            p = get_db().execute(
                "SELECT id FROM punto_control WHERE codigo=? AND instalacion_id=? AND activo=1",
                (esc["codigo"], t["instalacion_id"]),
            ).fetchone()
            if not p:
                continue
            # Corrección H-01: idempotencia por UUID generado en el dispositivo
            cur = get_db().execute(
                "INSERT OR IGNORE INTO registro_ronda (uuid_cliente, turno_id, punto_id, marca_tiempo, lat, lon, metodo)"
                " VALUES (?,?,?,?,?,?,?)",
                (str(esc["uuid"]), t["id"], p["id"], esc["ts"], esc.get("lat"), esc.get("lon"),
                 esc.get("metodo", "QR")),
            )
            guardados += cur.rowcount
        get_db().commit()
        return jsonify(guardados=guardados)

    # ------------------------------------------------------------ RF-06 / RF-07
    @app.post("/api/incidentes")
    @requiere_rol("GUARDIA")
    def reportar_incidente():
        b = cuerpo_json()
        t = turno_activo(g.user["id"])
        if not t:
            return jsonify(error="sin turno activo"), 409
        desc = str(b.get("descripcion", "")).strip()
        if not desc or len(desc) > MAX_DESCRIPCION:          # corrección H-11
            return jsonify(error="descripción vacía o excede 2000 caracteres"), 422
        sev = (b.get("severidad") or "").upper()
        if sev not in SEVERIDADES:
            return jsonify(error="severidad inválida"), 422
        cur = get_db().execute(
            "INSERT INTO incidente (turno_id, instalacion_id, severidad, descripcion, creado) VALUES (?,?,?,?,?)",
            (t["id"], t["instalacion_id"], sev, desc, ahora()),
        )
        iid = cur.lastrowid
        if sev in ("ALTA", "CRITICA"):      # corrección H-12 (RF-07)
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
        # Corrección H-04: autorización a nivel de objeto (el recurso debe pertenecer a la instalación)
        if not r or (g.user["rol"] != "ADMIN" and r["instalacion_id"] != g.user["inst"]):
            auditar("ACCESO_DENEGADO", f"incidente={iid}", g.user["id"]) if r else None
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
        nuevo = cuerpo_json().get("estado")
        r = get_db().execute("SELECT * FROM incidente WHERE id=?", (iid,)).fetchone()
        if not r or r["instalacion_id"] != g.user["inst"]:
            return jsonify(error="no encontrado"), 404
        if nuevo not in TRANSICIONES[r["estado"]]:
            return jsonify(error="transición no permitida"), 409
        get_db().execute("UPDATE incidente SET estado=? WHERE id=?", (nuevo, iid))
        auditar("INCIDENTE_ESTADO", f"incidente={iid} {r['estado']}->{nuevo}", g.user["id"])
        return jsonify(estado=nuevo)

    # ------------------------------------------------------------ RF-09
    @app.post("/api/turnos/cerrar")
    @requiere_rol("GUARDIA")
    def cerrar_turno():
        b = cuerpo_json()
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

    # Corrección H-07: se elimina el endpoint PUT /api/actas/<id>. Las actas son de solo adición
    # (append-only); en PostgreSQL además se revoca UPDATE/DELETE sobre acta_relevo al rol de la API.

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
        t = db.execute("SELECT instalacion_id FROM turno WHERE id=?", (turno_id,)).fetchone()
        if not t or (g.user["rol"] != "ADMIN" and t["instalacion_id"] != g.user["inst"]):
            return jsonify(error="no encontrado"), 404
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
