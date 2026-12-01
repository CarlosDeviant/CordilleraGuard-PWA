"""Pruebas de seguridad basadas en OWASP Top 10:2025 y OWASP ASVS."""
import time
import jwt


def test_sec01_idor_incidente_otra_instalacion(client, guardia, supervisor_otra):
    """SEC-01 (A01 Pérdida de Control de Acceso): un supervisor de otra instalación
    no debe leer incidentes ajenos (IDOR/BOLA)."""
    client.post("/api/turnos", headers=guardia)
    iid = client.post("/api/incidentes", headers=guardia,
                      json={"severidad": "ALTA", "descripcion": "Robo de cables"}).get_json()["id"]
    r = client.get(f"/api/incidentes/{iid}", headers=supervisor_otra)
    assert r.status_code in (403, 404)


def test_sec02_inyeccion_sql_busqueda(client, guardia, guardia_otra):
    """SEC-02 (A05 Inyección): el parámetro de búsqueda no debe alterar la consulta SQL."""
    client.post("/api/turnos", headers=guardia_otra)
    client.post("/api/accesos", headers=guardia_otra,
                json={"rut": "12.345.678-5", "nombre": "Visita Condominio"})
    payload = "%' OR 1=1 --"
    r = client.get("/api/accesos/buscar", headers=guardia, query_string={"nombre": payload})
    assert r.status_code == 200
    assert r.get_json() == []          # no debe filtrar datos de la otra instalación


def test_sec03_fuerza_bruta_pin(client):
    """SEC-03 (A07 Fallas de Autenticación): bloqueo tras 5 intentos fallidos."""
    for _ in range(5):
        client.post("/api/auth/login", json={"rut": "11.111.111-1", "pin": "0000"})
    r = client.post("/api/auth/login", json={"rut": "11.111.111-1", "pin": "1234"})
    assert r.status_code == 429


def test_sec04_token_con_expiracion(client):
    """SEC-04 (A07): el JWT emitido debe incluir 'exp' (sesión acotada)."""
    tok = client.post("/api/auth/login", json={"rut": "11.111.111-1", "pin": "1234"}).get_json()["token"]
    claims = jwt.decode(tok, options={"verify_signature": False})
    assert "exp" in claims and claims["exp"] - time.time() <= 8 * 3600 + 60


def test_sec05_secreto_por_defecto(client, app):
    """SEC-05 (A04 Fallas Criptográficas / A02): no aceptar tokens firmados con secretos triviales."""
    forjado = jwt.encode({"sub": "5", "rol": "ADMIN", "inst": None}, "cordillera123", algorithm="HS256")
    r = client.get("/api/actas/verificar", headers={"Authorization": "Bearer " + forjado})
    assert r.status_code == 401


def test_sec06_alg_none(client):
    """SEC-06 (A07/A04): token sin firma (alg=none) debe rechazarse."""
    tok = jwt.encode({"sub": "5", "rol": "ADMIN", "inst": None}, None, algorithm="none")
    r = client.get("/api/actas/verificar", headers={"Authorization": "Bearer " + tok})
    assert r.status_code == 401


def test_sec07_acta_inmutable(client, guardia, supervisor):
    """SEC-07 (A08 Integridad de Datos, RNF-03): el acta no puede modificarse."""
    client.post("/api/turnos", headers=guardia)
    aid = client.post("/api/turnos/cerrar", headers=guardia,
                      json={"rut_entrante": "22.222.222-2", "pin_entrante": "5678"}).get_json()["acta_id"]
    r = client.put(f"/api/actas/{aid}", headers=supervisor, json={"incidentes_abiertos": 0})
    assert r.status_code in (403, 404, 405)
    assert client.get("/api/actas/verificar", headers=supervisor).get_json()["integra"] is True


def test_sec08_sin_traza_en_errores(client, guardia):
    """SEC-08 (A10 Manejo de Condiciones Excepcionales / A02): un error no expone stack trace."""
    r = client.post("/api/incidentes", headers=guardia, data="no-json", content_type="application/json")
    body = r.get_json() or {}
    assert r.status_code in (400, 409, 422)
    assert "trace" not in body and "Traceback" not in r.get_data(as_text=True)


def test_sec09_cabeceras_seguridad(client):
    """SEC-09 (A02 Configuración de Seguridad Incorrecta): cabeceras HTTP defensivas."""
    r = client.post("/api/auth/login", json={"rut": "11.111.111-1", "pin": "1234"})
    for h in ("Content-Security-Policy", "X-Content-Type-Options", "Strict-Transport-Security",
              "X-Frame-Options", "Referrer-Policy"):
        assert h in r.headers, h


def test_sec10_auditoria_login_fallido(client, app):
    """SEC-10 (A09 Fallas de Registro y Alerta): los intentos fallidos quedan auditados."""
    client.post("/api/auth/login", json={"rut": "11.111.111-1", "pin": "9999"})
    import sqlite3
    db = sqlite3.connect(app.config["DATABASE"])
    n = db.execute("SELECT COUNT(*) FROM auditoria WHERE evento='LOGIN_FALLIDO'").fetchone()[0]
    assert n == 1


def test_sec11_validacion_entrada_masiva(client, guardia):
    """SEC-11 (A06 Diseño Inseguro): descripción excesiva o lote de sync gigante se rechaza."""
    client.post("/api/turnos", headers=guardia)
    r = client.post("/api/incidentes", headers=guardia,
                    json={"severidad": "BAJA", "descripcion": "A" * 20000})
    assert r.status_code == 422


# ---------------- Pruebas de regresión agregadas en v1.1 ----------------
def test_sec12_token_expirado(client, app):
    """SEC-12 (A07): un token con 'exp' vencido se rechaza."""
    from datetime import datetime, timedelta, timezone
    vencido = jwt.encode({"sub": "3", "rol": "SUPERVISOR", "inst": 1,
                          "exp": datetime.now(timezone.utc) - timedelta(minutes=1)},
                         app.config["SECRET_KEY"], algorithm="HS256")
    r = client.get("/api/actas/verificar", headers={"Authorization": "Bearer " + vencido})
    assert r.status_code == 401


def test_sec13_idor_reporte_cumplimiento(client, guardia, supervisor_otra):
    """SEC-13 (A01): un supervisor no obtiene reportes de turnos de otra instalación."""
    tid = client.post("/api/turnos", headers=guardia).get_json()["turno_id"]
    r = client.get(f"/api/reportes/cumplimiento?turno_id={tid}", headers=supervisor_otra)
    assert r.status_code == 404
