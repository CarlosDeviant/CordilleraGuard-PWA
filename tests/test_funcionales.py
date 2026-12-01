"""Pruebas funcionales (unitarias y de integración) trazadas a RF / HU del Informe 1."""
from api.validators import rut_valido, patente_valida


# ---------------- Unitarias ----------------
def test_cp01_rut_modulo11():
    """CP-01 (RF-03): validación de RUT con dígito verificador, incluido K."""
    assert rut_valido("11.111.111-1")
    assert rut_valido("12.345.678-5")
    assert rut_valido("10.000.013-K")
    assert not rut_valido("12.345.678-9")
    assert not rut_valido("abc")
    assert not rut_valido("")


def test_cp02_patente_formatos_chilenos():
    """CP-02 (RF-03): patentes formato antiguo (AB1234) y nuevo (BCDF12)."""
    assert patente_valida("AB1234")
    assert patente_valida("bcdf12")
    assert not patente_valida("12ABCD")


# ---------------- Integración ----------------
def test_cp03_login_y_roles(client, guardia):
    """CP-03 (RF-01): guardia autenticado no accede a funciones de supervisor."""
    r = client.get("/api/reportes/cumplimiento?turno_id=1", headers=guardia)
    assert r.status_code == 403


def test_cp04_turno_unico(client, guardia):
    """CP-04 (RF-02): no se permiten dos turnos activos para el mismo guardia."""
    assert client.post("/api/turnos", headers=guardia).status_code == 201
    assert client.post("/api/turnos", headers=guardia).status_code == 409


def test_cp05_control_acceso_hu03(client, guardia):
    """CP-05 (HU-03): ingreso de contratista aparece en 'Personas en Recinto' hasta su salida."""
    client.post("/api/turnos", headers=guardia)
    r = client.post("/api/accesos", headers=guardia, json={
        "rut": "12.345.678-5", "nombre": "Contratista Uno", "patente": "BCDF12",
        "motivo": "Mantención", "destino": "Bodega"})
    assert r.status_code == 201
    aid = r.get_json()["id"]
    dentro = client.get("/api/accesos/en-recinto", headers=guardia).get_json()
    assert any(p["id"] == aid for p in dentro)
    client.post(f"/api/accesos/{aid}/salida", headers=guardia)
    dentro = client.get("/api/accesos/en-recinto", headers=guardia).get_json()
    assert all(p["id"] != aid for p in dentro)


def test_cp06_rut_invalido_rechazado(client, guardia):
    """CP-06 (HU-03): RUT con DV incorrecto se rechaza con 422."""
    client.post("/api/turnos", headers=guardia)
    r = client.post("/api/accesos", headers=guardia, json={"rut": "12.345.678-9", "nombre": "X"})
    assert r.status_code == 422


def test_cp07_ronda_offline_sincroniza(client, guardia):
    """CP-07 (HU-01, RNF-01): escaneos guardados offline se sincronizan al recuperar señal."""
    client.post("/api/turnos", headers=guardia)
    lote = {"escaneos": [
        {"uuid": "a1", "codigo": "QLC-P01", "ts": "2026-11-30T03:00:00Z", "lat": -33.36, "lon": -70.73},
        {"uuid": "a2", "codigo": "QLC-P03", "ts": "2026-11-30T03:10:00Z", "lat": -33.36, "lon": -70.73},
    ]}
    r = client.post("/api/rondas/sync", headers=guardia, json=lote)
    assert r.get_json()["guardados"] == 2


def test_cp08_sync_idempotente(client, guardia, supervisor):
    """CP-08 (RNF-01): reenviar el mismo lote (reintento del Service Worker) no duplica registros."""
    client.post("/api/turnos", headers=guardia)
    lote = {"escaneos": [{"uuid": "b1", "codigo": "QLC-P02", "ts": "2026-11-30T03:00:00Z"}]}
    client.post("/api/rondas/sync", headers=guardia, json=lote)
    r = client.post("/api/rondas/sync", headers=guardia, json=lote)
    assert r.get_json()["guardados"] == 0


def test_cp09_alerta_severidad_alta(client, guardia):
    """CP-09 (RF-07): incidentes ALTA y CRITICA notifican al supervisor."""
    client.post("/api/turnos", headers=guardia)
    r = client.post("/api/incidentes", headers=guardia,
                    json={"severidad": "ALTA", "descripcion": "Portón forzado"})
    assert r.status_code == 201
    import sqlite3
    from flask import current_app  # noqa
    db = sqlite3.connect(client.application.config["DATABASE"])
    n = db.execute("SELECT COUNT(*) FROM notificacion WHERE incidente_id=?", (r.get_json()["id"],)).fetchone()[0]
    assert n >= 1


def test_cp10_maquina_estados_incidente(client, guardia, supervisor):
    """CP-10 (RF-08): solo transiciones válidas; CERRADO es estado final."""
    client.post("/api/turnos", headers=guardia)
    iid = client.post("/api/incidentes", headers=guardia,
                      json={"severidad": "MEDIA", "descripcion": "Luz quemada"}).get_json()["id"]
    url = f"/api/incidentes/{iid}/estado"
    assert client.patch(url, headers=supervisor, json={"estado": "CERRADO"}).status_code == 409
    for e in ("EN_ATENCION", "RESUELTO", "CERRADO"):
        assert client.patch(url, headers=supervisor, json={"estado": e}).status_code == 200
    assert client.patch(url, headers=supervisor, json={"estado": "EN_ATENCION"}).status_code == 409


def test_cp11_acta_relevo_hu04(client, guardia):
    """CP-11 (HU-04): acta con resumen y hash SHA-256 encadenado; PIN incorrecto se rechaza."""
    client.post("/api/turnos", headers=guardia)
    client.post("/api/incidentes", headers=guardia, json={"severidad": "BAJA", "descripcion": "Ruido"})
    bad = client.post("/api/turnos/cerrar", headers=guardia,
                      json={"rut_entrante": "22.222.222-2", "pin_entrante": "0000"})
    assert bad.status_code == 401
    ok = client.post("/api/turnos/cerrar", headers=guardia,
                     json={"rut_entrante": "22.222.222-2", "pin_entrante": "5678"})
    assert ok.status_code == 201
    body = ok.get_json()
    assert body["resumen"]["incidentes_abiertos"] == 1 and len(body["hash"]) == 64


def test_cp12_cumplimiento_rondas_hu05(client, guardia, supervisor):
    """CP-12 (HU-05): % de puntos escaneados versus planificados."""
    tid = client.post("/api/turnos", headers=guardia).get_json()["turno_id"]
    client.post("/api/rondas/sync", headers=guardia, json={"escaneos": [
        {"uuid": "c1", "codigo": "QLC-P01", "ts": "t"}, {"uuid": "c2", "codigo": "QLC-P02", "ts": "t"},
        {"uuid": "c3", "codigo": "QLC-P04", "ts": "t"}]})
    r = client.get(f"/api/reportes/cumplimiento?turno_id={tid}", headers=supervisor).get_json()
    assert r == {"planificados": 4, "escaneados": 3, "cumplimiento": 75.0}
