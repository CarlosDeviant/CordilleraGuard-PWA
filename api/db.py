"""Capa de persistencia del prototipo CordilleraGuard.

En producción se usa PostgreSQL 16 (PaaS gestionado); en el prototipo se usa
SQLite con el mismo esquema relacional para ejecutar las pruebas localmente.
"""
import sqlite3
from flask import g, current_app

SCHEMA = """
CREATE TABLE IF NOT EXISTS usuario (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rut TEXT UNIQUE NOT NULL,
    nombre TEXT NOT NULL,
    rol TEXT NOT NULL CHECK (rol IN ('GUARDIA','SUPERVISOR','ADMIN')),
    instalacion_id INTEGER,
    pin_hash TEXT NOT NULL,
    intentos_fallidos INTEGER DEFAULT 0,
    bloqueado_hasta REAL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS instalacion (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS turno (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guardia_id INTEGER NOT NULL REFERENCES usuario(id),
    instalacion_id INTEGER NOT NULL REFERENCES instalacion(id),
    inicio TEXT NOT NULL,
    fin TEXT,
    estado TEXT NOT NULL DEFAULT 'ACTIVO'
);
CREATE TABLE IF NOT EXISTS registro_acceso (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    turno_id INTEGER NOT NULL REFERENCES turno(id),
    instalacion_id INTEGER NOT NULL,
    rut TEXT NOT NULL,
    nombre TEXT NOT NULL,
    patente TEXT,
    motivo TEXT,
    destino TEXT,
    ingreso TEXT NOT NULL,
    salida TEXT
);
CREATE TABLE IF NOT EXISTS punto_control (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    instalacion_id INTEGER NOT NULL,
    codigo TEXT UNIQUE NOT NULL,
    nombre TEXT NOT NULL,
    activo INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS registro_ronda (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid_cliente TEXT UNIQUE,
    turno_id INTEGER NOT NULL,
    punto_id INTEGER NOT NULL,
    marca_tiempo TEXT NOT NULL,
    lat REAL, lon REAL,
    metodo TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidente (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    turno_id INTEGER NOT NULL,
    instalacion_id INTEGER NOT NULL,
    severidad TEXT NOT NULL,
    descripcion TEXT NOT NULL,
    estado TEXT NOT NULL DEFAULT 'REPORTADO',
    creado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notificacion (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    destinatario_id INTEGER NOT NULL,
    incidente_id INTEGER NOT NULL,
    enviada TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS acta_relevo (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    turno_id INTEGER UNIQUE NOT NULL,
    contenido TEXT NOT NULL,
    hash_previo TEXT,
    hash TEXT NOT NULL,
    creada TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auditoria (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    usuario TEXT,
    evento TEXT NOT NULL,
    detalle TEXT
);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def close_db(_e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    get_db().executescript(SCHEMA)
    get_db().commit()
