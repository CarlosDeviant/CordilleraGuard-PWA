"""Validaciones de dominio."""
import re

RUT_RE = re.compile(r"^(\d{1,2}\.?\d{3}\.?\d{3})-?([\dkK])$")
PATENTE_RE = re.compile(r"^([A-Z]{2}\d{4}|[B-DF-HJ-LP-TV-Z]{4}\d{2})$")
SEVERIDADES = ("BAJA", "MEDIA", "ALTA", "CRITICA")


def normalizar_rut(rut: str) -> str:
    return rut.replace(".", "").replace("-", "").upper()


def rut_valido(rut: str) -> bool:
    """Valida formato y dígito verificador (módulo 11)."""
    if not rut or not RUT_RE.match(rut.strip()):
        return False
    limpio = normalizar_rut(rut.strip())
    cuerpo, dv = limpio[:-1], limpio[-1]
    suma, mult = 0, 2
    for d in reversed(cuerpo):
        suma += int(d) * mult
        mult = 2 if mult == 7 else mult + 1
    resto = 11 - (suma % 11)
    esperado = "0" if resto == 11 else "K" if resto == 10 else str(resto)
    return dv == esperado


def patente_valida(patente: str) -> bool:
    return bool(PATENTE_RE.match((patente or "").upper()))
