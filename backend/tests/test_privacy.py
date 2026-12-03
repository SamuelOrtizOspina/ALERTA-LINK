"""
Privacidad: la politica dice "URL analizada: no se guarda por defecto".

- Sin STORE_ANALYSES, el endpoint /analyze no escribe nada en la base.
- Con STORE_ANALYSES, se guarda solo el origen (esquema + dominio) y el SHA-256
  de la URL; nunca la ruta ni los parametros, que pueden traer datos personales.
"""

import hashlib

import pytest

from app.core.config import settings
from app.db.dependencies import get_db_optional
from app.main import app
from app.models.analysis_result import AnalysisResult

URL_PRIVADA = "https://banco-ejemplo.top/ingresar?documento=1020304050&token=abc123#perfil"


class SesionFalsa:
    """Sesion que solo registra lo que se intento guardar."""

    def __init__(self):
        self.guardados = []

    def add(self, obj):
        self.guardados.append(obj)

    def flush(self):
        pass

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.fixture
def sesion():
    s = SesionFalsa()
    app.dependency_overrides[get_db_optional] = lambda: s
    yield s
    app.dependency_overrides.pop(get_db_optional, None)


def _analizar(client):
    r = client.post("/analyze", json={"url": URL_PRIVADA, "mode": "offline"})
    assert r.status_code == 200, r.text
    return r.json()


def test_por_defecto_no_se_guarda_ningun_analisis(client, sesion, monkeypatch):
    monkeypatch.setattr(settings, "STORE_ANALYSES", False)
    datos = _analizar(client)
    assert sesion.guardados == []
    assert datos["apis_consulted"]["database"] is False


def test_con_guardado_activo_solo_queda_el_origen(client, sesion, monkeypatch):
    monkeypatch.setattr(settings, "STORE_ANALYSES", True)
    _analizar(client)
    assert len(sesion.guardados) == 1
    registro = sesion.guardados[0]
    assert registro.url_normalized == "https://banco-ejemplo.top"
    for dato in ("ingresar", "1020304050", "abc123", "perfil"):
        assert dato not in registro.url_normalized


def test_la_huella_es_de_la_url_completa_y_no_se_puede_leer():
    r = AnalysisResult.create(url=URL_PRIVADA, score=90, risk_level="HIGH")
    esperado = hashlib.sha256(AnalysisResult.normalize_url(URL_PRIVADA).encode("utf-8")).hexdigest()
    assert r.url_hash == esperado
    assert "1020304050" not in r.url_hash


def test_el_rastreo_tampoco_guarda_rutas():
    crawl = {
        "enabled": True,
        "status": "OK",
        "final_url": "https://otro-sitio.xyz/login?usuario=ana@correo.com",
        "redirect_chain": ["http://acortador.co/abc?ref=1", "https://otro-sitio.xyz/login?usuario=ana@correo.com"],
    }
    r = AnalysisResult.create(url=URL_PRIVADA, score=90, risk_level="HIGH", crawl=crawl)
    assert r.crawl_final_url == "https://otro-sitio.xyz"
    assert r.crawl_redirect_chain == ["http://acortador.co", "https://otro-sitio.xyz"]


@pytest.mark.parametrize("url,origen", [
    ("https://WWW.Ejemplo.com/a/b?c=1", "https://www.ejemplo.com"),
    ("http://ejemplo.com:8080/ruta", "http://ejemplo.com:8080"),
    ("https://ejemplo.com", "https://ejemplo.com"),
    ("", ""),
    (None, None),
])
def test_solo_origen(url, origen):
    assert AnalysisResult.solo_origen(url) == origen
