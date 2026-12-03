"""
La explicacion debe ser verificable: cada aporte es lo que cambia la
probabilidad del modelo al poner esa caracteristica en su valor tipico.
"""

import pandas as pd
import pytest

from app.core.security import normalize_url
from app.services import explicacion
from app.services.feature_extractor import extract_features
from app.services.predictor import predictor

PHISHING = "https://mi-banco-verificar.online"
LEGITIMA = "https://github.com"


@pytest.fixture(scope="module")
def modelo():
    assert predictor.is_loaded() or predictor.load_model()
    return predictor.pipeline, predictor.feature_names


def test_todas_las_caracteristicas_tienen_nombre(modelo):
    _, columnas = modelo
    assert set(columnas) <= set(explicacion.NOMBRES)


def test_phishing_la_extension_y_los_guiones_suben_el_riesgo(modelo):
    r = explicacion.explicar(PHISHING, *modelo)
    assert r["probabilidad_phishing"] > 50
    principales = [a["caracteristica"] for a in r["aportes"][:2]]
    assert "tld_risk" in principales and "num_hyphens" in principales
    assert all(a["puntos"] > 0 for a in r["aportes"][:2])
    assert r["resumen"].startswith("El modelo estima")


def test_cada_aporte_se_puede_comprobar_a_mano(modelo):
    pipe, columnas = modelo
    r = explicacion.explicar(PHISHING, pipe, columnas)
    fila = pd.DataFrame([extract_features(normalize_url(PHISHING))])[columnas].astype(float)
    p = pipe.predict_proba(fila)[0, 1]
    tipicos = explicacion._datos()["valores_tipicos"]
    for a in r["aportes"]:
        cambiada = fila.copy()
        cambiada[a["caracteristica"]] = tipicos[a["caracteristica"]]
        esperado = (p - pipe.predict_proba(cambiada)[0, 1]) * 100
        assert a["puntos"] == pytest.approx(esperado, abs=0.06)


def test_url_legitima_baja_probabilidad(modelo):
    r = explicacion.explicar(LEGITIMA, *modelo)
    assert r["probabilidad_phishing"] < 30


def test_importancia_global_ordenada():
    imp = explicacion.importancia_global()
    assert len(imp) == 8
    assert [i["puntos"] for i in imp] == sorted([i["puntos"] for i in imp], reverse=True)


def test_ruta_explain(client):
    r = client.post("/explain", json={"url": PHISHING})
    assert r.status_code == 200, r.text
    datos = r.json()
    assert {"probabilidad_phishing", "aportes", "resumen", "importancia_global"} <= set(datos)
    assert datos["aportes"][0]["sentido"] in ("sube el riesgo", "baja el riesgo")


def test_ruta_explain_rechaza_url_invalida(client):
    assert client.post("/explain", json={"url": "no es una url"}).status_code in (400, 422)
