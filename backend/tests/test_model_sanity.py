"""
Pruebas de cordura de los dos motores sobre URLs reales conocidas.

Existen porque el modelo anterior tenia 95,9% de accuracy en su test y aun asi
marcaba https://www.bancolombia.com como riesgo ALTO: el dataset tenia las
etiquetas cruzadas y ninguna prueba miraba una URL real. Si un reentrenamiento
o una recalibracion vuelve a romper esto, estas pruebas fallan.

No usan red: llaman a los motores en modo offline.
"""

import pytest

from app.core.security import normalize_url
from app.services.heuristic_predictor import heuristic_predictor
from app.services.predictor import predictor

LEGITIMAS = [
    "https://www.bancolombia.com",
    "https://www.davivienda.com",
    "https://www.nequi.com.co",
    "https://www.dian.gov.co",
    "https://www.registraduria.gov.co",
    "https://www.unal.edu.co",
    "https://www.eltiempo.com",
    "https://www.google.com",
    "https://www.google.com/search?q=clima+bogota",
    "https://github.com/scikit-learn/scikit-learn",
    "https://es.wikipedia.org/wiki/Phishing",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
]

# Ejemplos construidos con los patrones tipicos de phishing
MALICIOSAS = [
    "http://bancolombia-seguridad-verificar.xyz/login",
    "https://bancolombia.com.verificacion-cuenta.top/personas/ingresar",
    "https://secure-paypal-account-update.com/verify/login.php?id=83472",
    "http://185.220.101.47/bancolombia/login.php",
    "http://nequi-premios.tk/reclamar",
    "https://davivienda-actualizacion-datos.web.app",
    "https://netflix-pago-rechazado.firebaseapp.com/login",
    "https://appleid.apple.com.verify-account-locked.info/login",
    "https://dian-devolucion-impuestos.online/formulario",
    "https://microsoft-365-login.weebly.com",
]

UMBRAL_ALERTA = 30   # por encima: MEDIUM o HIGH


def score_ml(url: str) -> int:
    score, _, _, _ = predictor.predict(normalize_url(url), use_tranco=False, use_virustotal=False)
    return score


def score_heuristico(url: str) -> int:
    score, _, _, _ = heuristic_predictor.predict(
        normalize_url(url), use_tranco=False, use_virustotal=False, use_whois=False)
    return score


@pytest.fixture(scope="module", autouse=True)
def modelo_cargado():
    if not predictor.is_loaded():
        predictor.load_model()


def test_el_modelo_desplegado_pasa_la_verificacion_de_hash():
    """Si falla, el .pkl y AUTHORIZED_MODEL_HASH no corresponden y el backend
    estaria respondiendo sin modelo ML."""
    assert predictor.is_loaded()
    assert predictor.get_model_info()["verified"]


@pytest.mark.parametrize("url", LEGITIMAS)
def test_ml_no_alerta_en_sitios_legitimos(url):
    assert score_ml(url) <= UMBRAL_ALERTA


@pytest.mark.parametrize("url", MALICIOSAS)
def test_ml_alerta_en_phishing_tipico(url):
    assert score_ml(url) > UMBRAL_ALERTA


@pytest.mark.parametrize("url", LEGITIMAS)
def test_heuristico_no_alerta_en_sitios_legitimos(url):
    assert score_heuristico(url) <= UMBRAL_ALERTA


@pytest.mark.parametrize("url", MALICIOSAS)
def test_heuristico_alerta_en_phishing_tipico(url):
    assert score_heuristico(url) > UMBRAL_ALERTA


@pytest.mark.parametrize("sitio", ["www.google.com", "www.bancolombia.com", "www.unal.edu.co"])
def test_la_barra_final_no_cambia_el_veredicto(sitio):
    """El modelo anterior daba 0,87 a https://www.google.com y 0,01 a la misma
    URL con barra final."""
    assert score_ml(f"https://{sitio}") == score_ml(f"https://{sitio}/")
