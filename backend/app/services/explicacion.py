"""
Explicacion del modelo de aprendizaje automatico, en tres preguntas.

1. ¿Que mira el modelo?          -> NOMBRES: las 22 caracteristicas de la URL.
2. ¿Que pesa mas en general?     -> importancia_global(): cuanto empeora el
                                    modelo si una caracteristica se desordena.
3. ¿Por que dijo esto de ESTA URL? -> explicar(url): para cada caracteristica,
                                    la cambiamos por su valor tipico y medimos
                                    cuanto se mueve la probabilidad de phishing.

La idea de la pregunta 3 es una comparacion, no una formula: "si esta URL
tuviera la extension de una URL normal, ¿el modelo seguiria alarmado?". Si la
probabilidad baja 35 puntos al cambiar la extension, la extension aporto +35.
Asi cada aporte es una consulta real al modelo y se puede comprobar a mano.

Los valores tipicos (la mediana del entrenamiento) y la importancia global se
guardan en backend/models/explicacion.json al entrenar (scripts/train_model.py).
"""

import json
from pathlib import Path
from typing import Dict, List, Optional

import pandas as pd

from app.core.security import normalize_url
from app.services.feature_extractor import extract_features

ARCHIVO = Path(__file__).resolve().parents[2] / "models" / "explicacion.json"

# 1. QUE MIRA EL MODELO: nombre de cada caracteristica para una persona.
NOMBRES: Dict[str, str] = {
    "url_length": "Longitud de la dirección",
    "domain_length": "Longitud del dominio",
    "path_length": "Longitud de la ruta",
    "num_digits": "Cantidad de números",
    "num_hyphens": "Cantidad de guiones",
    "num_dots": "Cantidad de puntos",
    "num_subdomains": "Cantidad de subdominios",
    "entropy": "Desorden del texto (entropía)",
    "has_https": "Usa HTTPS",
    "has_port": "Indica un puerto",
    "has_at_symbol": "Contiene @",
    "contains_ip": "Usa una IP en vez de dominio",
    "has_punycode": "Letras disfrazadas (punycode)",
    "shortener_detected": "Acortador de enlaces",
    "paste_service_detected": "Servicio para pegar texto",
    "has_suspicious_words": "Palabras sospechosas",
    "tld_risk": "Extensión muy usada en fraudes",
    "excessive_subdomains": "Demasiados subdominios",
    "digit_ratio": "Proporción de números",
    "num_params": "Cantidad de parámetros",
    "special_chars": "Caracteres especiales",
    "brand_impersonation": "Imita una marca",
}

# Aportes menores que esto (en puntos de probabilidad) no se muestran: son ruido.
MINIMO_PUNTOS = 0.5


def _datos() -> dict:
    with open(ARCHIVO, encoding="utf-8") as f:
        return json.load(f)


def importancia_global(top: int = 8) -> List[dict]:
    """2. QUE PESA MAS EN GENERAL: caida de exactitud al desordenar cada caracteristica."""
    return [
        {"caracteristica": i["feature"], "nombre": NOMBRES.get(i["feature"], i["feature"]),
         "puntos": round(i["caida_accuracy"] * 100, 1)}
        for i in _datos()["importancia"][:top]
    ]


def explicar(url: str, modelo, nombres_columnas: List[str], top: int = 6) -> dict:
    """
    3. POR QUE DIJO ESTO DE ESTA URL.

    modelo:           pipeline de scikit-learn ya cargado (predictor.pipeline)
    nombres_columnas: orden de las columnas que espera (predictor.feature_names)
    """
    tipicos = _datos()["valores_tipicos"]
    caracteristicas = extract_features(normalize_url(url))
    fila = pd.DataFrame([caracteristicas])[nombres_columnas].astype(float)
    probabilidad = float(modelo.predict_proba(fila)[0, 1])

    aportes = []
    for col in nombres_columnas:
        if fila[col].iloc[0] == tipicos[col]:
            continue                                   # ya es tipica: no aporta nada
        cambiada = fila.copy()
        cambiada[col] = tipicos[col]                   # "¿y si fuera una URL normal en esto?"
        sin_ella = float(modelo.predict_proba(cambiada)[0, 1])
        puntos = (probabilidad - sin_ella) * 100       # lo que esta caracteristica empujo
        if abs(puntos) >= MINIMO_PUNTOS:
            aportes.append({
                "caracteristica": col,
                "nombre": NOMBRES.get(col, col),
                "valor": _limpio(fila[col].iloc[0]),
                "valor_tipico": _limpio(tipicos[col]),
                "puntos": round(puntos, 1),
                "sentido": "sube el riesgo" if puntos > 0 else "baja el riesgo",
            })
    aportes.sort(key=lambda a: -abs(a["puntos"]))
    aportes = aportes[:top]

    return {
        "url": url,
        "probabilidad_phishing": round(probabilidad * 100, 1),
        "aportes": aportes,
        "resumen": resumir(probabilidad, aportes),
    }


def resumir(probabilidad: float, aportes: List[dict]) -> str:
    """Una frase que se pueda leer en voz alta."""
    texto = f"El modelo estima {probabilidad * 100:.0f} % de probabilidad de phishing."
    suben = [a for a in aportes if a["puntos"] > 0][:2]
    bajan = [a for a in aportes if a["puntos"] < 0][:1]
    if suben:
        texto += " Lo que más sube el riesgo: " + ", ".join(
            f"{a['nombre'].lower()} (+{a['puntos']:.0f})" for a in suben) + "."
    if bajan:
        a = bajan[0]
        texto += f" Lo que más lo baja: {a['nombre'].lower()} ({a['puntos']:.0f})."
    if not aportes:
        texto += " Ninguna característica se aparta lo suficiente de una URL normal como para mover el riesgo."
    return texto


def _limpio(v: float) -> Optional[float]:
    v = float(v)
    return int(v) if v.is_integer() else round(v, 2)
