#!/usr/bin/env python3
"""
explicar_url.py - Ver por que el modelo dijo lo que dijo de una URL.

Uso:
    python scripts/explicar_url.py https://mi-banco-verificar.online
    python scripts/explicar_url.py URL1 URL2 ...

Imprime la explicacion en texto y guarda una imagen por URL en
reports/explicabilidad/ con cuatro paneles:

  A. Por que esta URL      cuanto sube o baja el riesgo cada caracteristica
  B. Arbol por arbol       el modelo son 100 arboles pequenos que se suman;
                           se ve como la probabilidad se va formando
  C. El primer arbol       sus preguntas, en unidades reales, y el camino
                           que siguio esta URL
  D. Que pesa mas          importancia global de cada caracteristica

Como funciona el modelo (potenciacion de gradiente), en una frase: empieza
con una opinion neutra y cada uno de los 100 arboles corrige un poco esa
opinion segun las respuestas de la URL a sus preguntas ("¿la ruta mide mas de
12 caracteres?"). La suma final se convierte en probabilidad.
"""

import re
import sys
import textwrap
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "backend"))

from app.core.security import normalize_url  # noqa: E402
from app.services import explicacion  # noqa: E402
from app.services.feature_extractor import extract_features  # noqa: E402
from app.services.predictor import predictor  # noqa: E402

SALIDA = RAIZ / "reports" / "explicabilidad"
ROJO, VERDE, TINTA, GRIS = "#C8102E", "#1B7F4B", "#1A1A1A", "#8A8A8A"


def probabilidad_arbol_por_arbol(fila_escalada, gb):
    """Probabilidad despues de sumar 1, 2, ..., 100 arboles."""
    return np.array([p[0, 1] for p in gb.staged_predict_proba(fila_escalada)])


def camino_en_arbol(arbol, x_escalada, escalador, columnas, profundidad=3):
    """Las preguntas que el primer arbol le hace a esta URL, en unidades reales."""
    t = arbol.tree_
    nodo, pasos = 0, []
    while t.children_left[nodo] != -1 and len(pasos) < profundidad:
        j = t.feature[nodo]
        umbral = t.threshold[nodo] * escalador.scale_[j] + escalador.mean_[j]   # deshacer la escala
        valor = x_escalada[j] * escalador.scale_[j] + escalador.mean_[j]
        va_izq = x_escalada[j] <= t.threshold[nodo]
        pasos.append((columnas[j], umbral, valor, va_izq))
        nodo = t.children_left[nodo] if va_izq else t.children_right[nodo]
    return pasos


def dibujar(url, r, prob_arboles, pasos, imp, destino):
    fig = plt.figure(figsize=(13, 8.5), facecolor="white")
    fig.suptitle(url + "\n" + "\n".join(textwrap.wrap(r["resumen"], 150)), fontsize=11, x=0.02, ha="left", y=0.985)
    rejilla = fig.add_gridspec(2, 2, hspace=0.45, wspace=0.35, top=0.86, bottom=0.07, left=0.2, right=0.97)

    # A. aportes
    ax = fig.add_subplot(rejilla[0, 0])
    aportes = list(reversed(r["aportes"]))
    if aportes:
        ax.barh([a["nombre"] for a in aportes], [a["puntos"] for a in aportes],
                color=[ROJO if a["puntos"] > 0 else VERDE for a in aportes])
        for i, a in enumerate(aportes):   # la cifra siempre a la derecha del cero, sin pisar los nombres
            ax.text(max(a["puntos"], 0) + 0.4, i, f"{a['puntos']:+.1f}", va="center", ha="left", fontsize=9)
    else:
        ax.text(0.5, 0.5, "Nada se aparta de una URL normal\nlo suficiente para mover el riesgo.",
                ha="center", va="center", transform=ax.transAxes, fontsize=9, color=GRIS)
    ax.axvline(0, color=TINTA, lw=0.8)
    ax.set_title("A. Por qué esta URL (puntos de probabilidad)", loc="left", fontsize=10)
    ax.set_xlabel("rojo: sube el riesgo · verde: lo baja", fontsize=8, color=GRIS)
    ax.tick_params(labelsize=8)

    # B. arbol por arbol
    ax = fig.add_subplot(rejilla[0, 1])
    ax.plot(range(1, len(prob_arboles) + 1), prob_arboles * 100, color=TINTA)
    ax.axhline(50, color=GRIS, ls="--", lw=0.8)
    ax.text(len(prob_arboles), 51, "umbral 50 %", ha="right", fontsize=8, color=GRIS)
    ax.set_ylim(0, 100)
    ax.set_title(f"B. Árbol por árbol: termina en {prob_arboles[-1] * 100:.1f} %", loc="left", fontsize=10)
    ax.set_xlabel("árboles sumados", fontsize=8)
    ax.set_ylabel("probabilidad de phishing (%)", fontsize=8)
    ax.tick_params(labelsize=8)

    # C. primer arbol
    ax = fig.add_subplot(rejilla[1, 0])
    ax.axis("off")
    ax.set_title("C. Las preguntas del primer árbol a esta URL", loc="left", fontsize=10)
    for i, (col, umbral, valor, si) in enumerate(pasos):
        y = 0.85 - i * 0.3
        nombre = explicacion.NOMBRES.get(col, col)
        valor = 0.0 if abs(valor) < 1e-9 else round(valor, 2)
        if abs(umbral - 0.5) < 1e-6 and valor in (0.0, 1.0):      # pregunta de si o no
            pregunta, respuesta = f"¿{nombre}?", "sí" if valor else "no"
        else:
            pregunta = f"¿{nombre} ≤ {round(umbral, 2):g}?"
            respuesta = f"{valor:g}  →  {'sí' if si else 'no'}"
        ax.text(0.02 + i * 0.06, y, pregunta, fontsize=9, fontweight="bold",
                bbox=dict(boxstyle="round", fc="#F3F1EC", ec=TINTA))
        ax.text(0.02 + i * 0.06, y - 0.11, f"esta URL: {respuesta}", fontsize=8.5, color=TINTA)
    ax.text(0.02, 0.0, "Los otros 99 árboles hacen preguntas parecidas y cada uno corrige un poco la cuenta.",
            fontsize=8, color=GRIS)

    # D. importancia global
    ax = fig.add_subplot(rejilla[1, 1])
    imp = list(reversed(imp))
    ax.barh([i["nombre"] for i in imp], [i["puntos"] for i in imp], color=TINTA)
    ax.set_title("D. Qué pesa más en general", loc="left", fontsize=10)
    ax.set_xlabel("puntos de exactitud que se pierden si se desordena", fontsize=8, color=GRIS)
    ax.tick_params(labelsize=8)

    fig.savefig(destino, dpi=130)
    plt.close(fig)


def main(urls):
    if not (predictor.is_loaded() or predictor.load_model()):
        sys.exit("No se pudo cargar el modelo (revisa el hash en predictor.py)")
    pipe, columnas = predictor.pipeline, predictor.feature_names
    escalador, gb = pipe.named_steps["scaler"], pipe.named_steps["classifier"]
    SALIDA.mkdir(parents=True, exist_ok=True)
    imp = explicacion.importancia_global()

    for url in urls:
        r = explicacion.explicar(url, pipe, columnas)
        fila = pd.DataFrame([extract_features(normalize_url(url))])[columnas].astype(float)
        x = escalador.transform(fila)
        prob_arboles = probabilidad_arbol_por_arbol(x, gb)
        pasos = camino_en_arbol(gb.estimators_[0, 0], x[0], escalador, columnas)

        print(f"\n{url}\n  {r['resumen']}")
        for a in r["aportes"]:
            print(f"    {a['puntos']:+6.1f}  {a['nombre']:<32} valor {a['valor']}  (típico {a['valor_tipico']})")
        nombre = re.sub(r"[^a-z0-9]+", "_", url.lower().split("//")[-1]).strip("_")[:60]
        destino = SALIDA / f"{nombre}.png"
        dibujar(url, r, prob_arboles, pasos, imp, destino)
        print(f"  imagen: {destino}")


if __name__ == "__main__":
    main(sys.argv[1:] or ["https://mi-banco-verificar.online", "https://www.bancolombia.com",
                          "https://bancolombia.com.verificacion-cuenta.top/personas/ingresar"])
