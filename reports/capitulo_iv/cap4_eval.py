"""Cifras del Capitulo IV con el modelo y los pesos actuales (modo offline, umbral > 30)."""
import csv
import json
import logging
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(r"C:\Users\samuo\Projects\ALERTA-LINK")
sys.path.insert(0, str(ROOT / "backend"))
logging.disable(logging.CRITICAL)

from app.services.heuristic_predictor import heuristic_predictor  # noqa: E402
from app.services.predictor import predictor  # noqa: E402

assert predictor.is_loaded() or predictor.load_model(), "modelo no cargado"


def leer(ruta, etiqueta_fija=None):
    filas = []
    with open(ruta, encoding="utf-8", errors="replace") as f:
        for r in csv.DictReader(f):
            url = (r.get("url") or "").strip()
            lab = etiqueta_fija if etiqueta_fija is not None else r.get("label", "").strip()
            if url and str(lab) in ("0", "1"):
                filas.append((url, int(lab)))
    return filas


def evaluar(filas):
    res = {"heur": [], "sist": []}
    niveles = Counter()
    for url, lab in filas:
        h = heuristic_predictor.predict(url, use_tranco=False, use_virustotal=False, use_whois=False)[0]
        s, _p, nivel, _sig = predictor.predict(url, use_tranco=False, use_virustotal=False)
        res["heur"].append((lab, h > 30))
        res["sist"].append((lab, s > 30))
        niveles[nivel.value] += 1
    out = {}
    for k, v in res.items():
        tp = sum(1 for l, p in v if l == 1 and p); tn = sum(1 for l, p in v if l == 0 and not p)
        fp = sum(1 for l, p in v if l == 0 and p); fn = sum(1 for l, p in v if l == 1 and not p)
        n = len(v); prec = tp / (tp + fp) if tp + fp else 0; rec = tp / (tp + fn) if tp + fn else 0
        out[k] = dict(n=n, tp=tp, tn=tn, fp=fp, fn=fn, accuracy=(tp + tn) / n, precision=prec, recall=rec,
                      f1=2 * prec * rec / (prec + rec) if prec + rec else 0)
    ambos = Counter()
    for (l, ph), (_, ps) in zip(res["heur"], res["sist"]):
        ambos[(ph == bool(l), ps == bool(l))] += 1
    out["cruce"] = {"ambos_aciertan": ambos[(True, True)], "solo_heur": ambos[(True, False)],
                    "solo_sist": ambos[(False, True)], "ambos_fallan": ambos[(False, False)]}
    out["niveles"] = dict(niveles)
    return out


resultado = {
    "test": evaluar(leer(ROOT / "datasets" / "splits" / "test.csv")),
    "ext_phish": evaluar(leer(ROOT / "datasets" / "external" / "phish_phishingdb.csv", 1)),
    "ext_legit": evaluar(leer(ROOT / "datasets" / "external" / "legit_iscx.csv", 0)),
}
salida = Path(__file__).with_name("cap4_resultados.json")
salida.write_text(json.dumps(resultado, indent=2), encoding="utf-8")
for k, v in resultado.items():
    print(k, {m: {x: round(y, 3) if isinstance(y, float) else y for x, y in v[m].items()} for m in ("heur", "sist")}, v["cruce"], v["niveles"])
