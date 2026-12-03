"""Explicacion local por sustitucion: cada caracteristica se reemplaza por su valor habitual
(mediana del entrenamiento) y se mide cuanto cambia la probabilidad de phishing."""
import json
import logging
import pickle
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(r"C:\Users\samuo\Projects\ALERTA-LINK")
sys.path.insert(0, str(ROOT / "backend"))
logging.disable(logging.CRITICAL)
from app.core.security import normalize_url  # noqa: E402
from app.services.feature_extractor import extract_features  # noqa: E402

with open(ROOT / "backend" / "models" / "step1_baseline.pkl", "rb") as f:
    datos = pickle.load(f)
pipe, nombres = datos["pipeline"], datos["feature_names"]
habitual = pd.read_csv(ROOT / "datasets" / "splits" / "train.csv", usecols=nombres).median()

salida = {}
for url in ["https://mi-banco-verificar.online", "https://github.com", "https://bancolombia.com.verificacion-cuenta.top/personas/ingresar"]:
    f = extract_features(normalize_url(url))
    X = pd.DataFrame([f])[nombres].astype(float)
    p = float(pipe.predict_proba(X)[0, 1])
    aportes = []
    for c in nombres:
        Xc = X.copy(); Xc[c] = habitual[c]
        delta = p - float(pipe.predict_proba(Xc)[0, 1])
        if abs(delta) >= 0.005:
            aportes.append({"feature": c, "valor": float(X[c].iloc[0]), "habitual": float(habitual[c]), "aporte_pp": round(delta * 100, 1)})
    aportes.sort(key=lambda a: -abs(a["aporte_pp"]))
    salida[url] = {"prob": round(p * 100, 1), "aportes": aportes[:6]}
    print(url, round(p * 100, 1), aportes[:6])
Path(__file__).with_name("cap4_explica.json").write_text(json.dumps(salida, indent=2, ensure_ascii=False), encoding="utf-8")
