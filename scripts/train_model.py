#!/usr/bin/env python3
"""
train_model.py - Entrena, compara y guarda el modelo ML

Entrada:  datasets/splits/{train,val,test}.csv  (los genera build_dataset.py)

Que hace:
  1. Entrena tres candidatos sobre train: Regresion Logistica, Random Forest y
     Gradient Boosting. Validacion cruzada de 5 pliegues POR DOMINIO.
  2. Elige el de mejor F1 sobre val. Test no interviene en la eleccion.
  3. Mide una sola vez sobre test (dominios que el modelo nunca vio).
  4. Mide ademas donde un numero global engana:
       - por forma de URL (portada / con ruta) y por fuente;
       - sobre dos conjuntos EXTERNOS de fuentes distintas a las de
         entrenamiento (datasets/external/);
       - sobre una lista fija de URLs reales (datasets/external/sanity_urls.csv).
  5. Guarda el modelo en backend/models/step1_baseline.pkl y todas las
     metricas en reports/model_metrics.json.

Despues hay que copiar el hash que imprime en AUTHORIZED_MODEL_HASH
(backend/app/services/predictor.py): el backend rechaza cualquier otro .pkl.

Uso:
    python scripts/train_model.py
"""

import hashlib
import json
import pickle
import sys
import warnings
from pathlib import Path

import pandas as pd
import sklearn
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedGroupKFold, cross_val_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings("ignore")

RAIZ = Path(__file__).parent.parent
sys.path.insert(0, str(RAIZ / "backend"))
sys.dont_write_bytecode = True

from app.core.security import normalize_url  # noqa: E402
from app.services.feature_extractor import extract_features  # noqa: E402

SPLITS = RAIZ / "datasets" / "splits"
EXTERNAL = RAIZ / "datasets" / "external"
MODELO = RAIZ / "backend" / "models" / "step1_baseline.pkl"
METRICAS = RAIZ / "reports" / "model_metrics.json"
EXPLICACION = RAIZ / "backend" / "models" / "explicacion.json"
SEMILLA = 42


def candidatos() -> dict:
    return {
        "LogisticRegression": Pipeline([
            ("scaler", StandardScaler()),
            ("classifier", LogisticRegression(C=0.5, max_iter=2000, random_state=SEMILLA)),
        ]),
        "RandomForest": Pipeline([
            ("scaler", StandardScaler()),
            ("classifier", RandomForestClassifier(
                n_estimators=100, max_depth=10, min_samples_split=5,
                random_state=SEMILLA, n_jobs=-1)),
        ]),
        "GradientBoosting": Pipeline([
            ("scaler", StandardScaler()),
            ("classifier", GradientBoostingClassifier(
                n_estimators=100, max_depth=5, learning_rate=0.1, random_state=SEMILLA)),
        ]),
    }


def medir(pipe, X, y) -> dict:
    p = pipe.predict(X)
    m = {"n": int(len(y)), "accuracy": float(accuracy_score(y, p))}
    if y.nunique() == 2:
        tn, fp, fn, tp = confusion_matrix(y, p).ravel()
        m.update(precision=float(precision_score(y, p)), recall=float(recall_score(y, p)),
                 f1=float(f1_score(y, p)),
                 roc_auc=float(roc_auc_score(y, pipe.predict_proba(X)[:, 1])),
                 tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp))
    return m


def forma(df: pd.DataFrame) -> pd.Series:
    return df.path_length.map(lambda v: "portada (sin ruta)" if v == 0 else "con ruta")


def main() -> None:
    manifiesto = json.loads((SPLITS / "manifiesto.json").read_text(encoding="utf-8"))
    feats = manifiesto["features"]
    train, val, test = (pd.read_csv(SPLITS / f"{s}.csv") for s in ("train", "val", "test"))
    print(f"train {len(train)}  val {len(val)}  test {len(test)}  features {len(feats)}")

    # ---- 1 y 2: candidatos y eleccion por validacion ----------------------
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEMILLA)
    print(f"\n{'modelo':<20}{'CV por dominio':>16}{'F1 val':>9}")
    comparacion, mejor = {}, (None, None, -1.0)
    for nombre, pipe in candidatos().items():
        acc_cv = cross_val_score(pipe, train[feats], train.label, cv=cv,
                                 groups=train.domain_group, scoring="accuracy")
        pipe.fit(train[feats], train.label)
        f1v = f1_score(val.label, pipe.predict(val[feats]))
        comparacion[nombre] = {"cv_accuracy_media": float(acc_cv.mean()),
                               "cv_accuracy_desv": float(acc_cv.std()), "val_f1": float(f1v)}
        print(f"{nombre:<20}{acc_cv.mean():>10.1%} +/-{acc_cv.std():.1%}{f1v:>9.3f}")
        if f1v > mejor[2]:
            mejor = (nombre, pipe, f1v)
    nombre, pipe, _ = mejor
    print(f"\nElegido por F1 en validacion: {nombre}")

    # ---- 3: test -----------------------------------------------------------
    resultado = {"modelo": nombre, "sklearn": sklearn.__version__, "features": feats,
                 "comparacion": comparacion, "train": medir(pipe, train[feats], train.label),
                 "val": medir(pipe, val[feats], val.label),
                 "test": medir(pipe, test[feats], test.label)}
    t = resultado["test"]
    print(f"\nTEST ({t['n']} URLs, dominios nunca vistos)")
    print(f"  accuracy {t['accuracy']:.1%}  precision {t['precision']:.1%}  "
          f"recall {t['recall']:.1%}  f1 {t['f1']:.3f}  auc {t['roc_auc']:.3f}")
    print(f"  TN {t['tn']}  FP {t['fp']}  FN {t['fn']}  TP {t['tp']}")

    # ---- 4a: estratos del test --------------------------------------------
    print("\nTEST POR ESTRATO (acierto dentro de cada grupo)")
    estratos = {}
    grupos = test.assign(forma=forma(test)).groupby(["label", "source", "forma"])
    for (label, source, f), g in grupos:
        acc = accuracy_score(g.label, pipe.predict(g[feats]))
        clave = f"{'maliciosa' if label else 'legitima'} | {source} | {f}"
        estratos[clave] = {"n": int(len(g)), "acierto": float(acc)}
        print(f"  {clave:<58}{len(g):6d}  {acc:.1%}")
    resultado["test_por_estrato"] = estratos

    # ---- 4b: conjuntos externos -------------------------------------------
    print("\nCONJUNTOS EXTERNOS (fuentes que el modelo nunca vio)")
    resultado["externos"] = {}
    for archivo, que in (("phish_phishingdb.csv", "phishing detectado (recall)"),
                         ("legit_iscx.csv", "legitimas aceptadas (1 - falsos positivos)")):
        ruta = EXTERNAL / archivo
        if not ruta.exists():
            continue
        ext = pd.read_csv(ruta)
        if ext.empty:
            continue
        acc = accuracy_score(ext.label, pipe.predict(ext[feats]))
        resultado["externos"][archivo] = {"n": int(len(ext)), "acierto": float(acc), "que_mide": que}
        print(f"  {archivo:<24}{len(ext):6d}  {acc:.1%}  {que}")

    # ---- 4c: lista fija de URLs reales ------------------------------------
    print("\nLISTA FIJA (datasets/external/sanity_urls.csv) - probabilidad de maliciosa")
    sanity = pd.read_csv(EXTERNAL / "sanity_urls.csv")
    Xs = pd.DataFrame([extract_features(normalize_url(u)) for u in sanity.url])[feats]
    sanity["prob"] = pipe.predict_proba(Xs)[:, 1]
    sanity["ok"] = (sanity.prob >= 0.5).astype(int) == sanity.label
    for _, r in sanity.iterrows():
        print(f"  {'ok   ' if r.ok else 'FALLO'} p={r.prob:.2f}  "
              f"{'maliciosa' if r.label else 'legitima '}  {r.url[:70]}")
    leg, mal = sanity[sanity.label == 0], sanity[sanity.label == 1]
    print(f"  legitimas bien: {int(leg.ok.sum())}/{len(leg)}   maliciosas bien: {int(mal.ok.sum())}/{len(mal)}")
    resultado["lista_fija"] = {
        "legitimas_bien": int(leg.ok.sum()), "legitimas": int(len(leg)),
        "maliciosas_bien": int(mal.ok.sum()), "maliciosas": int(len(mal)),
        "detalle": [{"url": r.url, "label": int(r.label), "prob": round(float(r.prob), 4),
                     "ok": bool(r.ok)} for _, r in sanity.iterrows()],
    }

    # ---- importancia por permutacion --------------------------------------
    imp = permutation_importance(pipe, test[feats], test.label, n_repeats=5,
                                 random_state=SEMILLA, scoring="accuracy")
    orden = sorted(zip(feats, imp.importances_mean), key=lambda x: -x[1])
    resultado["importancia_permutacion_test"] = [
        {"feature": f, "caida_accuracy": float(v)} for f, v in orden]
    print("\nDE QUE VIVE EL MODELO (caida de accuracy en test al barajar la columna)")
    for f, v in orden[:8]:
        print(f"  {f:<26}{v * 100:6.2f} pp")

    # ---- 5: guardar --------------------------------------------------------
    MODELO.parent.mkdir(parents=True, exist_ok=True)
    with open(MODELO, "wb") as f:
        pickle.dump({"pipeline": pipe, "feature_names": feats,
                     "info": {"modelo": nombre, "sklearn": sklearn.__version__,
                              "test": resultado["test"]}}, f)
    resultado["sha256_modelo"] = hashlib.sha256(MODELO.read_bytes()).hexdigest()
    # Lo que necesita la explicacion en el servidor (que no tiene los datos):
    # el valor tipico de cada caracteristica y cuanto pesa cada una en general.
    EXPLICACION.write_text(json.dumps({
        "valores_tipicos": {f: float(train[f].median()) for f in feats},
        "importancia": resultado["importancia_permutacion_test"],
        "sha256_modelo": resultado["sha256_modelo"],
    }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    METRICAS.parent.mkdir(parents=True, exist_ok=True)
    METRICAS.write_text(json.dumps(resultado, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"\nModelo:   {MODELO}")
    print(f"Metricas: {METRICAS}")
    print("\nCopiar en backend/app/services/predictor.py:")
    print(f'    AUTHORIZED_MODEL_HASH = "{resultado["sha256_modelo"]}"')


if __name__ == "__main__":
    main()
