#!/usr/bin/env python3
"""
build_dataset.py - Construye el dataset de entrenamiento desde fuentes publicas

FUENTES
-------
1. PhiUSIIL (UCI, id 967): 134.850 legitimas + 100.945 phishing.
   OJO: en PhiUSIIL la etiqueta 1 es LEGITIMA y la 0 es PHISHING, al reves que
   en este proyecto (1 = maliciosa). Aqui se invierte de forma explicita y se
   comprueba con los conteos publicados; si no cuadran, el script se detiene.
   El dataset anterior se cargo sin invertir y quedo con las clases cruzadas.

2. Enlaces externos de Wikipedia (es, en, pt, fr, de): legitimas CON RUTA.
   Hacen falta porque las 134.850 legitimas de PhiUSIIL son todas de la forma
   https://www.dominio sin ruta: entrenando solo con ellas el modelo aprende
   "tiene ruta = phishing". La lista recolectada queda versionada en
   datasets/sources/wikipedia_extlinks.txt para que el dataset sea reproducible.

CONJUNTOS EXTERNOS (nunca se entrena con ellos)
-----------------------------------------------
- datasets/external/phish_phishingdb.csv : phishing de Phishing.Database que ya
  estaba en el repositorio. Otra fuente y otra epoca que PhiUSIIL.
- datasets/external/legit_iscx.csv       : URLs benignas de ISCX-URL2016.
Sirven para medir si el modelo generaliza fuera de las fuentes con que aprendio.

DECISIONES
----------
- Normalizacion: la misma funcion que usa el backend (app.core.security
  normalize_url: minusculas, sin fragmento, sin barra final). Asi ninguna
  diferencia de formato entre fuentes puede servirle de pista al modelo.
- Features: las calcula app.services.feature_extractor, el mismo codigo que
  corre en produccion.
- Variantes de las portadas legitimas: a una parte se le quita "www." y a otra
  se le pone http. Es el mismo sitio, la etiqueta no cambia, y evita que el
  modelo aprenda "sin www = phishing" o "http = phishing" solo porque PhiUSIIL
  recogio todas sus legitimas con https://www.
- Particion por dominio registrable (eTLD+1 con la Public Suffix List, incluida
  la seccion privada: cada sitio de firebaseapp.com o weebly.com cuenta aparte).
  Ningun dominio aparece en dos splits.

Uso:
    python scripts/build_dataset.py

Requiere: pandas, scikit-learn, tldextract.

Salida:
    datasets/splits/{train,val,test}.csv
    datasets/splits/manifiesto.json
    datasets/external/{phish_phishingdb,legit_iscx}.csv
"""

import hashlib
import io
import json
import random
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

import pandas as pd
import tldextract
from sklearn.model_selection import StratifiedGroupKFold

RAIZ = Path(__file__).parent.parent
sys.path.insert(0, str(RAIZ / "backend"))
sys.dont_write_bytecode = True

from app.core.security import normalize_url  # noqa: E402
from app.services.feature_extractor import extract_features  # noqa: E402

SEMILLA = 42
RAW = RAIZ / "datasets" / "raw"            # descargas, fuera de git
SOURCES = RAIZ / "datasets" / "sources"    # listas recolectadas, versionadas
SPLITS = RAIZ / "datasets" / "splits"
EXTERNAL = RAIZ / "datasets" / "external"

PHIUSIIL_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
PHIUSIIL_SHA256 = "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a"
PHIUSIIL_LEGITIMAS, PHIUSIIL_PHISHING = 134850, 100945   # conteos publicados por UCI

ISCX_URL = ("https://raw.githubusercontent.com/shreyagopal/"
            "Phishing-Website-Detection-by-Machine-Learning-Techniques/master/"
            "DataFiles/1.Benign_list_big_final.csv")

WIKIS = ("es", "es", "es", "en", "en", "pt", "fr", "de")   # es pesa mas: contexto local
COMMIT_DATASET_ANTERIOR = "c709cee"   # ultimo commit con el dataset antiguo
AGENTE = "ALERTA-LINK-dataset-builder/1.0 (proyecto academico de deteccion de phishing)"

N_PORTADAS = 10000        # legitimas sin ruta (PhiUSIIL)
N_CON_RUTA = 10000        # legitimas con ruta (Wikipedia)
N_PHISHING = 20000        # phishing (PhiUSIIL)
MAX_POR_DOMINIO_WIKI = 3
MAX_POR_DOMINIO_PHISH = 2
FRAC_SIN_WWW = 0.30
FRAC_HTTP = 0.15

FEATURES = [
    'url_length', 'domain_length', 'path_length', 'num_digits',
    'num_hyphens', 'num_dots', 'num_subdomains', 'entropy',
    'has_https', 'has_port', 'has_at_symbol', 'contains_ip',
    'has_punycode', 'shortener_detected', 'paste_service_detected',
    'has_suspicious_words', 'tld_risk', 'excessive_subdomains',
    'digit_ratio', 'num_params', 'special_chars', 'brand_impersonation',
]

# Public Suffix List empaquetada con tldextract: sin red y reproducible.
_psl = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


def dominio_registrable(url: str) -> str:
    host = urllib.parse.urlparse(url).hostname or ""
    r = _psl(host)
    return (r.top_domain_under_public_suffix or host).lower()


def sha256(ruta: Path) -> str:
    return hashlib.sha256(ruta.read_bytes()).hexdigest()


def descargar(url: str, destino: Path) -> None:
    destino.parent.mkdir(parents=True, exist_ok=True)
    print(f"  descargando {url}")
    req = urllib.request.Request(url, headers={"User-Agent": AGENTE})
    with urllib.request.urlopen(req, timeout=300) as r:
        destino.write_bytes(r.read())


def url_valida(u: str) -> bool:
    if not isinstance(u, str) or not 10 <= len(u) <= 400:
        return False
    try:
        p = urllib.parse.urlparse(u)
    except ValueError:
        return False
    return p.scheme in ("http", "https") and bool(p.hostname) and "." in p.hostname


# ---------------------------------------------------------------------------
# FUENTES
# ---------------------------------------------------------------------------
def cargar_phiusiil() -> pd.DataFrame:
    zip_path = RAW / "phiusiil" / "phiusiil.zip"
    if not zip_path.exists():
        descargar(PHIUSIIL_URL, zip_path)
    if sha256(zip_path) != PHIUSIIL_SHA256:
        sys.exit("PhiUSIIL: el SHA-256 del zip no coincide con el esperado.")

    with zipfile.ZipFile(zip_path) as z:
        df = pd.read_csv(z.open("PhiUSIIL_Phishing_URL_Dataset.csv"),
                         usecols=["URL", "label"], encoding="utf-8-sig")

    conteo = df["label"].value_counts().to_dict()
    if conteo.get(1) != PHIUSIIL_LEGITIMAS or conteo.get(0) != PHIUSIIL_PHISHING:
        sys.exit(f"PhiUSIIL: conteos inesperados {conteo}. No se puede garantizar "
                 "el sentido de la etiqueta; se detiene.")

    # INVERSION: PhiUSIIL 1 = legitima  ->  proyecto 0 = legitima
    #            PhiUSIIL 0 = phishing  ->  proyecto 1 = maliciosa
    df["label"] = 1 - df["label"]
    df = df.rename(columns={"URL": "url"})
    print(f"  PhiUSIIL: {len(df)} filas; tras invertir, legitimas(0)="
          f"{(df.label == 0).sum()} maliciosas(1)={(df.label == 1).sum()}")
    return df


def recolectar_wikipedia(destino: Path, objetivo: int) -> None:
    """Enlaces externos de articulos al azar. Solo se ejecuta si no hay lista."""
    por_dominio, urls, peticiones = Counter(), [], 0
    while len(urls) < objetivo and peticiones < 900:
        lang = WIKIS[peticiones % len(WIKIS)]
        api = (f"https://{lang}.wikipedia.org/w/api.php?action=query&generator=random"
               "&grnnamespace=0&grnlimit=20&prop=extlinks&ellimit=500&format=json")
        peticiones += 1
        try:
            req = urllib.request.Request(api, headers={"User-Agent": AGENTE})
            with urllib.request.urlopen(req, timeout=60) as r:
                paginas = json.load(r).get("query", {}).get("pages", {})
        except Exception as e:
            print(f"    peticion {peticiones} fallo: {e}")
            time.sleep(3)
            continue
        for pag in paginas.values():
            for e in pag.get("extlinks", []):
                u = e.get("*") or e.get("url") or ""
                if u.startswith("//"):
                    u = "https:" + u
                if not url_valida(u):
                    continue
                p = urllib.parse.urlparse(u)
                if len(p.path) <= 1:
                    continue                      # aqui solo interesan las que tienen ruta
                dom = dominio_registrable(u)
                if any(x in dom for x in ("wikipedia.", "wikimedia.", "wikidata.",
                                          "archive.org", "archive.today", "archive.ph")):
                    continue                      # archivos web: incrustan URLs ajenas
                if por_dominio[dom] >= MAX_POR_DOMINIO_WIKI * 2:
                    continue
                por_dominio[dom] += 1
                urls.append(u)
        if peticiones % 25 == 0:
            print(f"    {peticiones} peticiones, {len(urls)} URLs, {len(por_dominio)} dominios")
        time.sleep(0.25)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text("\n".join(sorted(set(urls))) + "\n", encoding="utf-8")
    print(f"  Wikipedia: {len(set(urls))} URLs guardadas en {destino}")


def cargar_wikipedia() -> list:
    ruta = SOURCES / "wikipedia_extlinks.txt"
    if not ruta.exists():
        print("  recolectando enlaces externos de Wikipedia (unos minutos)...")
        recolectar_wikipedia(ruta, objetivo=N_CON_RUTA * 3)
    return [u for u in ruta.read_text(encoding="utf-8").splitlines() if url_valida(u)]


def phishing_externo_del_repo() -> list:
    """Phishing de Phishing.Database que traia el dataset anterior.

    Se extrae una sola vez del commit que contenia aquel dataset y queda
    versionado en datasets/sources/, para no depender del historial despues.
    """
    ruta = SOURCES / "phishingdb_urls.txt"
    if not ruta.exists():
        urls = []
        for nombre in ("train", "val", "test"):
            r = subprocess.run(
                ["git", "show", f"{COMMIT_DATASET_ANTERIOR}:datasets/splits/{nombre}.csv"],
                capture_output=True, cwd=RAIZ, check=False)
            if r.returncode != 0:
                continue
            df = pd.read_csv(io.BytesIO(r.stdout), usecols=["url", "label", "path_length"])
            # En aquel dataset las filas label=1 con ruta venian de Phishing.Database;
            # se descartan las paginas del agregador URLhaus, que no son la URL maliciosa.
            s = df[(df.label == 1) & (df.path_length > 1)
                   & ~df.url.str.contains("urlhaus.abuse.ch")]
            urls += s.url.tolist()
        if not urls:
            return []
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text("\n".join(sorted(set(urls))) + "\n", encoding="utf-8")
    return ruta.read_text(encoding="utf-8").splitlines()


def legitimas_iscx() -> list:
    ruta = RAW / "iscx" / "benign.csv"
    if not ruta.exists():
        try:
            descargar(ISCX_URL, ruta)
        except Exception as e:
            print(f"  ISCX no disponible ({e}); se omite ese conjunto externo.")
            return []
    return [l.strip() for l in ruta.read_text(encoding="utf-8", errors="replace").splitlines()]


# ---------------------------------------------------------------------------
# CONSTRUCCION
# ---------------------------------------------------------------------------
def limitar_por_dominio(urls: list, maximo: int, rng: random.Random) -> list:
    urls = list(urls)
    rng.shuffle(urls)
    visto, out = Counter(), []
    for u in urls:
        d = dominio_registrable(u)
        if visto[d] < maximo:
            visto[d] += 1
            out.append(u)
    return out


def variante_portada(u: str, rng: random.Random) -> tuple:
    """Devuelve (url, variante). Mismo sitio, misma etiqueta."""
    x = rng.random()
    if x < FRAC_SIN_WWW:
        return u.replace("://www.", "://", 1), "sin_www"
    if x < FRAC_SIN_WWW + FRAC_HTTP:
        return u.replace("https://", "http://", 1), "http"
    return u, "original"


def con_features(filas: list) -> pd.DataFrame:
    """filas: (url_normalizada, label, source, variante)."""
    registros = []
    for url, label, source, variante in filas:
        f = extract_features(url)
        registros.append({**{k: f[k] for k in FEATURES}, "url": url, "label": label,
                          "source": source, "variante": variante,
                          "domain_group": dominio_registrable(url)})
    return pd.DataFrame(registros)


def main() -> None:
    rng = random.Random(SEMILLA)
    print("1. Fuentes")
    phi = cargar_phiusiil()
    wiki = cargar_wikipedia()
    print(f"  Wikipedia: {len(wiki)} URLs con ruta disponibles")

    print("2. Seleccion y normalizacion")
    filas, vistas = [], set()

    def anadir(url, label, source, variante="original"):
        n = normalize_url(url)
        if url_valida(n) and n not in vistas:
            vistas.add(n)
            filas.append((n, label, source, variante))
            return True
        return False

    portadas = limitar_por_dominio(phi[phi.label == 0].url.tolist(), 1, rng)[:N_PORTADAS]
    for u in portadas:
        v, nombre = variante_portada(u, rng)
        anadir(v, 0, "phiusiil_legit", nombre)

    n = 0
    for u in limitar_por_dominio(wiki, MAX_POR_DOMINIO_WIKI, rng):
        if n >= N_CON_RUTA:
            break
        n += anadir(u, 0, "wikipedia_extlinks")

    n = 0
    for u in limitar_por_dominio(phi[phi.label == 1].url.tolist(), MAX_POR_DOMINIO_PHISH, rng):
        if n >= N_PHISHING:
            break
        n += anadir(u, 1, "phiusiil_phish")

    df = con_features(filas)

    # Un dominio que aparece con las dos etiquetas (p.ej. un sitio legitimo
    # comprometido) no puede ensenar nada limpio: se retira entero.
    mixtos = df.groupby("domain_group").label.nunique()
    mixtos = set(mixtos[mixtos > 1].index)
    df = df[~df.domain_group.isin(mixtos)].reset_index(drop=True)
    print(f"  {len(df)} filas ({(df.label == 0).sum()} legitimas, {(df.label == 1).sum()} "
          f"maliciosas); retirados {len(mixtos)} dominios con ambas etiquetas")

    print("3. Particion por dominio (60/20/20)")
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEMILLA)
    pliegues = [idx for _, idx in sgkf.split(df, df.label, df.domain_group)]
    partes = {"test": df.iloc[pliegues[0]], "val": df.iloc[pliegues[1]],
              "train": df.iloc[sorted(i for p in pliegues[2:] for i in p)]}

    doms = {k: set(v.domain_group) for k, v in partes.items()}
    solape = {"train_val": len(doms["train"] & doms["val"]),
              "train_test": len(doms["train"] & doms["test"]),
              "val_test": len(doms["val"] & doms["test"])}
    if any(solape.values()):
        sys.exit(f"Solape de dominio entre splits: {solape}")

    SPLITS.mkdir(parents=True, exist_ok=True)
    manifiesto = {
        "script": "scripts/build_dataset.py", "semilla": SEMILLA,
        "convencion_etiqueta": "0 = legitima, 1 = maliciosa",
        "fuentes": {
            "phiusiil": {"url": PHIUSIIL_URL, "sha256_zip": PHIUSIIL_SHA256,
                         "nota": "etiqueta invertida al cargar (en PhiUSIIL 1 = legitima)"},
            "wikipedia_extlinks": {"archivo": "datasets/sources/wikipedia_extlinks.txt",
                                   "sha256": sha256(SOURCES / "wikipedia_extlinks.txt")},
        },
        "normalizacion": "app.core.security.normalize_url (la de produccion)",
        "features": FEATURES,
        "solape_de_dominio": solape,
        "dominios_con_ambas_etiquetas_retirados": len(mixtos),
        "splits": {},
    }
    for nombre, parte in partes.items():
        ruta = SPLITS / f"{nombre}.csv"
        parte.to_csv(ruta, index=False, lineterminator="\n")
        manifiesto["splits"][nombre] = {
            "filas": len(parte), "legitimas": int((parte.label == 0).sum()),
            "maliciosas": int((parte.label == 1).sum()), "dominios": len(doms[nombre]),
            "por_fuente": parte.source.value_counts().to_dict(), "sha256": sha256(ruta),
        }
        print(f"  {nombre:<5} {len(parte):6d} filas  {len(doms[nombre]):6d} dominios  "
              f"{parte.source.value_counts().to_dict()}")

    print("4. Conjuntos externos (no se entrena con ellos)")
    EXTERNAL.mkdir(parents=True, exist_ok=True)
    usados = set(df.domain_group)

    def externo(urls, label, source, nombre, maximo, por_dominio):
        sel, v = [], set()
        for u in limitar_por_dominio([u for u in urls if url_valida(u)], por_dominio, rng):
            nrm = normalize_url(u)
            if url_valida(nrm) and nrm not in v and dominio_registrable(nrm) not in usados:
                v.add(nrm)
                sel.append((nrm, label, source, "original"))
            if len(sel) >= maximo:
                break
        ext = con_features(sel)
        ruta = EXTERNAL / nombre
        ext.to_csv(ruta, index=False, lineterminator="\n")
        manifiesto.setdefault("externos", {})[nombre] = {"filas": len(ext), "sha256": sha256(ruta)}
        print(f"  {nombre}: {len(ext)} filas (dominios ausentes del entrenamiento)")

    externo(phishing_externo_del_repo(), 1, "phishing_database", "phish_phishingdb.csv", 3000, 2)
    # ISCX concentra sus URLs en pocos sitios: se admiten hasta 10 por dominio
    externo(legitimas_iscx(), 0, "iscx_url_2016", "legit_iscx.csv", 3000, 10)

    (SPLITS / "manifiesto.json").write_text(
        json.dumps(manifiesto, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("Listo. Siguiente paso: python scripts/train_model.py")


if __name__ == "__main__":
    main()
