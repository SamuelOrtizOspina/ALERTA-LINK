# ALERTA-LINK: Sistema de Analisis Forense Automatico

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Flutter](https://img.shields.io/badge/Flutter-3.10+-02569B.svg)](https://flutter.dev/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.109+-009688.svg)](https://fastapi.tiangolo.com/)
[![License](https://img.shields.io/badge/License-Academic-green.svg)](#licencia)

> Sistema forense automatico para detectar URLs de smishing/phishing mediante APP MOVIL con score de riesgo explicable

**Universidad Manuela Beltran** | Ingenieria de Software | 2026

**Autores:** Cristian Salazar, Samuel Ortiz Ospina, Juan Stiven Castro

---

## Tabla de Contenido

1. [Que es ALERTA-LINK](#1-que-es-alerta-link)
2. [Arquitectura del sistema](#2-arquitectura-del-sistema)
3. [Estructura del proyecto](#3-estructura-del-proyecto)
4. [Instalacion y Configuracion](#4-instalacion-y-configuracion)
5. [Base de Datos](#5-base-de-datos)
6. [API Endpoints](#6-api-endpoints)
7. [Motor de Deteccion](#7-motor-de-deteccion)
8. [Integraciones Externas](#8-integraciones-externas)
9. [Dataset y Entrenamiento](#9-dataset-y-entrenamiento)
10. [Scripts Disponibles](#10-scripts-disponibles)
11. [Resultados de Pruebas](#11-resultados-de-pruebas)
12. [Historial de Versiones](#12-historial-de-versiones)

---

## 1. Que es ALERTA-LINK

### El problema
En Colombia el smishing (phishing por SMS) representa el **40% de las estafas digitales**. Segun Kaspersky, Colombia recibio **30.9 millones de intentos de phishing** en 2023. No existe una herramienta **local, gratuita y en espanol** que permita verificar si un enlace es peligroso.

### La solucion
Una **APP MOVIL** (Flutter/Android) donde el usuario:
1. **Pega o comparte una URL sospechosa** (recibida por SMS/WhatsApp)
2. **Recibe un analisis inmediato** con:
   - Score de riesgo (0-100)
   - Semaforo visual (BAJO/MEDIO/ALTO)
   - Senales detectadas con explicacion
   - Recomendaciones de que hacer
3. **Opcionalmente reporta** la URL para ayudar a otros

### Principios del sistema
| Principio | Que significa |
|-----------|---------------|
| **Offline-first** | Analisis basico sin depender de APIs externas |
| **Explicable** | Cada punto del score tiene una razon visible |
| **Privacy by default** | No guarda datos sin consentimiento |
| **Local + Cloud** | Funciona offline, mejora con conexion |

---

## 2. Arquitectura del sistema

```
+-------------------+
|   USUARIO         |
|   (celular)       |
+--------+----------+
         |
         | Comparte/pega URL
         v
+-------------------+          POST /analyze          +-------------------+
|   APP MOVIL       | ------------------------------> |    BACKEND        |
|   (Flutter)       | <------------------------------ |    (FastAPI)      |
|                   |    {score, risk, signals}       |                   |
| - Input URL       |                                 | - /health         |
| - Semaforo        |          POST /report           | - /analyze        |
| - Senales         | ------------------------------> | - /ingest         |
| - Share Target    |                                 | - /report         |
+-------------------+                                 +--------+----------+
                                                               |
                            +----------------------------------+----------------------------------+
                            |                                  |                                  |
                            v                                  v                                  v
                   +-------------------+             +-------------------+             +-------------------+
                   |   ML Model        |             |   Tranco API      |             |   VirusTotal API  |
                   |   (.pkl)          |             |   (Top 1M sites)  |             |   (Threat Intel)  |
                   | LogisticRegression|             |   Dominios legit. |             |   Verificacion    |
                   +-------------------+             +-------------------+             +-------------------+
```

---

## 3. Estructura del proyecto

```
desarrollo/
|
|-- README.md                    # Este archivo
|-- .env                         # Variables de entorno (API keys) - NO SUBIR
|-- .env.example                 # Plantilla de configuracion
|-- .gitignore                   # Archivos ignorados
|
|-- backend/                     # API FastAPI (Python)
|   |-- app/
|   |   |-- main.py              # Punto de entrada
|   |   |-- api/routes/          # Endpoints
|   |   |   |-- analyze.py       # POST /analyze
|   |   |   |-- health.py        # GET /health, /whois
|   |   |   |-- ingest.py        # POST /ingest
|   |   |   |-- report.py        # POST /report
|   |   |   +-- settings.py      # GET/POST /settings
|   |   |-- core/
|   |   |   |-- config.py        # Configuracion (.env)
|   |   |   +-- security.py      # Proteccion SSRF
|   |   |-- db/                  # Capa de base de datos
|   |   |-- models/              # Modelos SQLAlchemy
|   |   |-- schemas/             # Modelos Pydantic
|   |   +-- services/
|   |       |-- predictor.py           # Motor ML (GradientBoosting)
|   |       |-- heuristic_predictor.py # Motor Heuristico
|   |       |-- feature_extractor.py   # 24 features de URLs
|   |       |-- tranco_service.py      # API Tranco
|   |       |-- virustotal_service.py  # API VirusTotal
|   |       |-- whois_service.py       # Verificacion WHOIS
|   |       |-- crawler_service.py     # Crawler Headless
|   |       +-- content_analyzer.py    # Analisis HTML
|   |-- models/                  # Modelos entrenados
|   |   |-- step1_baseline.pkl   # Modelo ML GradientBoosting
|   |   +-- heuristic_weights.json  # Pesos del modelo heuristico
|   +-- requirements.txt
|
|-- alerta_link_flutter/         # APP MOVIL (Flutter/Android)
|   |-- lib/
|   |   |-- main.dart            # Punto de entrada
|   |   |-- ui/                  # Pantallas
|   |   |-- services/            # Servicios (API)
|   |   |-- models/              # Modelos de datos
|   |   +-- logic/               # Logica de negocio
|   |-- android/                 # Configuracion Android
|   +-- pubspec.yaml             # Dependencias Flutter
|
|-- database/                    # Migraciones Alembic
|   |-- alembic.ini
|   +-- migrations/
|
|-- datasets/
|   +-- splits/
|       |-- train.csv            # 6,000 URLs balanceadas
|       |-- val.csv              # 800 URLs validacion
|       +-- test.csv             # 800 URLs prueba
|
|-- scripts/                     # Scripts de utilidad
|
+-- docs/                        # Documentacion
    |-- DOCUMENTACION_MAESTRA.md # Documentacion completa
    +-- database/                # Docs de BD
```

---

## 4. Instalacion y Configuracion

### Requisitos
- Python 3.11+
- pip

### Instalacion

```bash
# 1. Clonar repositorio
git clone <repo-url>
cd desarrollo

# 2. Crear entorno virtual
python -m venv venv
source venv/bin/activate  # Linux/Mac
venv\Scripts\activate     # Windows

# 3. Instalar dependencias
pip install -r backend/requirements.txt

# 4. Configurar variables de entorno
cp .env.example .env
# Editar .env con tus API keys

# 5. Iniciar servidor
cd backend
uvicorn app.main:app --reload --port 8000
```

### Configuracion (.env)

```env
# =============================================================================
# ALERTA-LINK - Variables de Entorno
# =============================================================================

# Base de Datos PostgreSQL
DATABASE_URL=postgresql://alerta:alerta123@localhost:5432/alertalink

# Tranco API - Lista de dominios legitimos (Top 1M)
# Obtener en: https://tranco-list.eu/
TRANCO_API_KEY=tu-api-key-de-tranco
TRANCO_API_EMAIL=tu-email@ejemplo.com
TRANCO_RANK_THRESHOLD=100000

# VirusTotal API - Verificacion de URLs maliciosas
# Obtener en: https://www.virustotal.com/gui/my-apikey
VIRUSTOTAL_API_KEY=tu-api-key-de-virustotal
VIRUSTOTAL_THRESHOLD=3            # Minimo detecciones para malicioso
VIRUSTOTAL_UNCERTAINTY_MIN=30     # Score minimo para consultar VT
VIRUSTOTAL_UNCERTAINTY_MAX=70     # Score maximo para consultar VT

# Privacidad: guardar los analisis en la base de datos (apagado por defecto)
STORE_ANALYSES=false
```

### Servidor de produccion (Render)

El backend de produccion corre en **Render**: https://alerta-link-api.onrender.com

- El servicio se crea desde `render.yaml`, en la raiz del repositorio (Blueprint
  de Render): instala `backend/requirements.txt`, arranca con
  `uvicorn app.main:app --host 0.0.0.0 --port $PORT`, usa Python 3.12.10 y
  revisa `/health`.
- Para crearlo: en el panel de Render, **New > Blueprint**, elegir este
  repositorio y pulsar **Apply**. Las claves de VirusTotal y Tranco son
  opcionales (sin ellas el sistema trabaja sin conexion a esas APIs) y se cargan
  en el panel de Render, nunca en el repositorio.
- El plan gratuito se duerme tras un rato sin uso: la primera consulta puede
  tardar cerca de un minuto. La app espera hasta 40 s en `/explain` y avisa si
  el servidor no responde.
- `https://alerta.mirrorhub.tech` **ya no existe**: era un tunel de Cloudflare
  que se elimino. La app Flutter apunta a la URL de Render
  (`alerta_link_flutter/lib/services/api_service.dart`) y se puede cambiar sin
  tocar el codigo con `--dart-define=API_URL=https://...`.

---

## 5. Base de Datos

### Arquitectura de Persistencia

ALERTA-LINK usa **PostgreSQL** como base de datos principal con **fallback automatico** a archivos JSONL cuando PostgreSQL no esta disponible.

```
┌──────────────┐
│   FastAPI    │
│  (Endpoints) │
└──────┬───────┘
       │
       ▼
┌──────────────────────────────────┐
│     get_db_optional()            │
│  (Dependencia con fallback)      │
└──────┬───────────────┬───────────┘
       │               │
       ▼               ▼
┌────────────┐   ┌────────────┐
│ PostgreSQL │   │   JSONL    │
│ (Primario) │   │ (Fallback) │
└────────────┘   └────────────┘
```

### Tablas

| Tabla | Proposito |
|-------|-----------|
| `ingested_urls` | URLs para entrenamiento del modelo ML |
| `reports` | Reportes de usuarios desde la app movil |
| `analysis_results` | Historico de analisis realizados |

### Configuracion

```bash
# Instalar PostgreSQL (opcional - usa JSONL si no esta disponible)
# Windows: https://www.postgresql.org/download/windows/
# Linux: sudo apt install postgresql

# Crear base de datos
createdb alertalink

# Ejecutar migraciones
cd database
alembic upgrade head
```

### Migraciones Disponibles

| Version | Descripcion |
|---------|-------------|
| 001 | Tablas iniciales (ingested_urls, reports) |
| 002 | Tabla analysis_results para historico |

Ver documentacion completa: [docs/database/DATABASE_INTEGRATION.md](docs/database/DATABASE_INTEGRATION.md)

---

## 6. API Endpoints

### GET /health
Verifica estado del servicio incluyendo base de datos y APIs.

```bash
curl http://localhost:8000/api/v1/health
```

**Response:**
```json
{
  "status": "ok",
  "version": "0.1.0",
  "model_loaded": true,
  "database": {
    "available": true,
    "storage": "postgresql"
  },
  "apis": {
    "tranco": true,
    "virustotal": true
  }
}
```

### GET /health/db
Verifica estado detallado de la base de datos.

```bash
curl http://localhost:8000/api/v1/health/db
```

**Response:**
```json
{
  "status": "connected",
  "engine": "postgresql",
  "host": "localhost:5432/alertalink",
  "pool_size": 5
}
```

### POST /analyze
Analiza una URL y retorna score de riesgo con senales explicables.

```bash
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://secure-paypal-verify.xyz/login"}'
```

**Response:**
```json
{
  "url": "https://secure-paypal-verify.xyz/login",
  "score": 100,
  "risk_level": "HIGH",
  "signals": [
    {
      "id": "BRAND_IMPERSONATION",
      "severity": "HIGH",
      "weight": 40,
      "evidence": {
        "brand_detected": "paypal",
        "fake_domain": "secure-paypal-verify.xyz",
        "official_domain": "paypal.com"
      },
      "explanation": "PHISHING DETECTADO: Este sitio 'secure-paypal-verify.xyz' intenta suplantar a 'PAYPAL'. El dominio oficial es 'paypal.com'. NO ingrese sus credenciales."
    },
    {
      "id": "RISKY_TLD",
      "severity": "MEDIUM",
      "weight": 10,
      "explanation": "RIESGO ALTO: El dominio usa '.xyz', un TLD con 60% de tasa de abuso."
    }
  ],
  "recommendations": [
    "NO ingrese informacion personal o credenciales en este sitio",
    "Verifique la URL oficial del servicio que busca"
  ]
}
```

### POST /ingest
Ingesta URLs para entrenamiento futuro.

### POST /report
Reporta URLs sospechosas desde la app movil.

### POST /explain
Explica por que el modelo de aprendizaje automatico estimo lo que estimo para
una URL. Para cada caracteristica la cambia por su valor tipico (la mediana del
entrenamiento) y mide cuanto se mueve la probabilidad de phishing: esos son los
puntos que aporta (positivo sube el riesgo, negativo lo baja). Limite: 30
consultas por minuto por IP. La logica esta en
`backend/app/services/explicacion.py`.

```bash
curl -X POST https://alerta-link-api.onrender.com/explain \
  -H "Content-Type: application/json" \
  -d '{"url": "https://secure-paypal-verify.xyz/login"}'
```

**Respuesta real del modelo actual (abreviada a dos aportes y una importancia):**
```json
{
  "url": "https://secure-paypal-verify.xyz/login",
  "probabilidad_phishing": 99.3,
  "aportes": [
    {"caracteristica": "path_length", "nombre": "Longitud de la ruta",
     "valor": 6, "valor_tipico": 0, "puntos": 1.1, "sentido": "sube el riesgo"},
    {"caracteristica": "tld_risk", "nombre": "Extensión muy usada en fraudes",
     "valor": 1, "valor_tipico": 0, "puntos": 1.0, "sentido": "sube el riesgo"}
  ],
  "resumen": "El modelo estima 99 % de probabilidad de phishing. Lo que más sube el riesgo: longitud de la ruta (+1), extensión muy usada en fraudes (+1).",
  "importancia_global": [
    {"caracteristica": "path_length", "nombre": "Longitud de la ruta", "puntos": 19.1}
  ]
}
```

Con una probabilidad tan alta los aportes individuales son pequenos: el modelo
seguiria alarmado aunque cambiara un solo rasgo, porque varios coinciden. El
servidor responde `application/json` sin `charset`; la app decodifica el cuerpo
como UTF-8 para conservar las tildes.

En la app Flutter, la pantalla de resultado tiene una seccion **Por que** que
pide esta explicacion solo cuando el usuario la abre y muestra el resumen y una
barra por aporte (rojo sube el riesgo, verde lo baja, siempre con la cifra y el
sentido escritos). Si la consulta falla, la seccion lo dice y ofrece reintentar
sin afectar el resto del resultado.

Para verlo desde la terminal, con imagenes, ver `scripts/explicar_url.py` en la
seccion 10.

---

## 7. Motor de Deteccion

### Algoritmo de Scoring

```
1. Extrae 24 features de la URL
2. Genera senales heuristicas (14+ tipos)
3. Calcula ML score con LogisticRegression
4. Combina: score = max(ML, heuristic) + critical_boost
5. Si dominio en Tranco: score -= 30 (sitio legitimo)
6. Si score 30-70: consulta VirusTotal
7. Ajusta score final (0-100)
8. Clasifica: LOW (0-30), MEDIUM (31-70), HIGH (71-100)
```

### Senales Detectadas

| Senal | Severidad | Peso | Descripcion |
|-------|-----------|------|-------------|
| BRAND_IMPERSONATION | HIGH | 40 | Suplanta marca conocida |
| IP_AS_HOST | HIGH | 25 | Usa IP en lugar de dominio |
| PUNYCODE_DETECTED | HIGH | 20 | Ataque homografico (xn--) |
| VIRUSTOTAL_DETECTION | HIGH | 10-40 | Detectado por antivirus |
| PASTE_SERVICE | MEDIUM | 20 | Servicio de paste (pastebin) |
| URL_SHORTENER | MEDIUM | 15 | URL acortada |
| RISKY_TLD | MEDIUM | 10-15 | TLD de alto riesgo (.xyz, .tk) |
| SUSPICIOUS_WORDS | MEDIUM | 7-25 | Palabras de phishing |
| DOMAIN_NOT_IN_TRANCO | MEDIUM | 15 | Dominio no verificado |
| AT_SYMBOL | MEDIUM | 15 | Contiene @ (ofuscacion) |
| NO_HTTPS | LOW | 5 | Sin conexion segura |
| LONG_URL | LOW | 5 | URL muy larga |
| HIGH_DIGIT_RATIO | LOW | 5 | Muchos numeros |

### Features del Modelo (24)

| Feature | Tipo | Descripcion |
|---------|------|-------------|
| url_length | int | Longitud total |
| domain_length | int | Longitud del dominio |
| path_length | int | Longitud del path |
| num_digits | int | Cantidad de digitos |
| num_hyphens | int | Cantidad de guiones |
| num_dots | int | Cantidad de puntos |
| num_subdomains | int | Subdominios |
| entropy | float | Entropia de Shannon |
| has_https | binary | Usa HTTPS |
| has_port | binary | Puerto custom |
| has_at_symbol | binary | Contiene @ |
| contains_ip | binary | IP como host |
| has_punycode | binary | Caracteres unicode |
| shortener_detected | binary | URL acortada |
| paste_service_detected | binary | Servicio paste |
| has_suspicious_words | int | Palabras sospechosas |
| tld_risk | binary | TLD riesgoso |
| excessive_subdomains | binary | >3 subdominios |
| digit_ratio | float | Proporcion digitos |
| num_params | int | Parametros query |
| special_chars | int | Caracteres especiales |
| in_tranco | binary | En Tranco Top 1M |
| tranco_rank | float | Ranking normalizado |
| brand_impersonation | binary | Suplanta marca |

---

## 8. Integraciones Externas

### Tranco API
**Proposito:** Verificar si un dominio es legitimo (Top 1 Millon sitios)

- **URL:** https://tranco-list.eu/
- **Rate limit:** 1 query/segundo
- **Uso:** Reduce score -30 puntos si dominio verificado
- **Excepcion:** No reduce si es paste service o URL shortener

### VirusTotal API
**Proposito:** Consultar cuando hay incertidumbre en el analisis

- **URL:** https://www.virustotal.com/api/v3
- **Rate limit:** 4 queries/minuto (plan gratuito)
- **Uso:** Solo consulta si score esta entre 30-70
- **Threshold:** 3+ detecciones = malicioso

**Logica de consulta:**
- Score < 30: No consulta (sitio seguro)
- Score 30-70: Consulta VT para confirmar
- Score > 70: No consulta (ya es phishing)

---

## 9. Dataset y Entrenamiento

### Dataset Actual

| Metrica | Valor |
|---------|-------|
| Total de URLs | 39.928 |
| Legitimas | 19.965 (50%) |
| Maliciosas | 19.963 (50%) |
| Train / Validacion / Test | 23.956 / 7.986 / 7.986 |
| Dominios compartidos entre splits | 0 |

### Fuentes de Datos

| Fuente | Tipo |
|--------|------|
| PhiUSIIL (UCI) | Phishing y portadas legitimas. Su etiqueta es la inversa de la del proyecto y se corrige al cargar |
| Enlaces externos citados en Wikipedia | Legitimas con ruta |
| Phishing.Database | Solo evaluacion externa: nunca se entrena con ella |
| ISCX-URL2016 | Solo evaluacion externa |

### Entrenar Modelo

```bash
# 1. Construir el dataset (descarga PhiUSIIL la primera vez)
python scripts/build_dataset.py

# 2. Entrenar, medir y guardar el modelo
python scripts/train_model.py

# 3. Copiar en AUTHORIZED_MODEL_HASH (backend/app/services/predictor.py)
#    el hash que imprime el paso anterior

# 4. Recalibrar los pesos del motor heuristico
python scripts/calibrate_heuristic_weights.py
```

### Metricas del Modelo ML

Gradient Boosting de 100 arboles (no es una red neuronal) con 22 features del texto de
la URL. Medido sobre 7.986 URLs de dominios que el modelo nunca vio:

| Metrica | Valor |
|---------|-------|
| Accuracy | 88.6% |
| Precision | 88.3% |
| Recall | 89.1% |
| F1-Score | 88.7% |
| ROC-AUC | 94.4% |

Fuera de las fuentes con que aprendio: detecta el 75.4% del phishing de
Phishing.Database y acepta el 89.8% de las legitimas de ISCX-URL2016.

Limites conocidos: marca como maliciosa toda portada legitima escrita con `http://`,
y da riesgo medio a algunas paginas de inicio de sesion legitimas. Como aprende, como
decide y el detalle de los limites: **[docs/MODELO_ML.md](docs/MODELO_ML.md)**.

> Hasta el 14 de noviembre de 2026 aqui figuraba 95.9%. Aquel modelo se entreno con un
> dataset que tenia las etiquetas de PhiUSIIL al reves y marcaba
> `https://www.bancolombia.com` como riesgo alto. La cifra no media deteccion de
> phishing. Ver la seccion 8 de docs/MODELO_ML.md.

### Metricas del Modelo Heuristico

Pesos recalibrados sobre el mismo dataset, buscando la maxima deteccion sin pasar de
5% de falsos positivos. Modo offline, mismo test que el modelo ML:

| Metrica | Valor |
|---------|-------|
| Accuracy | 71.2% |
| Precision | 90.4% |
| Recall | 47.5% |
| Falsos positivos | 5.0% |

Es el motor por defecto: da menos falsas alarmas que el modelo ML y detecta menos.
En modo online se suman Tranco, WHOIS y VirusTotal; esas cifras no estan medidas.

---

## 10. Scripts Disponibles

### Construccion de Datos
```bash
# Dataset desde fuentes publicas, particion por dominio y conjuntos externos
python scripts/build_dataset.py

# Exportar los reportes de usuarios para revisarlos antes de reentrenar
python scripts/export_feedback_to_dataset.py
```

### Entrenamiento y Calibracion
```bash
# Entrenar el modelo ML, medirlo y guardarlo
python scripts/train_model.py

# Calibrar los pesos del motor heuristico (usa el motor real del backend)
python scripts/calibrate_heuristic_weights.py
```

### Evaluacion
```bash
# Motor heuristico en modo offline puro (metodologia del Capitulo IV)
python scripts/evaluate_offline.py test.csv
```

### Explicabilidad
```bash
# Por que el modelo dijo lo que dijo de una o varias URL: texto en consola y
# una imagen por URL en reports/explicabilidad/
python scripts/explicar_url.py https://mi-banco-verificar.online
```

### Pruebas del backend
```bash
cd backend
python -m pytest tests/ -q
```

---

## 11. Resultados de Pruebas

Modo offline, 14 de noviembre de 2026:

| URL | Heuristico | ML |
|-----|------------|----|
| https://www.google.com | 0 SAFE | 0 SAFE |
| https://www.bancolombia.com/personas | 0 SAFE | 0 SAFE |
| https://www.paypal.com/login | 0 SAFE | 13 LOW |
| https://pastebin.com/cpdmr6HZ | 10 LOW | 83 HIGH |
| https://bit.ly/free-gift | 32 MEDIUM | 100 HIGH |
| https://kutt.it/kms-activator | 37 MEDIUM | 100 HIGH |
| https://secure-paypal.xyz | 100 HIGH | 100 HIGH |
| https://amazon-gift-free.top | 100 HIGH | 100 HIGH |
| http://185.220.101.47/login | 100 HIGH | 100 HIGH |

---

## 12. Historial de Versiones

| Version | Fecha | Descripcion |
|---------|-------|-------------|
| 1.2.0 | 2026-01-19 | WHOIS verificacion + Crawler headless |
| 1.1.0 | 2026-01-18 | Modelo heuristico calibrado |
| 1.0.0 | 2026-01-10 | Dataset 6000 URLs + VirusTotal |
| 0.9.0 | 2026-01-08 | Integracion Tranco API |
| 0.8.0 | 2026-01-05 | App Flutter funcional |

---

## Seguridad

### Proteccion SSRF
- Bloquea IPs privadas (10.x, 172.16.x, 192.168.x)
- Bloquea localhost y variantes
- Bloquea metadata endpoints (AWS, GCP)
- Resolucion DNS segura

### Manejo de API Keys
- Almacenadas en `.env` (ignorado por git)
- Nunca en codigo fuente
- Plantilla en `.env.example`

### Rate Limiting
- `/analyze`: 30 requests/minuto por IP
- `/explain`: 30 requests/minuto por IP
- VirusTotal: 4 queries/minuto (plan gratuito)

### Privacidad
- `STORE_ANALYSES` esta **apagado por defecto** (`backend/app/core/config.py`):
  el backend analiza la URL y responde, pero no guarda el analisis en la base
  de datos. Solo se guarda si se activa a proposito con `STORE_ANALYSES=true`.
- `render.yaml` lo fija en `"false"` en produccion.
- Los reportes voluntarios (`/report`) envian solo el enlace, el tipo de
  amenaza y el comentario opcional.

---

## Marco Legal

- **Ley 1581/2012** - Proteccion de Datos Personales (Colombia)
- **Ley 1273/2009** - Delitos Informaticos (Colombia)
- **Principios UNESCO IA Etica** - Transparencia y explicabilidad

---

## Licencia

Proyecto de tesis - Universidad Manuela Beltran 2026

---

## Contacto

- **Repositorio:** [GitHub](https://github.com/samuelortizospina/alerta-link)
- **API Produccion:** https://alerta-link-api.onrender.com (Render, ver
  `render.yaml`). La direccion anterior, `alerta.mirrorhub.tech`, ya no existe.

---

**Ultima actualizacion:** 2026-12-03
