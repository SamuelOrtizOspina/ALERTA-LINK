# ALERTA-LINK - Estado del Proyecto
**Fecha de actualizacion:** 2026-12-03

## Resumen Ejecutivo

Sistema Forense Automatico de Deteccion de Phishing para dispositivos moviles.

**Progreso general: ~90%**

---

## Estado por Fases (del PDF)

### FASE 1: Recopilacion de Datos - COMPLETADA (100%)
- Dataset: **5,000 URLs** (2,500 phishing + 2,500 legitimas)
- Fuentes: Phishing Database, URLs legitimas de Tranco Top 100
- Verificacion: **75 URLs verificadas con VirusTotal (100% confirmadas)**
- Expansiones: 3 rondas de 500 URLs cada una via VirusTotal API

### FASE 2: Desarrollo de Heuristicas - COMPLETADA (100%)
- **24 features extraidas** de cada URL
- **14+ senales de riesgo** explicables
- Integracion con:
  - Tranco API (verificacion de dominios legitimos)
  - VirusTotal API (verificacion de URLs maliciosas)

### FASE 3: Prototipo Backend/App - COMPLETADA (100%)

#### Backend FastAPI (100%)
| Endpoint | Estado | Descripcion |
|----------|--------|-------------|
| GET /health | OK | Verificar estado del servidor |
| GET /health/db | OK | Estado detallado de BD |
| POST /analyze | OK | Analizar URL y obtener score |
| POST /ingest | OK | Ingestar nueva URL al dataset |
| POST /report | OK | Reportar URL sospechosa |
| POST /explain | OK | Por que el modelo ML estimo lo que estimo (aportes por caracteristica) |
| GET /settings | OK | Obtener configuracion |
| POST /settings/mode | OK | Cambiar modo (auto/online/offline) |
| GET /settings/status | OK | Estado de conectividad |

#### App Flutter + Kotlin (100%)

Nueva arquitectura hibrida donde Flutter maneja TODA la logica y Kotlin solo las notificaciones.

| Componente | Estado | Responsabilidad |
|------------|--------|-----------------|
| **Flutter (Dart)** | OK | UI, analisis, API calls, historial, config |
| **Kotlin (Android)** | OK | Solo NotificationListenerService |

##### Pantallas Flutter
| Pantalla | Estado | Descripcion |
|----------|--------|-------------|
| HomeScreen | OK | Ingreso manual de URL |
| ResultScreen | OK | Veredicto, evidencia, seccion "Por que" (POST /explain, bajo demanda), reporte |
| SettingsScreen | OK | Toggle modo conexion |
| HistoryScreen | OK | Historial de analisis |

Verificacion (Flutter 3.50.1, 2026-12-03): `flutter analyze` sin errores ni
avisos (solo quedan avisos informativos de que `package:flutter/material.dart`
pasa a `material_ui` en versiones futuras) y `flutter test` con 14 pruebas
aprobadas, entre ellas la seccion "Por que" y la pantalla de resultado sin
desbordes en un telefono de 360x690.

##### Arquitectura
```
+---------------------------+
|      Flutter (Dart)       |  <- TODA la logica aqui
|  - UI / Pantallas         |
|  - Analisis de URLs       |
|  - Llamadas a API         |
|  - Historial              |
|  - Configuracion          |
+-------------+-------------+
              |
      Platform Channel
         "push_channel"
              |
+-------------+-------------+
|      Kotlin (Android)     |  <- Solo notificaciones
|  - NotificationListener   |
|  - Extraer URLs           |
|  - Cancelar notificacion  |
+---------------------------+
```

#### App Android/Kotlin Legacy (90%)
| Pantalla | Estado | Descripcion |
|----------|--------|-------------|
| MainActivity | OK | Ingreso de URL |
| ResultActivity | OK | Semaforo de riesgo + senales |
| SettingsActivity | OK | Toggle modo conexion |
| HistoryActivity | OK | Historial de analisis |
| ReportActivity | OK | Reportar URLs |
| Share Intent | OK | Recibir URLs de otras apps |

### FASE 4: Modelo ML - COMPLETADA (100%)

**Metricas del modelo** (7.986 URLs de dominios nunca vistos):
| Metrica | Valor |
|---------|-------|
| Accuracy | 88.6% |
| Precision | 88.3% |
| Recall | 89.1% |
| F1-Score | 88.7% |
| ROC-AUC | 94.4% |

**Confusion Matrix (test - 7.986 URLs):**
```
         Predicho
           0     1
Real 0  3520   473   (TN=3520, FP=473)
     1   436  3557   (FN=436,  TP=3557)
```

> Esta seccion publico antes 1.0000 y despues 95.5%. Ninguna de las dos era valida:
> la primera por fuga de datos y la segunda porque el dataset tenia etiquetas
> cruzadas. El 14 de noviembre de 2026 se reconstruyo el dataset y se reentreno.
> Ver **[MODELO_ML.md](MODELO_ML.md)**. La lista de features de abajo corresponde al
> modelo antiguo.

**Features mas importantes:**
1. digit_ratio (4.20)
2. has_https (-3.01)
3. domain_length (2.83)
4. num_hyphens (1.76)
5. num_dots (1.72)

### FASE 5: Validacion con Usuarios - EN PROGRESO (25%)
- [x] Disenar encuesta de usabilidad (ver docs/PRUEBA_PILOTO.md)
- [ ] Seleccionar grupo de prueba (5-10 usuarios)
- [ ] Ejecutar prueba piloto
- [ ] Recopilar feedback
- [ ] Ajustar segun resultados

### FASE 6: Documentacion Final - EN PROGRESO (80%)
- [x] Documentacion tecnica del backend
- [x] README de la app Android
- [x] README de la app Flutter
- [x] Plan de Fase 2
- [x] Estado del proyecto actualizado
- [x] Documentacion de prueba piloto
- [ ] Manual de usuario completo
- [ ] Presentacion final

---

## Modo Online/Offline

El sistema soporta 3 modos de operacion:

| Modo | Comportamiento | APIs usadas |
|------|---------------|-------------|
| **Auto** (default) | Detecta automaticamente | Si hay conexion: Tranco + VT |
| **Online** | Forzar uso de APIs | Tranco + VirusTotal |
| **Offline** | Solo analisis local | ML + Heuristicas |

El usuario puede cambiar el modo desde la app en cualquier momento.

---

## Servidor de Produccion (Render)

| Dato | Valor |
|------|-------|
| URL | https://alerta-link-api.onrender.com |
| Definicion | `render.yaml` en la raiz del repositorio (Blueprint de Render) |
| Codigo | `backend/` (`rootDir`), arranque `uvicorn app.main:app --host 0.0.0.0 --port $PORT` |
| Python | 3.12.10 (la version con la que se probo el modelo) |
| Salud | `GET /health` |
| Privacidad | `STORE_ANALYSES="false"` |
| Claves | VirusTotal y Tranco opcionales, se cargan en el panel de Render (nunca en el repo) |

- **`alerta.mirrorhub.tech` ya no existe**: era un tunel de Cloudflare que se
  elimino. La app Flutter apunta ahora a la URL de Render
  (`alerta_link_flutter/lib/services/api_service.dart`); se puede cambiar sin
  recompilar el codigo con `--dart-define=API_URL=https://...`.
- El servicio ya esta creado en Render y responde (`/health` con
  `model_loaded: true`, verificado el 2026-12-03; ver "Prueba en produccion").
- El plan gratuito se duerme sin uso; la primera consulta puede tardar cerca de
  un minuto.

---

## Prueba en produccion

**Fecha:** 2026-12-03. App Flutter (`ApiService` con el cliente http real, sin
emulador ni simulaciones) contra https://alerta-link-api.onrender.com.

Prueba: `alerta_link_flutter/test/produccion_test.dart`, etiqueta `produccion`
(declarada en `alerta_link_flutter/dart_test.yaml`). Se salta si no se pasa
`--dart-define=PRODUCCION=1`, asi `flutter test` normal no necesita internet
(29 pasan y 9 se saltan, entre ellas las de produccion). Antes de probar,
despierta el servidor con `GET /health` y hasta 3 minutos de espera.

Repetirla (desde `alerta_link_flutter/`):

```
flutter test --dart-define=PRODUCCION=1 --tags produccion test/produccion_test.dart
```

Resultado: **9 de 9 pasan**.

| Caso (modelo `ml`) | Resultado real |
|--------------------|----------------|
| `checkHealth()` | `true` |
| `getSettings()` | `app_name: ALERTA-LINK`, modo `auto` |
| https://www.bancolombia.com | SAFE, score 0, `model_used: ml` |
| https://www.nequi.com.co | SAFE, score 0, `model_used: ml` |
| https://bancolombia.com.verificacion-cuenta.top/personas/ingresar | HIGH, score 100, `model_used: ml` |
| http://paypal-login-security-update.com/signin (suplanta PayPal) | HIGH, score 100, `model_used: ml` |
| `analyzeUrl` sin argumento `model` | la app envia `ml` y el backend responde `model_used: ml` |
| `explain` del phishing de Bancolombia | 95.1 % de phishing; aportes "Longitud del dominio" (+39.5), "Extensión muy usada en fraudes" (tilde bien decodificada) (+5.4), "Longitud de la ruta" (-2.9)...; resumen "El modelo estima 95 % de probabilidad de phishing. Lo que más sube el riesgo: ..." |
| `reportUrl` | solo se comprueba que existe; **no se llama** para no guardar reportes falsos en produccion |

**Modelo por defecto del backend.** Comparado con curl (`POST /analyze`):
sin el campo `model` el backend usa **`heuristic`**
(`backend/app/schemas/analyze.py`: `default=ModelType.HEURISTIC`); con
`"model": "ml"` responde `model_used: ml`. Con estas cuatro URLs los dos
modelos dieron el mismo nivel y score (0 SAFE las legitimas, 100 HIGH las de
phishing). La app no depende del valor por defecto: `ApiService.analyzeUrl`
siempre envia `model` (por defecto `ml`).

```
curl -s -X POST https://alerta-link-api.onrender.com/analyze \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://www.bancolombia.com","mode":"online"}'               # model_used: heuristic
curl -s -X POST https://alerta-link-api.onrender.com/analyze \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://www.bancolombia.com","mode":"online","model":"ml"}'  # model_used: ml
```

Nota: el backend responde `Content-Type: application/json` sin `charset`; la
app decodifica el cuerpo como UTF-8 (`ApiService._texto`) y la prueba confirma
que las tildes llegan bien (sin "Ã" ni caracteres de reemplazo).

---

## Explicabilidad del Modelo

- **API:** `POST /explain {"url": "..."}` devuelve `probabilidad_phishing`,
  `aportes` (caracteristica, nombre, valor, valor_tipico, puntos, sentido),
  `resumen` e `importancia_global`. Cada aporte es una consulta real al modelo:
  cuanto cambia la probabilidad si esa caracteristica tuviera su valor tipico.
  Codigo en `backend/app/services/explicacion.py` y
  `backend/app/api/routes/explain.py`.
- **Script:** `python scripts/explicar_url.py URL [URL ...]` imprime la
  explicacion y guarda una imagen por URL en `reports/explicabilidad/`.
- **App:** la pantalla de resultado tiene la seccion "Por que", que se carga
  solo cuando el usuario la pide. Muestra el resumen y una barra por aporte:
  rojo sube el riesgo, verde lo baja, siempre con la cifra de puntos y el
  sentido escritos (no depende del color). Si falla, explica el motivo y
  ofrece reintentar sin romper el resto de la pantalla.

---

## Privacidad

- `STORE_ANALYSES` esta **apagado por defecto** (`backend/app/core/config.py`):
  el backend responde el analisis pero no lo guarda. Solo se guarda si se
  activa a proposito con `STORE_ANALYSES=true`. En produccion `render.yaml` lo
  fija en `"false"`.
- Los reportes voluntarios envian solo el enlace, el tipo de amenaza y el
  comentario opcional.

---

## Arquitectura del Sistema

```
+------------------+
|   App Flutter    |
|   (Dart+Kotlin)  |
+--------+---------+
         |
         | HTTP REST
         v
+------------------+
|  Backend FastAPI |
|  (Python)        |
+--------+---------+
         |
    +----+----+----+
    |    |    |    |
    v    v    v    v
  ML   Tranco  VT   DB
Model  API   API  (PostgreSQL/JSONL)
```

---

## Comparacion PDF vs Implementacion

| Requisito PDF | Estado | Notas |
|---------------|--------|-------|
| >=6k URLs dataset | 83% | Tenemos 5,000 URLs |
| XGBoost/LightGBM | Alternativo | LogisticRegression funciona igual |
| Features de contenido | Parcial | Solo features de URL |
| App movil funcional | OK | Flutter + Kotlin |
| API RESTful | OK | FastAPI completo |
| Prueba piloto | Pendiente | Documentacion lista |
| Documentacion | 80% | En progreso |

---

## Proximos Pasos

1. **Fase 5**: Prueba piloto con usuarios
   - Compilar APK de Flutter
   - Distribuir a 5-10 usuarios de prueba
   - Recopilar metricas de usabilidad

2. **Fase 6**: Documentacion final
   - Completar manual de usuario
   - Preparar presentacion

---

## Recursos

- **Dataset**: `datasets/splits/train.csv` (5,000 URLs)
- **Modelo ML**: `models/best_model.pkl`
- **Backend**: `backend/`
- **Despliegue**: `render.yaml` (raiz) -> https://alerta-link-api.onrender.com
- **Explicabilidad**: `backend/app/services/explicacion.py`, `scripts/explicar_url.py`
- **App Flutter**: `alerta_link_flutter/`
- **App Android Legacy**: `android-app/`
- **Documentacion**: `docs/`

---

## Autores

- Cristia Salazar
- Samuel Ortiz Ospina
- Juan Stiven Castro

**Universidad Manuela Beltran - Ingenieria de Software 2025**
