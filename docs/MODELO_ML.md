# El modelo de Machine Learning de ALERTA-LINK

> Que algoritmo es, como aprende, como decide, como se entreno, cuanto acierta
> y donde falla. Cifras medidas sobre el modelo desplegado
> (`backend/models/step1_baseline.pkl`, v4.0) el 14 de noviembre de 2026.
> Todas estan en `reports/model_metrics.json` y se regeneran con
> `python scripts/train_model.py`.

---

## 1. Que es (y que no es)

**No es una red neuronal. No tiene neuronas.**

Es un **Gradient Boosting de arboles de decision** (`GradientBoostingClassifier`
de scikit-learn 1.9.0). Si en la sustentacion preguntan "que tipo de neurona usa",
la respuesta correcta es: ninguna; es un ensamble de arboles.

| Pieza | Valor en el modelo desplegado |
|---|---|
| Algoritmo | Gradient Boosting (ensamble de arboles de regresion) |
| Arboles | 100, entrenados uno detras de otro |
| Profundidad maxima | 5 niveles (unas 30 hojas por arbol) |
| Preguntas totales | 2.886 nodos de decision |
| Tasa de aprendizaje | 0.1 |
| Funcion de perdida | log-loss (entropia cruzada binaria) |
| Entrada | 22 numeros calculados a partir del texto de la URL |
| Salida | una probabilidad entre 0 y 1 |
| Preprocesado | `StandardScaler` (no aporta nada a un modelo de arboles, pero no estorba) |

El modelo **nunca visita la pagina**. Solo mira la cadena de texto de la URL.

### El "otro" modelo

El sistema tiene dos motores independientes y la API usa el heuristico por defecto:

| | Motor heuristico (`model=heuristic`, el default) | Motor ML (`model=ml`) |
|---|---|---|
| Que es | Reglas escritas a mano, cada una con un peso | Gradient Boosting |
| Aprende de datos | Solo los pesos (calibrados con evolucion diferencial) | Si, todo |
| Archivo | `backend/models/heuristic_weights.json` | `backend/models/step1_baseline.pkl` |
| Codigo | `backend/app/services/heuristic_predictor.py` | `backend/app/services/predictor.py` |

---

## 2. Las 22 entradas

`backend/app/services/feature_extractor.py` convierte la URL en 22 numeros:

- **Tamano:** `url_length`, `domain_length`, `path_length`
- **Conteos:** `num_digits`, `num_hyphens`, `num_dots`, `num_subdomains`, `num_params`, `special_chars`
- **Proporciones:** `digit_ratio`, `entropy` (entropia de Shannon: que tan "aleatorio" se ve el texto)
- **Banderas 0/1:** `has_https`, `has_port`, `has_at_symbol`, `contains_ip`, `has_punycode`,
  `shortener_detected`, `paste_service_detected`, `tld_risk`, `excessive_subdomains`,
  `brand_impersonation`
- **Conteo acotado:** `has_suspicious_words` (0 a 5)

El mismo codigo calcula las entradas al construir el dataset y al atender una peticion:
no puede haber desfase entre entrenamiento y servicio.

---

## 3. Como aprende

Un arbol de decision es una cadena de preguntas de si/no sobre las entradas. El primer
arbol del modelo desplegado empieza asi:

```
path_length <= 15.5 ?
├── si -> has_https <= 0.5 ?  ...
└── no -> has_suspicious_words <= 0.5 ?  ...
```

Un solo arbol se equivoca mucho. **Boosting** consiste en entrenar muchos arboles en
fila, cada uno dedicado a corregir los errores del anterior:

1. Se parte de una prediccion fija: la proporcion de maliciosas del entrenamiento.
2. Para cada URL de entrenamiento se calcula el **error** (cuanto le falta a la
   prediccion actual para llegar a la etiqueta correcta). Tecnicamente es el gradiente
   de la log-loss, de ahi "gradient" boosting.
3. Se entrena un arbol pequeno cuyo unico trabajo es **predecir ese error**.
4. Se suma el arbol al modelo, pero multiplicado por 0.1 (la tasa de aprendizaje),
   para corregir despacio y no sobreajustar.
5. Se repite 100 veces.

Cada arbol elige sus preguntas probando todos los cortes posibles de las 22 entradas y
quedandose con el que mas reduce el error. Nadie le dice que mirar: lo descubre de los
datos. **Por eso aprende exactamente lo que los datos le ensenen, sea verdad o no**
(la seccion 8 cuenta lo que paso cuando los datos estaban mal).

Diferencia con una red neuronal: una red ajusta pesos numericos de neuronas con
retropropagacion; aqui no hay pesos ni capas, hay preguntas con umbrales.

---

## 4. Como decide

### 4.1 El modelo puro

Para una URL nueva:

1. Se normaliza (minusculas, sin fragmento, sin barra final) y se calculan sus 22 numeros.
2. La URL baja por los 100 arboles; cada uno devuelve un numero pequeno, positivo
   ("mas maliciosa") o negativo ("mas legitima").
3. Se suman los 100 numeros, cada uno multiplicado por 0.1, mas la prediccion inicial.
4. Esa suma pasa por la funcion sigmoide y queda entre 0 y 1: la **probabilidad de
   que sea maliciosa**.

### 4.2 Lo que hace el endpoint `model=ml` (no es ML puro)

`predictor.predict()` mezcla esa probabilidad con reglas:

```
ml_score        = probabilidad x 100
heuristic_score = suma de pesos de las senales activadas (IP, punycode, marca...)
score           = max(ml_score, heuristic_score) + boost por senales criticas
```

Despues ajusta:

- dominio en Tranco o en la lista local de confianza: resta entre 30 y 50 puntos
  (no aplica a plataformas de hosting ni acortadores);
- VirusTotal, si esta activo y el caso es dudoso: suma 20-70 si lo detectan, resta 30
  si mas del 80% de motores lo dan por limpio.

Y traduce a nivel: 0 = SAFE, 1-30 = LOW, 31-70 = MEDIUM, 71+ = HIGH.

---

## 5. Con que datos se entreno

`scripts/build_dataset.py` construye el dataset desde fuentes publicas:

| Clase | Fuente | Filas | Forma |
|---|---|---|---|
| Legitima (0) | PhiUSIIL (UCI), etiqueta corregida | 9.994 | portadas: `https://www.sitio` |
| Legitima (0) | Enlaces externos citados en Wikipedia (es, en, pt, fr, de) | 9.971 | URLs con ruta |
| Maliciosa (1) | PhiUSIIL (UCI), etiqueta corregida | 19.963 | phishing real, de todas las formas |

Total: **39.928 URLs**, mitad y mitad.

Decisiones, y por que:

- **Etiqueta de PhiUSIIL invertida de forma explicita.** En PhiUSIIL 1 = legitima; en
  este proyecto 1 = maliciosa. El script invierte y comprueba los conteos publicados
  por UCI (134.850 / 100.945); si no cuadran, se detiene.
- **Legitimas con ruta de otra fuente.** Las 134.850 legitimas de PhiUSIIL son todas
  portadas sin ruta. Entrenando solo con ellas el modelo aprende "tiene ruta =
  phishing" y marcaria cualquier articulo de prensa.
- **Misma normalizacion que produccion** (`normalize_url`). Ninguna diferencia de
  formato entre fuentes, como la barra final, puede servir de pista.
- **Variantes de las portadas legitimas:** al 30% se le quita `www.` y al 15% se le
  pone `http`. Es el mismo sitio y la etiqueta no cambia.
- **Como mucho 3 URLs por dominio** (2 en phishing), para que ningun sitio domine.
- **Particion 60/20/20 por dominio registrable** (Public Suffix List, incluida la
  seccion privada). Ningun dominio aparece en dos splits: 21.564 dominios en train,
  7.189 en validacion y 7.188 en test.

Conjuntos **externos**, con los que nunca se entrena (`datasets/external/`):

| Archivo | Que es | Filas |
|---|---|---|
| `phish_phishingdb.csv` | Phishing de Phishing.Database: otra fuente y otra epoca | 1.641 |
| `legit_iscx.csv` | URLs benignas del corpus ISCX-URL2016 | 2.057 |
| `sanity_urls.csv` | 30 URLs reales conocidas + 13 ejemplos de phishing construidos | 43 |

---

## 6. Como se entreno

`scripts/train_model.py`:

1. Entrena tres candidatos sobre train, con validacion cruzada de 5 pliegues por dominio.
2. Elige el de mejor F1 sobre validacion. El test no interviene.

   | Candidato | CV por dominio | F1 en validacion |
   |---|---|---|
   | Regresion Logistica | 82,6% | 0,825 |
   | Random Forest | 88,3% | 0,878 |
   | **Gradient Boosting** | **88,7%** | **0,881** |

3. Mide una sola vez sobre test.
4. Guarda el `.pkl` e imprime su hash SHA-256. El backend se niega a cargar un archivo
   cuyo hash no coincida con `AUTHORIZED_MODEL_HASH` (proteccion contra pickles
   manipulados). `backend/requirements.txt` fija `scikit-learn==1.9.0`: el `.pkl` solo
   carga con la version con que se guardo.

---

## 7. Cuanto acierta y donde falla

### Test: 7.986 URLs de dominios que el modelo nunca vio

| Metrica | Valor |
|---|---|
| Accuracy | **88,6%** |
| Precision | 88,3% |
| Recall | 89,1% |
| F1 | 0,887 |
| ROC-AUC | 0,944 |

Matriz de confusion: TN 3.520, FP 473, FN 436, TP 3.557.

### Por tipo de URL

| Grupo del test | Filas | Acierto |
|---|---|---|
| Legitima, con ruta (Wikipedia) | 2.018 | 94,8% |
| Legitima, portada `https://www.` | 1.111 | 93,9% |
| Legitima, portada sin `www.` | 580 | 97,2% |
| **Legitima, portada con `http://`** | 284 | **0,0%** |
| Maliciosa, portada | 3.086 | 92,5% |
| Maliciosa, con ruta | 907 | 77,3% |

### Fuera de sus fuentes

| Conjunto externo | Filas | Resultado |
|---|---|---|
| Phishing de Phishing.Database | 1.641 | detecta el **75,4%** |
| Legitimas de ISCX-URL2016 | 2.057 | acepta el **89,8%** |

Esta es la medida mas realista de lo que hara con enlaces nuevos: unos 13 puntos por
debajo del test en deteccion de phishing.

### Lista fija de URLs reales (`sanity_urls.csv`)

Modelo puro: 24 de 30 legitimas bien y 12 de 13 maliciosas bien. Con el sistema
completo, en modo offline:

| Motor | Legitimas sin alerta | Maliciosas con alerta |
|---|---|---|
| Endpoint `ml` | 26 / 30 | 13 / 13 |
| Endpoint `heuristic` | 30 / 30 | 11 / 13 |

### Limites conocidos

1. **Toda portada legitima escrita con `http://` sale como maliciosa** (0 de 284 en
   test; `http://www.unal.edu.co` da riesgo 73 por el endpoint `ml`). El 36% del
   phishing de PhiUSIIL tiene exactamente la forma `http://www.dominio`, y con solo el
   texto de la URL no hay como distinguirlos.
2. **Paginas de inicio de sesion legitimas:** `accounts.google.com/signin`,
   `login.microsoftonline.com` y `www.netflix.com/co/login` salen MEDIUM por el
   endpoint `ml`, incluso con el descuento de la lista de confianza. Sus palabras
   (`signin`, `login`, `account`) son las mismas que usa el phishing, y las legitimas
   de entrenamiento casi no traen paginas de login.
3. **Phishing sin pistas en el texto** (`premios-clientes2026.com/reclamar/formulario`):
   el modelo puro le da 0,46. Un modelo que solo lee la URL no puede hacer mas; para
   eso estan WHOIS (dominio recien registrado), VirusTotal y el crawler.
4. **De que vive:** `path_length` (19,1 puntos de accuracy al barajarla) y `has_https`
   (14,6) siguen siendo las entradas con mas peso; despues `domain_length` (5,5) y
   `digit_ratio` (4,9). `paste_service_detected` no se usa nunca.
5. **Las legitimas con ruta vienen de una sola fuente** (citas de Wikipedia: prensa,
   instituciones, academia). Paginas de comercio o de aplicaciones estan poco
   representadas.

### Motor heuristico, recalibrado sobre el mismo dataset

`scripts/calibrate_heuristic_weights.py` busca la maxima deteccion sin pasar de 5% de
falsos positivos (con topes de 10%, 15% y 20% la deteccion solo subia de 48,5% a 49,4%).

| Medicion (modo offline) | Motor heuristico | Modelo ML |
|---|---|---|
| Accuracy en test | 71,2% | 88,6% |
| Phishing detectado en test | 47,5% | 89,1% |
| Falsos positivos en test | 5,0% | 11,8% |
| Phishing externo detectado | 66,6% | 75,4% |
| Legitimas externas aceptadas | 81,8% | 89,8% |

El heuristico, que es el motor por defecto, es mas prudente (menos falsas alarmas) y
detecta la mitad. En modo online ambos suman Tranco, WHOIS y VirusTotal; esas cifras no
se han medido aqui.

---

## 8. Que estaba mal antes (modelo v3.0, hasta el 14 de noviembre de 2026)

El modelo anterior publicaba 95,9% de accuracy y marcaba `https://www.bancolombia.com`
con riesgo 92 (HIGH). Tres causas encadenadas:

1. **Etiquetas cruzadas.** PhiUSIIL define 1 = legitima y se cargo como 1 = maliciosa:
   `scripts/train_model_v2.py` (commit anterior a `8e1786f`) hacia
   `phishing_df = df[df['label'] == 1]`. En el dataset habia 502 sitios legitimos
   (`cinema.de`, `kearney.com`) etiquetados como maliciosos, y phishing evidente
   (`eki-net-jp18.top/index.php`) etiquetado como legitimo.
2. **El formato delataba la clase.** Entre las URLs https, las que no tenian barra final
   eran 79,8% "maliciosas" y las que la tenian 0,6%. El modelo decidia por la barra:
   `https://www.google.com` daba 0,87 y `https://www.google.com/` daba 0,01.
3. **El backend quita la barra final** al normalizar, asi que en produccion toda
   portada https caia del lado "malicioso".

El 95,9% media cuanto coincidia el modelo con esas etiquetas, no deteccion de phishing.
La auditoria que encontro los sintomas esta en
[METODOLOGIA_DATASET.md](METODOLOGIA_DATASET.md).

`backend/tests/test_model_sanity.py` impide que vuelva a pasar: comprueba URLs reales
con los dos motores y que la barra final no cambie el veredicto.

---

## 9. Scripts

El flujo completo, en orden:

```bash
python scripts/build_dataset.py                 # fuentes -> datasets/splits + externos
python scripts/train_model.py                   # entrena, mide, guarda el .pkl e imprime el hash
#   -> copiar el hash en AUTHORIZED_MODEL_HASH (backend/app/services/predictor.py)
python scripts/calibrate_heuristic_weights.py   # pesos del motor heuristico
python scripts/evaluate_offline.py test.csv     # mide el motor heuristico
cd backend && python -m pytest tests/ -q        # incluye las pruebas de cordura
```

| Script | Funcion |
|---|---|
| `scripts/build_dataset.py` | Construye el dataset y los conjuntos externos |
| `scripts/train_model.py` | Entrena, compara, mide y guarda el modelo |
| `scripts/calibrate_heuristic_weights.py` | Calibra los pesos del motor heuristico usando el motor real |
| `scripts/evaluate_offline.py` | Mide el motor heuristico en modo offline |
| `scripts/export_feedback_to_dataset.py` | Exporta los reportes de usuarios para revisarlos antes de reentrenar |

Borrados el 14 de noviembre de 2026 (recuperables desde git):

| Script | Por que |
|---|---|
| `build_dataset.py` (version anterior) | Sus carpetas de entrada no existian, no calculaba features y cargaba PhiUSIIL con la etiqueta al reves. Reescrito |
| `ml_evaluation_complete.py` | Entrenaba con `in_tranco` (la etiqueta disfrazada de feature) y regeneraba el informe de metricas perfectas |
| `fetch_virustotal_data.py` | Anadia filas directamente a `train.csv` despues de hecho el split |
| `rebuild_splits.py`, `train_model_v3.py` | Repartian y entrenaban el dataset antiguo. Sustituidos por los dos primeros de la tabla |

`build_clean_splits.py` (auditoria del dataset antiguo) se movio a
`reports/auditoria_dataset/`, junto a los modulos de los que depende.

## Ver por qué el modelo decidió algo

Toda la explicabilidad está en un solo archivo, `backend/app/services/explicacion.py`, organizado en tres preguntas:

| Pregunta | Dónde | Qué devuelve |
|---|---|---|
| ¿Qué mira el modelo? | `NOMBRES` | Las 22 características con su nombre en español |
| ¿Qué pesa más en general? | `importancia_global()` | Cuánta exactitud se pierde al desordenar cada característica |
| ¿Por qué dijo esto de esta URL? | `explicar(url, ...)` | Cuántos puntos de probabilidad sube o baja cada característica, comparada con su valor típico |

El aporte de una característica se calcula con una pregunta concreta al modelo: "si esta URL tuviera el valor típico en esta característica, ¿cuánto cambiaría la probabilidad?". Por eso cada aporte se puede comprobar a mano (`backend/tests/test_explicacion.py` lo hace).

**Desde la API:** `POST /explain` con `{"url": "..."}` devuelve la probabilidad, los aportes, una frase de resumen y la importancia global.

**En imagen:**

```powershell
python scripts/explicar_url.py https://mi-banco-verificar.online
```

Genera en `reports/explicabilidad/` una imagen con cuatro paneles: por qué esta URL, cómo se forma la probabilidad árbol por árbol (el modelo son 100 árboles que se suman), las preguntas que el primer árbol le hace a la URL en unidades reales, y qué pesa más en general.
