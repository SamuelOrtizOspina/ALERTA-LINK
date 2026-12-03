# Metodologia del dataset y metricas honestas

> Auditoria del dataset de entrenamiento, reconstruccion de los splits y medicion
> del modelo sobre particiones disjuntas por dominio.
>
> Fecha de la medicion: **12 de noviembre de 2026**.
> Artefactos: `reports/auditoria_dataset/`, `datasets/splits_clean/`, `reports/honest/`.

---

> ## Correccion del 14 de noviembre de 2026
>
> Este documento concluia que el 95,5% era una cifra defendible. **No lo es.**
> Dos dias despues se encontro la causa de la contaminacion que aqui solo se describia
> por sus sintomas (secciones 2.3 y 2.4): el dataset PhiUSIIL usa la convencion
> 1 = legitima y se cargo sin invertir. Las dos clases estan contaminadas con la
> contraria de forma sistematica.
>
> Consecuencias sobre lo que sigue:
>
> - El 95,5% mide coincidencia con etiquetas equivocadas, no deteccion de phishing.
> - La comprobacion "el numero no se apoya en las filas dudosas" (seccion 4) no vale:
>   las 743 filas "no cuestionadas" tambien contienen etiquetas invertidas que los
>   criterios de la auditoria no detectaban.
> - El "peor caso de 91,4%" (seccion 5) tampoco: suponia 55 errores en test y son
>   muchos mas.
>
> Siguen siendo validas las mediciones de fuga por feature, por dominio y de
> redundancia (secciones 2.1, 2.2, 2.5).
>
> **Este documento describe el dataset ANTIGUO, que ya no se usa.** El mismo dia se
> reconstruyo desde las fuentes con `scripts/build_dataset.py` y se reentreno el
> modelo. El dataset, el modelo y las cifras vigentes estan en
> **[MODELO_ML.md](MODELO_ML.md)**. `datasets/splits_clean/`, `reports/honest/` y
> `reports/auditoria_dataset/` quedan como evidencia de la auditoria.

---

## 1. Por que existe este documento

Hasta esta auditoria el repositorio publicaba tres cifras distintas del mismo modelo,
y ninguna era defendible:

| Donde | Cifra publicada | Que pasaba |
|---|---|---|
| `docs/TRAINING_STEP1.md` | Accuracy 1.0000, ROC-AUC 1.0000 | Entrenado con `in_tranco`, que es la etiqueta disfrazada de feature |
| `docs/ESTADO_PROYECTO.md` | Accuracy 1.0000, matriz de confusion perfecta | La misma corrida |
| `README.md` | Accuracy 95.9% "sin fuga de datos" | Se quitaron las dos features con fuga, pero el split seguia compartiendo dominios entre train y test |

Un 1.0000 en deteccion de phishing no es un buen resultado: es el aviso de que el modelo
encontro un atajo. El 95.9% ya era un numero razonable, pero estaba medido sobre una
particion donde buena parte del test ya se habia visto en train.

Este documento deja una sola cifra, con el metodo con el que se obtuvo y con lo que
todavia no se ha arreglado.

---

## 2. Lo que estaba mal, medido

### 2.1 Fuga por feature

`in_tranco` separa las clases por si sola: las **2.100 filas** con `in_tranco=1` son
label=0, sin una sola excepcion. Y `tranco_rank` es estadisticamente compatible con
`random.uniform(0.5, 1.0)`: no es un ranking real.

Las dos columnas se eliminan. **No se pueden recalcular** sin red ni un snapshot de
Tranco en el repositorio, asi que el modelo honesto trabaja con 22 features, no 24.

### 2.2 Fuga por dominio entre splits

El split original reparte por URL, no por dominio. Resultado: el mismo dominio
registrable aparece en train y en test, y el modelo lo reconoce en vez de generalizar.

La magnitud depende de que se llame "dominio", y conviene decirlo asi en vez de elegir
el numero que mas convenga:

| Criterio | Filas de test con dominio ya visto en train |
|---|---|
| Dominio registrable (eTLD+1) | 27,6% - 36,9% segun la tabla de sufijos usada |
| Plataforma (dos ultimas etiquetas) | 45,6% |
| eTLD+1 excluyendo IP literales | 27,9% |

Un hallazgo previo del equipo hablaba de 40,5%. Cae dentro de ese abanico: la diferencia
es la definicion de dominio y el trato de las IP, no una contradiccion. **Con cualquiera
de los criterios, el split original no es disjunto por dominio.**

### 2.3 La clase maliciosa esta contaminada

**852 de 3.000 filas label=1 (28,4%)** no son phishing:

| Cubo | Filas | Que es |
|---|---|---|
| `B_PORTADA` | 501 | Portada de un sitio corriente (`https://www.X` sin ruta) |
| `A_FEED` | 199 | La pagina del agregador URLhaus, no la URL maliciosa |
| `D_PAYLOAD` | 115 | Descarga de binario: malware, no phishing |
| `C_EJERCICIO` | 37 | Clon de practica de desarrollo web |

Las 199 de `A_FEED` son el caso mas claro: todas son `urlhaus.abuse.ch/url/N`. El modelo
no aprendia a detectar phishing con ellas, aprendia a reconocer un dominio.

### 2.4 La clase legitima tambien

**1.213 de 3.000 filas label=0 (40,4%)** cumplen algun criterio de sospecha. De esas,
**146 son evidencia dura** (typosquatting, marca ajena, dominio que aparece como
malicioso en la otra clase, ofuscacion) y las otras 1.067 son contextuales, sobre todo
hosting gratuito.

| Criterio | Filas |
|---|---|
| `C1_hosting_gratuito` | 810 |
| `C3_tld_abuso` | 333 |
| `C4_marca_ajena` | 114 |
| `C5_ruta_credenciales` | 72 |
| `C2_typosquat` | 27 |
| `C7_ofuscacion` | 11 |
| `C6_dominio_en_label1` | 1 |

La distincion importa: hosting gratuito **no** es sinonimo de phishing, y por eso esas
filas se marcan en vez de borrarse. Las 146 duras si son, muy probablemente, etiquetas
equivocadas.

### 2.5 Redundancia

No hay duplicados exactos. Normalizando la URL (minusculas, sin `www`, sin barra final,
sin parametros) aparecen **70 grupos / 102 filas sobrantes**, de las cuales **25 filas de
test tienen gemelo en train**. Ademas hay **128 familias de casi-duplicados** (685 filas,
11,4%) que solo cambian en los digitos.

---

## 3. Como se reconstruyo el dataset

`scripts/build_clean_splits.py` parte de `datasets/splits/*.csv` y **no modifica el
original**. Semilla 42, proporciones 60/20/20, todo determinista.

1. **Control.** Se recalculan los criterios de la auditoria y se comprueba que coinciden
   fila a fila con los que ella reporto, antes de tocar nada.
2. **Deduplicacion** por URL normalizada: 6.000 -> 5.898 filas. Cero grupos con etiquetas
   contradictorias.
3. **Descarte del feed**: fuera las 199 filas de `urlhaus.abuse.ch`. Quedan 5.699.
4. **Marcado, no borrado.** Se anade `revision_requerida` a las 1.206 filas label=0
   sospechosas y a las 653 label=1 contaminadas que quedan. **Las etiquetas no se
   corrigen**: esa decision es del autor, a mano.
5. **Particion por dominio registrable**, no por URL. Heuristica greedy determinista
   estilo `StratifiedGroupKFold`: los grupos van de mayor a menor, cada uno al split que
   deja menor dispersion de la cuota por clase. 3.911 dominios, de los cuales 3.535 son
   de una sola fila.
6. **Verificacion.** Se comprueba que no queda nada compartido.

Resultado:

| Split | Filas | label=0 | label=1 | Dominios | Marcadas |
|---|---|---|---|---|---|
| train | 3.420 | 1.745 | 1.675 | 2.347 | 1.093 |
| val | 1.140 | 582 | 558 | 782 | 370 |
| test | 1.139 | 581 | 558 | 782 | 396 |

**Solape entre splits: cero.** Ni dominios, ni URLs exactas, ni URLs normalizadas.

---

## 4. Metricas honestas

GradientBoosting (100 arboles, profundidad 5, lr 0.1), 22 features, entrenado sobre
`datasets/splits_clean/train.csv` y medido sobre el test disjunto.

> Nota de implementacion: `sklearn` no esta instalado en este interprete, asi que el
> entrenamiento usa una reimplementacion en numpy (`reports/honest/gb_numpy.py`). El
> script equivalente para sklearn esta en `reports/honest/train_honest_sklearn.py` y
> deberia reproducir cifras muy parecidas, no identicas.

### Test held-out (1.139 filas, 782 dominios, ninguno visto en train)

| Metrica | Valor |
|---|---|
| Accuracy | **95,5%** |
| Precision | 94,4% |
| Recall | 96,6% |
| F1 | 95,5% |
| ROC-AUC | 97,9% |

Matriz de confusion: TN 549, FP 32, FN 19, TP 539.

### Validacion cruzada por grupos de dominio (5 pliegues)

| Metrica | Media | Desviacion | Min | Max |
|---|---|---|---|---|
| Accuracy | 95,8% | 0,9 pp | 94,3% | 96,6% |
| Precision | 93,8% | 1,8 pp | 91,6% | 96,4% |
| Recall | 97,6% | 1,5 pp | 95,6% | 99,4% |
| ROC-AUC | 98,0% | 0,3 pp | 97,5% | 98,3% |

Fuga de dominio en los cinco pliegues: **0**.

### Cuanto inflaba la fuga

La misma validacion cruzada hecha al azar en vez de por dominio da 96,5%. La diferencia
es de **0,64 puntos porcentuales**. Es menos de lo que se temia: el modelo no vivia del
atajo de dominio.

### El numero no se apoya en las filas dudosas

Esta es la comprobacion que mas vale la pena:

| Estrato del test | Filas | Accuracy |
|---|---|---|
| Test completo | 1.139 | 95,5% |
| **Solo filas cuya etiqueta nadie cuestiona** | **743** | **95,7%** |
| Filas marcadas para revision | 396 | 95,2% |

Si el 95,5% se sostuviera sobre las etiquetas dudosas, al quitarlas se desplomaria. No se
mueve. Sobre las 743 filas limpias: precision 95,3%, recall 97,1%, ROC-AUC 97,8%.

### Suelo de comparacion

La regla trivial "si la URL no tiene ruta, es legitima" acierta el **80,0%** del test. Ese
es el nivel a batir, no el 50%. El modelo aporta 15,5 puntos sobre ese atajo.

### De que vive el modelo

Importancia por permutacion sobre test (caida de accuracy al barajar la columna):

| Feature | Caida |
|---|---|
| `has_https` | 26,1 pp |
| `path_length` | 24,6 pp |
| `url_length` | 10,5 pp |
| `contains_ip` | 2,8 pp |
| `num_digits` | 2,7 pp |
| `entropy` | 1,1 pp |

Las otras 16 features aportan menos de medio punto cada una; ocho aportan exactamente
cero. **El modelo es, en la practica, un clasificador de tres variables.** Eso tiene una
lectura incomoda: `has_https` y la longitud de la ruta son propiedades de como se
recolecto cada clase tanto como del phishing en si.

---

## 5. Lo que sigue sin arreglar

Por orden de importancia:

1. **Las etiquetas no se han corregido.** 1.859 filas llevan `revision_requerida=1` y
   esperan una decision humana. `datasets/splits_clean/revision_pendiente.csv` las lista.
2. **Sensibilidad a las etiquetas duras.** 55 filas del test son label=0 con evidencia
   dura de phishing. El modelo reproduce la etiqueta guardada en 51 de ellas. Si las 55
   estuvieran mal etiquetadas y se corrigieran, el accuracy del test bajaria de 95,5% a
   **91,4%**. Ese es el peor caso conocido de esta cifra.
3. **`B_PORTADA`, `C_EJERCICIO` y `D_PAYLOAD` siguen dentro**, solo marcadas. Solo se
   descarto el feed.
4. **El atajo "ruta vacia => legitima" sigue vivo**: acierta el 80,8% en train y el 80,2%
   en test. Mientras las dos clases se recolecten de fuentes con forma distinta, seguira
   ahi.
5. **Casi-duplicados sin tratar**: 128 familias, 685 filas. Solo se quito la redundancia
   literal.
6. **El eTLD+1 es una aproximacion** con tabla estatica: sin red no hay Public Suffix
   List ni `tldextract`. Cada IP literal cuenta como unidad propia, lo que sobre-particiona.
7. **`brand_impersonation`, `vt_verified` y `vt_malicious` no son reproducibles** desde la
   URL con el extractor actual del backend. Se copian tal cual.
8. **No se ha medido el efecto sobre `backend/models/step1_baseline.pkl`**, el modelo que
   sirve el backend hoy. `sklearn` y `joblib` no estan en este interprete y no se instalo
   nada.
9. **No hay dimension temporal.** No existe columna de fecha util, y los 199
   identificadores de URLhaus van de 3.658.791 a 3.748.703: todo salio de una ventana de
   recoleccion estrecha. No se puede medir degradacion en el tiempo.

---

## 6. Reproducirlo

```bash
# 1. Reconstruir los splits limpios (determinista, semilla 42)
python scripts/build_clean_splits.py

# 2. Entrenar y medir
python reports/honest/run_honest_numpy.py        # sin sklearn
python reports/honest/train_honest_sklearn.py    # si hay sklearn

# 3. Metricas por estrato del test
python reports/honest/estratos_test.py
```

Verificacion de integridad de las salidas, en `datasets/splits_clean/manifiesto.json`:

| Archivo | Filas | SHA-256 (inicio) |
|---|---|---|
| `train.csv` | 3.420 | `bbdb2de016c2...` |
| `val.csv` | 1.140 | `584d1e124c5c...` |
| `test.csv` | 1.139 | `3679fd102ff4...` |
| `descartados.csv` | 301 | `4975688dcd27...` |
| `revision_pendiente.csv` | 1.859 | `7f209bf4eb58...` |

---

## 7. Donde esta cada cosa

| Ruta | Contenido |
|---|---|
| `reports/auditoria_dataset/` | La auditoria completa: etiquetas, dominios, duplicados, balance, fuga por feature |
| `reports/auditoria_dataset/etiquetas-0_sospechosas.csv` | Las filas label=0 marcadas, con el criterio que las marca |
| `reports/auditoria_dataset/etiquetas-1_contaminacion.csv` | Las 852 filas label=1 que no son phishing, por cubo |
| `datasets/splits_clean/` | Los splits reconstruidos y su manifiesto |
| `datasets/splits_clean/revision_pendiente.csv` | Las 1.859 filas que esperan decision humana |
| `reports/honest/metricas_honestas.json` | La medicion completa, incluida la CV por grupos |
| `reports/honest/estratos_test.json` | El test desglosado por estrato de etiqueta |
| `scripts/build_clean_splits.py` | El script que reconstruye los splits |

---

## 8. Que cifra usar

Ninguna de este documento. Las cifras vigentes, medidas sobre el dataset reconstruido,
estan en [MODELO_ML.md](MODELO_ML.md), seccion 7: **88,6% de accuracy** sobre dominios
nunca vistos.
