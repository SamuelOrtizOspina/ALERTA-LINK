// Genera el Capitulo IV (Resultados) en Word, normas APA 7.
// Uso: NODE_PATH=<carpeta con node_modules/docx> node generar_cap4.js salida.docx
// Las cifras salen de reports/model_metrics.json y de cap4_resultados.json / cap4_explica.json
// (producidos por cap4_eval.py y cap4_explica.py con el modelo y los pesos actuales).
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, Header, AlignmentType, HeadingLevel,
  PageNumber, WidthType, BorderStyle, VerticalAlign,
} = require("docx");

const AQUI = __dirname;
const M = JSON.parse(fs.readFileSync(path.join(AQUI, "..", "model_metrics.json"), "utf8"));
const R = JSON.parse(fs.readFileSync(path.join(AQUI, "cap4_resultados.json"), "utf8"));
const E = JSON.parse(fs.readFileSync(path.join(AQUI, "cap4_explica.json"), "utf8"));

const FUENTE = "Times New Roman", T = 24;
const DOBLE = { line: 480, before: 0, after: 0 }, SENCILLO = { line: 240, before: 0, after: 0 };
const pct = (x, d = 1) => (x * 100).toFixed(d).replace(".", ",") + " %";
const dec = (x, d = 3) => x.toFixed(d).replace(".", ",");
const mil = (n) => n.toLocaleString("es-CO");
const signo = (x) => (x > 0 ? "+" : x < 0 ? "−" : "") + Math.abs(x).toFixed(1).replace(".", ",");

function runs(t, extra = {}) {
  return t.split(/(\*\*[^*]+\*\*|\*[^*]+\*)/).filter(Boolean).map((s) =>
    s.startsWith("**") ? new TextRun({ text: s.slice(2, -2), bold: true, ...extra })
      : s.startsWith("*") ? new TextRun({ text: s.slice(1, -1), italics: true, ...extra })
        : new TextRun({ text: s, ...extra }));
}
const p = (t) => new Paragraph({ children: runs(t), indent: { firstLine: 720 }, spacing: DOBLE });
const pSin = (t, o = {}) => new Paragraph({ children: runs(t), spacing: DOBLE, ...o });
const h1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, alignment: AlignmentType.CENTER, children: [new TextRun(t)] });
const h2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(t)] });

const nada = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" }, linea = { style: BorderStyle.SINGLE, size: 6, color: "000000" };
function celda(t, w, { cab = false, ult = false, al = AlignmentType.LEFT } = {}) {
  return new TableCell({
    width: { size: w, type: WidthType.DXA }, verticalAlign: VerticalAlign.CENTER,
    margins: { top: 60, bottom: 60, left: 100, right: 100 },
    borders: { top: cab ? linea : nada, bottom: cab || ult ? linea : nada, left: nada, right: nada },
    children: [new Paragraph({ alignment: al, spacing: SENCILLO, children: runs(String(t), { size: 22 }) })],
  });
}
let nTabla = 8;
function tabla(titulo, cabs, filas, anchos, nota) {
  nTabla += 1;
  const al = (i) => (i === 0 ? AlignmentType.LEFT : AlignmentType.CENTER);
  return [
    pSin(`**Tabla ${nTabla}**`, { keepNext: true }), pSin(`*${titulo}*`, { keepNext: true }),
    new Table({
      width: { size: anchos.reduce((a, b) => a + b, 0), type: WidthType.DXA }, columnWidths: anchos,
      rows: [new TableRow({ tableHeader: true, children: cabs.map((c, i) => celda(c, anchos[i], { cab: true, al: al(i) })) }),
        ...filas.map((f, j) => new TableRow({ children: f.map((c, i) => celda(c, anchos[i], { ult: j === filas.length - 1, al: al(i) })) }))],
    }),
    new Paragraph({ spacing: { ...DOBLE, before: 120 }, children: runs(`*Nota.* ${nota}`) }),
  ];
}

// ---------- cifras ----------
const te = M.test, h = R.test.heur, s = R.test.sist;
const nTest = te.n, legTest = te.tn + te.fp, malTest = te.fn + te.tp;
const amenazas = (x) => x.tp;
const ext = (() => {
  const a = R.ext_phish, b = R.ext_legit;
  const comb = (k) => {
    const tp = a[k].tp, fn = a[k].fn, tn = b[k].tn, fp = b[k].fp, n = tp + fn + tn + fp;
    const prec = tp / (tp + fp), rec = tp / (tp + fn);
    return { n, tp, fn, tn, fp, acc: (tp + tn) / n, prec, rec, f1: (2 * prec * rec) / (prec + rec) };
  };
  const cruce = {};
  for (const k of Object.keys(a.cruce)) cruce[k] = a.cruce[k] + b.cruce[k];
  return { h: comb("heur"), s: comb("sist"), cruce, nPhish: a.heur.n, nLegit: b.heur.n };
})();
const niv = R.test.niveles, totalNiv = Object.values(niv).reduce((x, y) => x + y, 0);
const est = M.test_por_estrato;
const ej = E["https://mi-banco-verificar.online"], ejBanco = E["https://bancolombia.com.verificacion-cuenta.top/personas/ingresar"], ejGit = E["https://github.com"];
const nombreRasgo = {
  tld_risk: "Extensión de dominio con abuso frecuente", num_hyphens: "Cantidad de guiones", num_dots: "Cantidad de puntos",
  domain_length: "Longitud del dominio", num_subdomains: "Cantidad de subdominios", url_length: "Longitud de la dirección",
  path_length: "Longitud de la ruta", entropy: "Aleatoriedad del texto", has_https: "Uso de HTTPS", digit_ratio: "Proporción de dígitos",
  has_suspicious_words: "Palabras sospechosas", num_digits: "Cantidad de dígitos", special_chars: "Caracteres especiales",
};
const fallosLegit = M.lista_fija.detalle.filter((d) => !d.ok && d.label === 0);
const fallosMal = M.lista_fija.detalle.filter((d) => !d.ok && d.label === 1);

// ---------- contenido ----------
const c = [
  h1("Capítulo IV. Resultados"),
  p(`Este capítulo presenta los resultados del componente de aprendizaje automático de ALERTA-LINK y del sistema completo que lo combina con el motor heurístico. Todas las cifras se obtuvieron con el modelo y los pesos que hoy están desplegados, y pueden reproducirse con los programas del repositorio: build_dataset.py construye el conjunto de datos, train_model.py entrena y evalúa el modelo, calibrate_heuristic_weights.py ajusta los pesos del motor heurístico y los programas de la carpeta reports/capitulo_iv calculan las tablas de este capítulo.`),
  p(`Las cifras de la versión preliminar de este capítulo provenían de un conjunto de 6.000 URL que no puede reconstruirse a partir del repositorio, por lo que se reemplazan por completo. Las evaluaciones del motor heurístico y del sistema se realizaron sin conexión, es decir, sin consultar Tranco, WHOIS ni VirusTotal, y con el mismo umbral de alerta: puntaje mayor que 30, que corresponde a los niveles MEDIUM y HIGH.`),

  h2("Conjunto de datos"),
  p(`El conjunto final reúne ${mil(M.train.n + M.val.n + nTest)} URL balanceadas entre las dos clases (Tabla 9). Las URL de phishing y las portadas legítimas provienen de PhiUSIIL (Prasad & Chandra, 2024); las URL legítimas con ruta, de enlaces externos de Wikipedia. Las particiones se separaron por dominio registrable: ningún dominio aparece en dos particiones, de modo que la prueba mide la capacidad de reconocer dominios que el modelo nunca vio.`),
  ...tabla("Composición del conjunto de datos", ["Partición", "URL", "Legítimas", "Maliciosas", "Uso"], [
    ["Entrenamiento", mil(M.train.n), mil(M.train.tn + M.train.fp), mil(M.train.fn + M.train.tp), "Ajustar los parámetros"],
    ["Validación", mil(M.val.n), mil(M.val.tn + M.val.fp), mil(M.val.fn + M.val.tp), "Elegir entre algoritmos"],
    ["Prueba", mil(nTest), mil(legTest), mil(malTest), "Estimación final, un solo uso"],
    ["Total", mil(M.train.n + M.val.n + nTest), mil(M.train.tn + M.train.fp + M.val.tn + M.val.fp + legTest), mil(M.train.fn + M.train.tp + M.val.fn + M.val.tp + malTest), ""],
  ], [2200, 1300, 1300, 1300, 3260], "Particiones construidas con validación cruzada estratificada por grupos, donde el grupo es el dominio registrable. Se eliminaron los dominios presentes en ambas clases."),

  h2("Selección del algoritmo"),
  p(`Se compararon tres algoritmos con validación cruzada de cinco pliegues agrupada por dominio, y se eligió el de mayor F1 sobre la partición de validación (Tabla 10). La potenciación de gradiente obtuvo el mejor resultado en ambas medidas y la menor variación entre pliegues. El conjunto de prueba se usó una sola vez, con el algoritmo ya elegido.`),
  ...tabla("Contraste de algoritmos candidatos", ["Algoritmo", "Exactitud en validación cruzada", "F1 en validación"],
    Object.entries({ "Regresión logística": "LogisticRegression", "Bosque aleatorio": "RandomForest", "Potenciación de gradiente (elegido)": "GradientBoosting" })
      .map(([n, k]) => [n, `${pct(M.comparacion[k].cv_accuracy_media)} ± ${dec(M.comparacion[k].cv_accuracy_desv * 100, 1)}`, dec(M.comparacion[k].val_f1)]),
    [4160, 2800, 2400], "La exactitud en validación cruzada se reporta como media ± desviación estándar de los cinco pliegues."),

  h2("Rendimiento del modelo aislado"),
  p(`Sobre el conjunto de prueba, el modelo alcanzó una exactitud de ${pct(te.accuracy)}, con precisión y recall equilibrados (Tabla 11). La matriz de confusión (Tabla 12) muestra que los dos tipos de error ocurren en proporciones similares: ${mil(te.fp)} falsos positivos y ${mil(te.fn)} falsos negativos.`),
  ...tabla("Rendimiento del modelo aislado sobre el conjunto de prueba", ["Métrica", "Valor"], [
    ["Algoritmo", "Potenciación de gradiente (100 árboles, profundidad 5)"], ["Características de entrada", String(M.features.length)],
    ["URL evaluadas", mil(nTest)], ["Exactitud", pct(te.accuracy)], ["Precisión", pct(te.precision)], ["Recall", pct(te.recall)],
    ["F1", dec(te.f1)], ["Área bajo la curva ROC", dec(te.roc_auc)],
  ], [4680, 4680], "Cifras del modelo por sí solo, con umbral de probabilidad 0,5. El sistema desplegado lo combina con el motor heurístico (Tabla 14)."),
  ...tabla("Matriz de confusión del modelo", ["", "Predicho legítima", "Predicho maliciosa"], [
    ["Real legítima", mil(te.tn), mil(te.fp)], ["Real maliciosa", mil(te.fn), mil(te.tp)],
  ], [3120, 3120, 3120], `Conjunto de prueba de ${mil(nTest)} URL.`),
  p(`El desempeño no es uniforme entre tipos de URL (Tabla 13). El modelo reconoce mejor las URL legítimas con ruta y las portadas de phishing; los casos más difíciles son las portadas legítimas, que no tienen ruta que analizar, y el phishing alojado en rutas largas de dominios aparentemente normales.`),
  ...tabla("Acierto del modelo por tipo de URL en el conjunto de prueba", ["Tipo de URL", "URL", "Acierto"], [
    ["Legítima, portada sin ruta", mil(est["legitima | phiusiil_legit | portada (sin ruta)"].n), pct(est["legitima | phiusiil_legit | portada (sin ruta)"].acierto)],
    ["Legítima, con ruta", mil(est["legitima | wikipedia_extlinks | con ruta"].n), pct(est["legitima | wikipedia_extlinks | con ruta"].acierto)],
    ["Phishing, portada sin ruta", mil(est["maliciosa | phiusiil_phish | portada (sin ruta)"].n), pct(est["maliciosa | phiusiil_phish | portada (sin ruta)"].acierto)],
    ["Phishing, con ruta", mil(est["maliciosa | phiusiil_phish | con ruta"].n), pct(est["maliciosa | phiusiil_phish | con ruta"].acierto)],
  ], [4560, 2400, 2400], "El acierto es la proporción de URL del grupo clasificadas en su clase correcta."),
  p(`La importancia por permutación indica qué características usa más el modelo: al desordenar la longitud de la ruta, la exactitud cae ${dec(M.importancia_permutacion_test[0].caida_accuracy * 100, 1)} puntos; al desordenar el uso de HTTPS, ${dec(M.importancia_permutacion_test[1].caida_accuracy * 100, 1)} puntos; y al desordenar la longitud del dominio, ${dec(M.importancia_permutacion_test[2].caida_accuracy * 100, 1)} puntos.`),

  h2("Comparación de los dos motores y del sistema desplegado"),
  p(`La Tabla 14 compara el motor heurístico, el modelo aislado y el sistema desplegado, que combina ambos tomando el mayor de los dos puntajes y sumando un refuerzo por señales críticas. Los tres se evaluaron sobre las mismas ${mil(nTest)} URL de prueba.`),
  ...tabla("Comparación de las tres configuraciones sobre el conjunto de prueba", ["Métrica", "Motor heurístico", "Modelo aislado", "Sistema desplegado"], [
    ["Exactitud", pct(h.accuracy), pct(te.accuracy), pct(s.accuracy)], ["Precisión", pct(h.precision), pct(te.precision), pct(s.precision)],
    ["Recall", pct(h.recall), pct(te.recall), pct(s.recall)], ["F1", dec(h.f1), dec(te.f1), dec(s.f1)],
    ["Falsos positivos", mil(h.fp), mil(te.fp), mil(s.fp)], ["Falsos negativos", mil(h.fn), mil(te.fn), mil(s.fn)],
    ["Amenazas detectadas", mil(amenazas(h)), mil(te.tp), mil(amenazas(s))],
  ], [2760, 2200, 2200, 2200], `Motor heurístico y sistema desplegado: puntaje mayor que 30, sin conexión. Modelo aislado: probabilidad mayor o igual que 0,5. Hay ${mil(malTest)} URL maliciosas en el conjunto.`),
  p(`Los dos motores tienen comportamientos opuestos y complementarios. El heurístico es conservador: cuando alerta acierta el ${pct(h.precision)} de las veces, pero deja pasar ${mil(h.fn)} de las ${mil(malTest)} URL maliciosas, es decir, el ${pct(h.fn / malTest)}. El sistema desplegado invierte el balance: detecta el ${pct(s.recall)} de las amenazas y reduce los falsos negativos a ${mil(s.fn)}, a costa de ${mil(s.fp)} falsos positivos.`),
  p(`La fusión solo puede elevar el puntaje, nunca reducirlo, por lo que más URL cruzan el umbral de alerta. Frente al modelo aislado, el sistema detecta más amenazas (de ${mil(te.tp)} a ${mil(s.tp)}) a cambio de más falsos positivos (de ${mil(te.fp)} a ${mil(s.fp)}); la precisión baja de ${pct(te.precision)} a ${pct(s.precision)} y el recall sube de ${pct(te.recall)} a ${pct(s.recall)}. Es un intercambio deliberado: en la prevención de fraude, una alerta innecesaria puede ignorarse, mientras que una amenaza no detectada llega intacta al usuario.`),
  ...tabla("Distribución de las URL de prueba por nivel de riesgo asignado por el sistema", ["Nivel", "Puntaje", "URL", "Porcentaje"], [
    ["SAFE", "0", mil(niv.SAFE), pct(niv.SAFE / totalNiv)], ["LOW", "1 a 30", mil(niv.LOW), pct(niv.LOW / totalNiv)],
    ["MEDIUM", "31 a 70", mil(niv.MEDIUM), pct(niv.MEDIUM / totalNiv)], ["HIGH", "71 a 100", mil(niv.HIGH), pct(niv.HIGH / totalNiv)],
  ], [2340, 2340, 2340, 2340], "Niveles MEDIUM y HIGH generan alerta."),
  ...tabla("Cómo leer las métricas", ["Término", "Qué responde", "En este experimento"], [
    ["Exactitud", "De todas las URL revisadas, ¿en cuántas acertó?", "Puede engañar: un sistema que nunca alertara acertaría en la mitad de los casos."],
    ["Precisión", "De lo que marcó como peligroso, ¿cuánto lo era?", `El heurístico marcó ${mil(h.tp + h.fp)} y acertó en ${mil(h.tp)}; el sistema marcó ${mil(s.tp + s.fp)} y acertó en ${mil(s.tp)}.`],
    ["Recall", "De todas las peligrosas, ¿cuántas encontró?", `De ${mil(malTest)} URL maliciosas, el heurístico halló ${mil(h.tp)} y el sistema ${mil(s.tp)}.`],
    ["F1", "Combina precisión y recall.", `El heurístico obtiene ${dec(h.f1)} pese a su alta precisión, porque su recall lo arrastra.`],
    ["Falso positivo", "Sitio legítimo marcado como peligroso.", "Genera una advertencia innecesaria que el usuario puede ignorar."],
    ["Falso negativo", "Sitio peligroso que pasó sin alerta.", "Es el error costoso: conduce a entregar credenciales."],
  ], [1800, 3480, 4080], "Elaboración propia."),

  h2("Explicación de las decisiones del modelo"),
  p(`Para cada URL, el sistema explica qué características elevaron o redujeron el riesgo. El aporte de cada característica se calcula sustituyendo su valor por el valor habitual (la mediana del entrenamiento) y midiendo cuánto cambia la probabilidad estimada. La Tabla 17 muestra el caso de https://mi-banco-verificar.online, para la que el modelo estima una probabilidad de phishing de ${dec(ej.prob, 1)} %.`),
  ...tabla("Explicación de la decisión del modelo para una URL concreta", ["Característica", "Valor medido", "Valor habitual", "Aporte (p. p.)"],
    ej.aportes.map((a) => [nombreRasgo[a.feature] || a.feature, dec(a.valor, a.valor % 1 ? 2 : 0), dec(a.habitual, a.habitual % 1 ? 2 : 0), signo(a.aporte_pp)]),
    [3960, 1800, 1800, 1800], "p. p. = puntos porcentuales de probabilidad. Un aporte positivo eleva el riesgo; uno negativo lo reduce."),
  p(`La explicación es local y verificable: describe esa predicción concreta y cada aporte corresponde a una consulta real al modelo. En la suplantación https://bancolombia.com.verificacion-cuenta.top/personas/ingresar (probabilidad de ${dec(ejBanco.prob, 1)} %), el factor dominante es la longitud del dominio, que añade ${signo(ejBanco.aportes[0].aporte_pp)} puntos. En sentido inverso, para https://github.com el modelo estima ${dec(ejGit.prob, 1)} %, y el factor de mayor peso reduce el riesgo: la cantidad de puntos (${signo(ejGit.aportes[0].aporte_pp)} puntos).`),

  h2("Prueba de generalización con fuentes externas"),
  p(`Para comprobar si el sistema reconoce el fenómeno o memorizó las fuentes de entrenamiento, se evaluó con ${mil(ext.h.n)} URL de dos fuentes que no se usaron para entrenar: ${mil(ext.nPhish)} URL de phishing de Phishing.Database y ${mil(ext.nLegit)} URL legítimas del conjunto ISCX-URL2016 (Tabla 18).`),
  ...tabla("Rendimiento sobre fuentes externas", ["Métrica", "Motor heurístico", "Sistema desplegado"], [
    ["Exactitud", pct(ext.h.acc), pct(ext.s.acc)], ["Precisión", pct(ext.h.prec), pct(ext.s.prec)], ["Recall", pct(ext.h.rec), pct(ext.s.rec)],
    ["F1", dec(ext.h.f1), dec(ext.s.f1)], ["Falsos positivos", mil(ext.h.fp), mil(ext.s.fp)], ["Falsos negativos", mil(ext.h.fn), mil(ext.s.fn)],
    ["Errores totales", mil(ext.h.fp + ext.h.fn), mil(ext.s.fp + ext.s.fn)],
  ], [3360, 3000, 3000], "Sin conexión y con umbral de alerta mayor que 30. Ninguna de las dos fuentes participó en el entrenamiento."),
  ...tabla("Enfrentamiento directo sobre las mismas URL externas", ["Resultado", "URL", "Porcentaje"], [
    ["Ambos aciertan", mil(ext.cruce.ambos_aciertan), pct(ext.cruce.ambos_aciertan / ext.h.n)],
    ["Solo acierta el motor heurístico", mil(ext.cruce.solo_heur), pct(ext.cruce.solo_heur / ext.h.n)],
    ["Solo acierta el sistema desplegado", mil(ext.cruce.solo_sist), pct(ext.cruce.solo_sist / ext.h.n)],
    ["Ambos fallan", mil(ext.cruce.ambos_fallan), pct(ext.cruce.ambos_fallan / ext.h.n)],
    ["Total", mil(ext.h.n), "100,0 %"],
  ], [4560, 2400, 2400], "Los dos motores recibieron exactamente las mismas URL en la misma ejecución."),
  p(`En los ${mil(ext.cruce.solo_heur + ext.cruce.solo_sist)} casos en que discrepan, el sistema acierta ${mil(ext.cruce.solo_sist)} veces y el motor heurístico ${mil(ext.cruce.solo_heur)}. Sobre fuentes externas el sistema mantiene un recall de ${pct(ext.s.rec)}, aunque con una precisión menor que en la prueba interna, lo que indica que parte de lo aprendido depende del estilo de las fuentes de entrenamiento.`),

  h2("Verificación con URL reales"),
  p(`Como control adicional, se evaluó el modelo con una lista fija de ${M.lista_fija.legitimas} URL legítimas reales, en su mayoría de bancos y entidades colombianas, y ${M.lista_fija.maliciosas} URL de phishing construidas con patrones conocidos. El modelo aislado clasificó bien ${M.lista_fija.legitimas_bien} de las legítimas y ${M.lista_fija.maliciosas_bien} de las maliciosas. Los errores se concentran en páginas de inicio de sesión legítimas (${fallosLegit.filter((f) => f.url.startsWith("https")).map((f) => f.url).join(", ")}) y en una portada servida sin HTTPS (${fallosLegit.filter((f) => f.url.startsWith("http:")).map((f) => f.url).join(", ")}). En el sistema desplegado, la lista de dominios de confianza corrige la mayoría de estos casos.`),

  h2("Limitaciones"),
  p(`El modelo solo analiza el texto de la URL, por lo que no detecta phishing alojado en dominios de apariencia normal y sin señales léxicas, como ${fallosMal.map((f) => f.url).join(", ")}. Además, todas las portadas legítimas de entrenamiento usan HTTPS, de modo que una portada legítima servida por HTTP tiende a marcarse como sospechosa. Las cifras de este capítulo corresponden al modo sin conexión; las consultas a Tranco y VirusTotal, que el sistema usa en línea, no se midieron sobre el conjunto de prueba.`),

  new Paragraph({ children: [new TextRun({ text: "", break: 1 })], pageBreakBefore: true }),
  h1("Referencias"),
  new Paragraph({ spacing: DOBLE, indent: { left: 720, hanging: 720 }, children: runs("Prasad, A., & Chandra, S. (2024). PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning. *Computers & Security, 136*, 103545. https://doi.org/10.1016/j.cose.2023.103545") }),
];

const doc = new Document({
  styles: {
    default: { document: { run: { font: FUENTE, size: T }, paragraph: { spacing: DOBLE } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true, run: { font: FUENTE, size: T, bold: true, color: "000000" },
        paragraph: { alignment: AlignmentType.CENTER, spacing: DOBLE, keepNext: true, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true, run: { font: FUENTE, size: T, bold: true, color: "000000" },
        paragraph: { spacing: DOBLE, keepNext: true, outlineLevel: 1 } },
    ],
  },
  sections: [{
    properties: { page: { size: { width: 12240, height: 15840 }, margin: { top: 1440, bottom: 1440, left: 1440, right: 1440, header: 720 } } },
    headers: { default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, spacing: SENCILLO, children: [new TextRun({ children: [PageNumber.CURRENT] })] })] }) },
    children: c,
  }],
});
Packer.toBuffer(doc).then((b) => { fs.writeFileSync(process.argv[2], b); console.log("ok", process.argv[2], b.length); });
