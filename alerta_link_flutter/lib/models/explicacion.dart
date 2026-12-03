/// Respuesta de POST /explain: por que el modelo de aprendizaje automatico
/// estimo lo que estimo para un enlace.
///
/// Cada aporte responde a la pregunta "si este enlace tuviera el valor de un
/// enlace normal en esta caracteristica, cuanto cambiaria la probabilidad de
/// phishing". Los puntos son puntos de probabilidad (0-100): positivo sube el
/// riesgo, negativo lo baja. Ver backend/app/services/explicacion.py.
class Explicacion {
  const Explicacion({
    required this.probabilidadPhishing,
    required this.aportes,
    required this.resumen,
    this.importanciaGlobal = const <ImportanciaGlobal>[],
  });

  /// Probabilidad de phishing segun el modelo, de 0 a 100.
  final double probabilidadPhishing;

  /// Aportes ordenados de mayor a menor peso (como los envia el backend).
  final List<AporteExplicacion> aportes;

  /// Frase de resumen lista para leer.
  final String resumen;

  /// Caracteristicas que mas pesan en general (no solo en este enlace).
  final List<ImportanciaGlobal> importanciaGlobal;

  factory Explicacion.fromJson(Map<String, dynamic> json) {
    final List<dynamic> aportes = json['aportes'] is List
        ? json['aportes'] as List<dynamic>
        : const [];
    final List<dynamic> importancia = json['importancia_global'] is List
        ? json['importancia_global'] as List<dynamic>
        : const [];
    return Explicacion(
      probabilidadPhishing:
          _numero(json['probabilidad_phishing'])?.toDouble() ?? 0,
      aportes: aportes
          .whereType<Map<String, dynamic>>()
          .map(AporteExplicacion.fromJson)
          .toList(),
      resumen: (json['resumen'] ?? '').toString(),
      importanciaGlobal: importancia
          .whereType<Map<String, dynamic>>()
          .map(ImportanciaGlobal.fromJson)
          .toList(),
    );
  }
}

/// Lo que una caracteristica concreta empujo la probabilidad de este enlace.
class AporteExplicacion {
  const AporteExplicacion({
    required this.caracteristica,
    required this.nombre,
    required this.valor,
    required this.valorTipico,
    required this.puntos,
    required this.sentido,
  });

  /// Identificador tecnico (por ejemplo, `tld_risk`).
  final String caracteristica;

  /// Nombre para una persona (por ejemplo, "Extension muy usada en fraudes").
  final String nombre;

  /// Valor en este enlace y valor tipico de un enlace normal.
  final num? valor;
  final num? valorTipico;

  /// Puntos de probabilidad que aporta: positivo sube el riesgo.
  final double puntos;

  /// Texto del backend: "sube el riesgo" o "baja el riesgo".
  final String sentido;

  bool get subeRiesgo => puntos > 0;

  factory AporteExplicacion.fromJson(Map<String, dynamic> json) {
    final double puntos = _numero(json['puntos'])?.toDouble() ?? 0;
    final String caracteristica = (json['caracteristica'] ?? '').toString();
    return AporteExplicacion(
      caracteristica: caracteristica,
      nombre: (json['nombre'] ?? caracteristica).toString(),
      valor: _numero(json['valor']),
      valorTipico: _numero(json['valor_tipico']),
      puntos: puntos,
      sentido:
          (json['sentido'] ??
                  (puntos > 0 ? 'sube el riesgo' : 'baja el riesgo'))
              .toString(),
    );
  }
}

/// Peso general de una caracteristica en el modelo (caida de exactitud, en
/// puntos, al desordenarla).
class ImportanciaGlobal {
  const ImportanciaGlobal({
    required this.caracteristica,
    required this.nombre,
    required this.puntos,
  });

  final String caracteristica;
  final String nombre;
  final double puntos;

  factory ImportanciaGlobal.fromJson(Map<String, dynamic> json) {
    final String caracteristica = (json['caracteristica'] ?? '').toString();
    return ImportanciaGlobal(
      caracteristica: caracteristica,
      nombre: (json['nombre'] ?? caracteristica).toString(),
      puntos: _numero(json['puntos'])?.toDouble() ?? 0,
    );
  }
}

num? _numero(Object? v) {
  if (v is num) return v;
  if (v is String) return num.tryParse(v);
  return null;
}
