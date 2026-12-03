import 'package:flutter/material.dart';

import '../../models/url_analysis.dart';
import '../theme/app_theme.dart';
import 'forensic.dart';

// ---------------------------------------------------------------------------
// El veredicto y la evidencia que lo sostiene.
//
// Toda la audacia visual de la app esta aqui: placa sin radio, rayado de
// peligro, el unico numeral grande y el unico movimiento. El resto de la
// interfaz se mantiene callada a proposito.
// ---------------------------------------------------------------------------

/// Densidad de rayado por nivel: redundancia no cromatica del riesgo.
int hazardDensityFor(RiskLevel level) {
  switch (level) {
    case RiskLevel.safe:
      return 0;
    case RiskLevel.low:
      return 1;
    case RiskLevel.medium:
      return 2;
    case RiskLevel.high:
      return 3;
    case RiskLevel.unknown:
      return 1;
  }
}

/// Placa de veredicto: lo primero y lo mas grande de la pantalla.
class VerdictPanel extends StatelessWidget {
  const VerdictPanel({
    super.key,
    required this.analysis,
    this.progress = 1.0,
    this.onCopyUrl,
  });

  final UrlAnalysis analysis;

  /// 0..1: llegada del veredicto (el puntaje sube y el marcador se coloca).
  final double progress;
  final VoidCallback? onCopyUrl;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final RiskLevel level = analysis.riskLevel;
    final RiskSemantics sem = RiskSemantics.of(level);
    final Color tone = p.risk(level);
    final int mostrado = (analysis.score * progress).round();

    return Container(
      decoration: BoxDecoration(
        color: p.panel,
        borderRadius: AlertaRadius.slab,
        border: Border.all(color: tone, width: 2),
      ),
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          HazardBand(
            color: tone,
            density: hazardDensityFor(level),
            height: 14,
            background: p.riskWash(level),
          ),
          Container(
            color: p.riskWash(level),
            padding: const EdgeInsets.all(AlertaSpace.lg),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Icon(sem.icon, size: 18, color: tone),
                    const SizedBox(width: AlertaSpace.sm),
                    StateTag(
                      'NIVEL ${sem.step} DE 3',
                      color: tone,
                      filled: level == RiskLevel.high,
                    ),
                  ],
                ),
                const SizedBox(height: AlertaSpace.md),
                // En pantallas estrechas el veredicto se escala antes que
                // partirse en dos lineas: es una sola palabra, es la noticia.
                FittedBox(
                  fit: BoxFit.scaleDown,
                  alignment: Alignment.centerLeft,
                  child: Text(
                    sem.verdict,
                    maxLines: 1,
                    style: AlertaType.verdict.copyWith(color: tone),
                  ),
                ),
                const SizedBox(height: AlertaSpace.sm),
                Text(
                  sem.summary,
                  style: AlertaType.body.copyWith(color: p.text),
                ),
                const SizedBox(height: AlertaSpace.xl),
                Text(
                  'Puntaje de riesgo',
                  style: AlertaType.label.copyWith(color: p.textMuted),
                ),
                const SizedBox(height: AlertaSpace.xs),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  children: <Widget>[
                    Text(
                      mostrado.toString(),
                      style: AlertaType.score.copyWith(color: p.text),
                    ),
                    Padding(
                      padding: const EdgeInsets.only(bottom: 7, left: 2),
                      child: Text(
                        '/100',
                        style: AlertaType.mono(
                          size: 15,
                          weight: FontWeight.w600,
                          color: p.textFaint,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: AlertaSpace.sm),
                RiskAxis(
                  score: analysis.score,
                  level: level,
                  progress: progress,
                ),
              ],
            ),
          ),
          Container(height: 1, color: p.line),
          Padding(
            padding: const EdgeInsets.fromLTRB(
              AlertaSpace.lg,
              AlertaSpace.md,
              AlertaSpace.sm,
              AlertaSpace.md,
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Row(
                  children: <Widget>[
                    Text(
                      'Enlace analizado',
                      style: AlertaType.label.copyWith(color: p.textMuted),
                    ),
                    const Spacer(),
                    if (onCopyUrl != null)
                      IconButton(
                        onPressed: onCopyUrl,
                        icon: const Icon(Icons.content_copy, size: 16),
                        color: p.textMuted,
                        tooltip: 'Copiar enlace',
                        visualDensity: VisualDensity.compact,
                        padding: EdgeInsets.zero,
                        constraints: const BoxConstraints(
                          minWidth: 32,
                          minHeight: 32,
                        ),
                      ),
                  ],
                ),
                const SizedBox(height: 2),
                Padding(
                  padding: const EdgeInsets.only(right: AlertaSpace.sm),
                  child: MonoUrl(analysis.url, size: 14, hostColor: tone),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// Eje de riesgo 0-100 con los cortes reales del motor (30 y 70).
/// El relleno llega hasta el puntaje; el marcador indica donde cae.
class RiskAxis extends StatelessWidget {
  const RiskAxis({
    super.key,
    required this.score,
    required this.level,
    this.progress = 1.0,
  });

  final int score;
  final RiskLevel level;
  final double progress;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    return SizedBox(
      height: 40,
      width: double.infinity,
      child: CustomPaint(
        painter: _RiskAxisPainter(
          value: score * progress.clamp(0.0, 1.0),
          score: score,
          palette: p,
          tone: p.risk(level),
        ),
      ),
    );
  }
}

class _RiskAxisPainter extends CustomPainter {
  _RiskAxisPainter({
    required this.value,
    required this.score,
    required this.palette,
    required this.tone,
  });

  final double value;
  final int score;
  final AlertaPalette palette;
  final Color tone;

  static const double _markerH = 7;
  static const double _barTop = 10;
  static const double _barH = 13;

  @override
  void paint(Canvas canvas, Size size) {
    final double w = size.width;
    final double barBottom = _barTop + _barH;

    canvas.drawRect(
      Rect.fromLTWH(0, _barTop, w, _barH),
      Paint()..color = palette.panelAlt,
    );

    // Zonas de la escala, tenues.
    for (final RiskBand band in kRiskBands) {
      final double x0 = w * band.min / 100.0;
      final double x1 = w * band.max / 100.0;
      canvas.drawRect(
        Rect.fromLTRB(x0, _barTop, x1, barBottom),
        Paint()..color = palette.risk(band.level).withValues(alpha: 0.16),
      );
    }

    // Relleno hasta el puntaje.
    final double fill = w * value.clamp(0.0, 100.0) / 100.0;
    if (fill > 0) {
      canvas.drawRect(
        Rect.fromLTWH(0, _barTop, fill, _barH),
        Paint()..color = tone,
      );
    } else {
      // Puntaje 0: muesca solida a la izquierda, no un carril vacio.
      canvas.drawRect(
        Rect.fromLTWH(0, _barTop, 5, _barH),
        Paint()..color = tone,
      );
    }

    // Cortes del motor.
    final Paint cut = Paint()
      ..color = palette.paper
      ..strokeWidth = 1.5;
    for (final int boundary in const <int>[30, 70]) {
      final double x = w * boundary / 100.0;
      canvas.drawLine(Offset(x, _barTop), Offset(x, barBottom), cut);
    }

    canvas.drawRect(
      Rect.fromLTWH(0, _barTop, w, _barH),
      Paint()
        ..color = palette.line
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1,
    );

    // Marcador.
    final double mx = (w * value.clamp(0.0, 100.0) / 100.0).clamp(1.0, w - 1);
    final Path marker = Path()
      ..moveTo(mx - 5, 0)
      ..lineTo(mx + 5, 0)
      ..lineTo(mx, _markerH)
      ..close();
    canvas.drawPath(marker, Paint()..color = palette.text);

    // Valores de la escala. Digitos de ancho fijo para que las cifras
    // queden a plomo sobre los cortes del motor.
    final TextStyle tick = AlertaType.mono(
      size: 9.5,
      weight: FontWeight.w600,
      color: palette.textFaint,
    );
    _label(canvas, '0', 0, w, tick, barBottom + 5);
    _label(canvas, '30', w * 0.30, w, tick, barBottom + 5);
    _label(canvas, '70', w * 0.70, w, tick, barBottom + 5);
    _label(canvas, '100', w, w, tick, barBottom + 5);
  }

  void _label(
    Canvas canvas,
    String text,
    double x,
    double maxW,
    TextStyle style,
    double y,
  ) {
    final TextPainter tp = TextPainter(
      text: TextSpan(text: text, style: style),
      textDirection: TextDirection.ltr,
    )..layout();
    double dx = x - tp.width / 2;
    if (dx < 0) dx = 0;
    if (dx + tp.width > maxW) dx = maxW - tp.width;
    tp.paint(canvas, Offset(dx, y));
  }

  @override
  bool shouldRepaint(_RiskAxisPainter old) {
    return old.value != value ||
        old.score != score ||
        old.tone != tone ||
        old.palette != palette;
  }
}

/// Fila de evidencia: peso, identificador tecnico, severidad y explicacion.
/// La explicabilidad del motor es el producto; aqui se tabula, no se narra.
///
/// No es una tarjeta: filete de margen a la izquierda (como una marca de
/// revision), columna de pesos separada por regla y linea base. Asi la unica
/// caja cerrada de la pantalla sigue siendo el veredicto.
class EvidenceRow extends StatelessWidget {
  const EvidenceRow({super.key, required this.signal, required this.maxWeight});

  final Signal signal;
  final int maxWeight;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);

    final bool esConfianza = signal.weight < 0;
    final bool esContexto = signal.weight == 0;

    final Color tone = esConfianza
        ? p.safe
        : (esContexto ? p.neutral : p.severity(signal.severity));

    final String token = esConfianza
        ? 'CONFIANZA'
        : (esContexto ? 'CONTEXTO' : _severityLabel(signal.severity));

    final String peso = esContexto
        ? '0'
        : '${signal.weight > 0 ? '+' : ''}${signal.weight}';

    final double factor = maxWeight <= 0
        ? 0.0
        : (signal.weight.abs() / maxWeight).clamp(0.0, 1.0);

    return Container(
      decoration: BoxDecoration(
        border: Border(
          left: BorderSide(color: tone, width: 3),
          bottom: BorderSide(color: p.line),
        ),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          // Columna de pesos: cifras a plomo, como un libro de cuentas.
          SizedBox(
            width: 52,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(0, AlertaSpace.md, 10, 0),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.end,
                children: <Widget>[
                  Text(
                    peso,
                    style: AlertaType.mono(
                      size: 16,
                      weight: FontWeight.w800,
                      color: esContexto ? p.textFaint : tone,
                      letterSpacing: -0.5,
                    ),
                  ),
                  const SizedBox(height: 1),
                  Text(
                    'peso',
                    style: AlertaType.label.copyWith(
                      fontSize: 10,
                      color: p.textFaint,
                    ),
                  ),
                ],
              ),
            ),
          ),
          Expanded(
            child: Container(
              decoration: BoxDecoration(
                border: Border(left: BorderSide(color: p.line)),
              ),
              padding: const EdgeInsets.fromLTRB(
                AlertaSpace.md,
                AlertaSpace.md,
                AlertaSpace.sm,
                AlertaSpace.md,
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Row(
                    children: <Widget>[
                      Expanded(
                        child: Text(
                          signal.id.isEmpty ? 'SIN_IDENTIFICADOR' : signal.id,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: AlertaType.mono(
                            size: 12.5,
                            weight: FontWeight.w700,
                            color: p.text,
                            letterSpacing: 0.2,
                          ),
                        ),
                      ),
                      const SizedBox(width: AlertaSpace.sm),
                      StateTag(token, color: tone),
                    ],
                  ),
                  if (signal.message.isNotEmpty) ...<Widget>[
                    const SizedBox(height: 5),
                    Text(
                      signal.message,
                      style: AlertaType.bodySm.copyWith(color: p.textMuted),
                    ),
                  ],
                  if (!esContexto) ...<Widget>[
                    const SizedBox(height: 9),
                    Container(
                      height: 3,
                      color: p.panelAlt,
                      child: FractionallySizedBox(
                        alignment: Alignment.centerLeft,
                        widthFactor: factor == 0 ? 0.04 : factor,
                        child: ColoredBox(color: tone),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }

  static String _severityLabel(String severity) {
    switch (severity.toUpperCase()) {
      case 'CRITICAL':
        return 'CRITICA';
      case 'HIGH':
        return 'ALTA';
      case 'MEDIUM':
        return 'MEDIA';
      case 'LOW':
        return 'BAJA';
      default:
        return severity.toUpperCase();
    }
  }
}

/// Tabla de evidencia agrupada por el efecto de cada senal sobre el puntaje.
class EvidenceTable extends StatelessWidget {
  const EvidenceTable({super.key, required this.signals});

  final List<Signal> signals;

  @override
  Widget build(BuildContext context) {
    if (signals.isEmpty) {
      return const EmptyBlock(
        title: 'Sin senales registradas',
        detail: 'El motor no devolvio indicadores para este enlace.',
      );
    }

    final List<Signal> riesgo =
        signals.where((Signal s) => s.weight > 0).toList()
          ..sort((Signal a, Signal b) => b.weight.compareTo(a.weight));
    final List<Signal> confianza =
        signals.where((Signal s) => s.weight < 0).toList()
          ..sort((Signal a, Signal b) => a.weight.compareTo(b.weight));
    final List<Signal> contexto = signals
        .where((Signal s) => s.weight == 0)
        .toList();

    int maxWeight = 0;
    for (final Signal s in signals) {
      final int abs = s.weight.abs();
      if (abs > maxWeight) maxWeight = abs;
    }
    if (maxWeight < 10) maxWeight = 10;

    final List<Widget> children = <Widget>[];

    void grupo(String titulo, List<Signal> lista) {
      if (lista.isEmpty) return;
      children.add(
        Padding(
          padding: EdgeInsets.only(
            top: children.isEmpty ? 0 : AlertaSpace.xl,
            bottom: AlertaSpace.sm,
          ),
          child: SectionHeading(titulo, count: lista.length),
        ),
      );
      for (final Signal s in lista) {
        children.add(EvidenceRow(signal: s, maxWeight: maxWeight));
      }
    }

    grupo('Indicios de riesgo', riesgo);
    grupo('Factores de confianza', confianza);
    grupo('Contexto', contexto);

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: children,
    );
  }
}

/// Fila de un analisis en una lista (inicio e historial).
/// Puntaje, filete de color y la palabra del nivel: tres codificaciones del
/// mismo dato para que no dependa solo del color.
class AnalysisListRow extends StatelessWidget {
  const AnalysisListRow({
    super.key,
    required this.analysis,
    required this.onTap,
  });

  final UrlAnalysis analysis;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final Color tone = p.risk(analysis.riskLevel);

    return InkWell(
      onTap: onTap,
      child: Container(
        decoration: BoxDecoration(
          border: Border(
            left: BorderSide(color: tone, width: 3),
            bottom: BorderSide(color: p.line),
          ),
        ),
        padding: const EdgeInsets.fromLTRB(
          AlertaSpace.md,
          AlertaSpace.md,
          AlertaSpace.sm,
          AlertaSpace.md,
        ),
        child: Row(
          children: <Widget>[
            SizedBox(
              width: 38,
              child: Text(
                analysis.score.toString(),
                textAlign: TextAlign.right,
                style: AlertaType.display.copyWith(fontSize: 19, color: tone),
              ),
            ),
            const SizedBox(width: AlertaSpace.md),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  MonoUrl(analysis.url, size: 12.5, maxLines: 1),
                  const SizedBox(height: 3),
                  // Wrap y no Row: en un telefono estrecho o con texto grande
                  // la hora baja a otra linea en vez de desbordarse.
                  Wrap(
                    alignment: WrapAlignment.spaceBetween,
                    spacing: AlertaSpace.sm,
                    runSpacing: 2,
                    children: <Widget>[
                      Text(
                        analysis.riskLevel == RiskLevel.safe
                            ? 'Sin riesgo'
                            : 'Riesgo ${analysis.riskLevel.displayName.toLowerCase()}',
                        style: AlertaType.label.copyWith(color: tone),
                      ),
                      Text(
                        formatearTiempoRelativo(analysis.analyzedAt),
                        style: AlertaType.label.copyWith(
                          fontWeight: FontWeight.w400,
                          color: p.textFaint,
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            Icon(Icons.chevron_right, size: 18, color: p.textFaint),
          ],
        ),
      ),
    );
  }
}

/// Tiempo transcurrido en lenguaje llano.
String formatearTiempoRelativo(DateTime dt) {
  final Duration diff = DateTime.now().difference(dt);
  if (diff.inMinutes < 1) return 'Ahora mismo';
  if (diff.inMinutes < 60) return 'Hace ${diff.inMinutes} min';
  if (diff.inHours < 24) return 'Hace ${diff.inHours} h';
  if (diff.inDays < 7) return 'Hace ${diff.inDays} d';
  return '${dt.day}/${dt.month}/${dt.year}';
}
