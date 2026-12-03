import 'package:flutter/material.dart';

import '../../models/explicacion.dart';
import '../../services/api_service.dart';
import '../theme/app_theme.dart';
import 'forensic.dart';

/// Funcion que trae la explicacion del servidor. Se inyecta para poder
/// probar la seccion sin red.
typedef CargarExplicacion = Future<Explicacion> Function();

/// Caracteristicas que el backend codifica como 0/1: se leen como "si"/"no".
const Set<String> _binarias = <String>{
  'has_https',
  'has_port',
  'has_at_symbol',
  'contains_ip',
  'has_punycode',
  'shortener_detected',
  'paste_service_detected',
  'tld_risk',
  'excessive_subdomains',
  'brand_impersonation',
};

enum _Estado { inicial, cargando, listo, error }

/// Seccion "Por que" del resultado.
///
/// Se carga bajo demanda: la consulta al modelo cuesta una llamada extra al
/// servidor y no todo el mundo la necesita. Si falla, la seccion muestra el
/// motivo y un boton para reintentar; el resto de la pantalla no se toca.
class ExplanationSection extends StatefulWidget {
  const ExplanationSection({super.key, required this.cargar});

  final CargarExplicacion cargar;

  @override
  State<ExplanationSection> createState() => _ExplanationSectionState();
}

class _ExplanationSectionState extends State<ExplanationSection> {
  _Estado _estado = _Estado.inicial;
  Explicacion? _explicacion;
  String _error = '';

  Future<void> _pedir() async {
    setState(() => _estado = _Estado.cargando);
    try {
      final Explicacion e = await widget.cargar();
      if (!mounted) return;
      setState(() {
        _explicacion = e;
        _estado = _Estado.listo;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e is ApiException
            ? e.message
            : 'No se pudo obtener la explicacion del modelo.';
        _estado = _Estado.error;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    switch (_estado) {
      case _Estado.inicial:
        return _inicial(p);
      case _Estado.cargando:
        return _cargando(p);
      case _Estado.error:
        return _fallo(p);
      case _Estado.listo:
        return _contenido(p, _explicacion!);
    }
  }

  Widget _inicial(AlertaPalette p) {
    return ForensicPanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'El modelo de aprendizaje automatico puede mostrar que rasgos del '
            'enlace movieron su estimacion y cuanto. Se consulta al servidor '
            'solo si lo pides.',
            style: AlertaType.bodySm.copyWith(color: p.textMuted),
          ),
          const SizedBox(height: AlertaSpace.md),
          OutlinedButton.icon(
            key: const Key('explicacion-ver'),
            onPressed: _pedir,
            icon: const Icon(Icons.manage_search, size: 18),
            label: const Text('Ver por que'),
          ),
        ],
      ),
    );
  }

  Widget _cargando(AlertaPalette p) {
    return ForensicPanel(
      child: Row(
        children: <Widget>[
          SizedBox(
            width: 14,
            height: 14,
            child: CircularProgressIndicator(strokeWidth: 2, color: p.text),
          ),
          const SizedBox(width: AlertaSpace.md),
          Expanded(
            child: Text(
              'Consultando al modelo',
              style: AlertaType.bodySm.copyWith(color: p.textMuted),
            ),
          ),
        ],
      ),
    );
  }

  Widget _fallo(AlertaPalette p) {
    return ForensicPanel(
      key: const Key('explicacion-error'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Padding(
                padding: const EdgeInsets.only(top: 1),
                child: Icon(Icons.error_outline, size: 17, color: p.textMuted),
              ),
              const SizedBox(width: AlertaSpace.sm),
              Expanded(
                child: Text(
                  'No se pudo cargar la explicacion',
                  style: AlertaType.section.copyWith(color: p.text),
                ),
              ),
            ],
          ),
          const SizedBox(height: AlertaSpace.xs),
          Text(_error, style: AlertaType.bodySm.copyWith(color: p.textMuted)),
          const SizedBox(height: AlertaSpace.xs),
          Text(
            'El veredicto de arriba sigue siendo valido.',
            style: AlertaType.bodySm.copyWith(color: p.textFaint),
          ),
          const SizedBox(height: AlertaSpace.md),
          OutlinedButton.icon(
            key: const Key('explicacion-reintentar'),
            onPressed: _pedir,
            icon: const Icon(Icons.refresh, size: 18),
            label: const Text('Reintentar'),
          ),
        ],
      ),
    );
  }

  Widget _contenido(AlertaPalette p, Explicacion e) {
    double maximo = 0;
    for (final AporteExplicacion a in e.aportes) {
      if (a.puntos.abs() > maximo) maximo = a.puntos.abs();
    }

    return ForensicPanel(
      key: const Key('explicacion-lista'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          MetaRow(
            'Probabilidad del modelo',
            '${formatearPuntos(e.probabilidadPhishing, signo: false)} %',
            mono: true,
          ),
          const SizedBox(height: AlertaSpace.sm),
          Text(e.resumen, style: AlertaType.body.copyWith(color: p.text)),
          const SizedBox(height: AlertaSpace.md),
          Text(
            'Puntos: cuanto cambiaria la probabilidad si el enlace tuviera, en '
            'ese rasgo, el valor de un enlace normal.',
            style: AlertaType.bodySm.copyWith(color: p.textFaint),
          ),
          const SizedBox(height: AlertaSpace.sm),
          if (e.aportes.isEmpty)
            Padding(
              padding: const EdgeInsets.only(top: AlertaSpace.sm),
              child: Text(
                'Ningun rasgo se aparta lo suficiente de un enlace normal '
                'como para mover la estimacion.',
                style: AlertaType.bodySm.copyWith(color: p.textMuted),
              ),
            )
          else
            for (final AporteExplicacion a in e.aportes)
              AporteRow(aporte: a, maximo: maximo),
        ],
      ),
    );
  }
}

/// Una fila por aporte: nombre, cifra de puntos, barra divergente y rotulo.
/// Rojo sube el riesgo y verde lo baja, pero el sentido tambien va escrito
/// (signo, flecha y rotulo), para que no dependa del color.
class AporteRow extends StatelessWidget {
  const AporteRow({super.key, required this.aporte, required this.maximo});

  final AporteExplicacion aporte;

  /// Mayor |puntos| de la lista: fija la escala de las barras.
  final double maximo;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final bool sube = aporte.subeRiesgo;
    final Color tone = sube ? p.high : p.safe;
    final double fraccion = maximo <= 0
        ? 0
        : (aporte.puntos.abs() / maximo).clamp(0.04, 1.0);

    return Container(
      padding: const EdgeInsets.symmetric(vertical: AlertaSpace.md),
      decoration: BoxDecoration(
        border: Border(top: BorderSide(color: p.line)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Expanded(
                child: Text(
                  aporte.nombre,
                  style: AlertaType.section.copyWith(
                    fontSize: 13.5,
                    color: p.text,
                  ),
                ),
              ),
              const SizedBox(width: AlertaSpace.sm),
              Text(
                '${formatearPuntos(aporte.puntos)} pts',
                style: AlertaType.mono(
                  size: 14,
                  weight: FontWeight.w800,
                  color: tone,
                ),
              ),
            ],
          ),
          const SizedBox(height: AlertaSpace.sm),
          _BarraDivergente(fraccion: fraccion, sube: sube, color: tone),
          const SizedBox(height: AlertaSpace.sm),
          Wrap(
            spacing: AlertaSpace.sm,
            runSpacing: AlertaSpace.xs,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              StateTag(
                sube ? 'SUBE EL RIESGO' : 'BAJA EL RIESGO',
                color: tone,
                icon: sube ? Icons.arrow_upward : Icons.arrow_downward,
              ),
              Text(
                'aqui ${_valor(aporte.valor)} · normal '
                '${_valor(aporte.valorTipico)}',
                style: AlertaType.bodySm.copyWith(
                  fontSize: 12,
                  color: p.textMuted,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  String _valor(num? v) {
    if (v == null) return '-';
    if (_binarias.contains(aporte.caracteristica) && (v == 0 || v == 1)) {
      return v == 1 ? 'si' : 'no';
    }
    if (v == v.roundToDouble()) return v.round().toString();
    return v.toStringAsFixed(2).replaceAll('.', ',');
  }
}

/// Barra centrada en cero: hacia la derecha sube el riesgo, hacia la
/// izquierda lo baja. La posicion repite el sentido que ya dice el texto.
class _BarraDivergente extends StatelessWidget {
  const _BarraDivergente({
    required this.fraccion,
    required this.sube,
    required this.color,
  });

  final double fraccion;
  final bool sube;
  final Color color;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    Widget mitad({required bool activa, required Alignment lado}) {
      return Expanded(
        child: Container(
          height: 8,
          color: p.panelAlt,
          alignment: lado,
          child: FractionallySizedBox(
            widthFactor: activa ? fraccion : 0,
            heightFactor: 1,
            child: ColoredBox(color: color),
          ),
        ),
      );
    }

    return ExcludeSemantics(
      child: Row(
        children: <Widget>[
          mitad(activa: !sube, lado: Alignment.centerRight),
          Container(width: 1, height: 14, color: p.lineStrong),
          mitad(activa: sube, lado: Alignment.centerLeft),
        ],
      ),
    );
  }
}

/// Cifra con una decimal y coma decimal; con signo si se pide.
String formatearPuntos(double v, {bool signo = true}) {
  final String cuerpo = v.abs().toStringAsFixed(1).replaceAll('.', ',');
  if (!signo) return cuerpo;
  if (v > 0) return '+$cuerpo';
  if (v < 0) return '-$cuerpo';
  return cuerpo;
}
