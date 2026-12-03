import 'package:flutter/material.dart';

import '../theme/app_theme.dart';

// ---------------------------------------------------------------------------
// Primitivas visuales compartidas.
// Todas leen sus colores de AlertaPalette: aqui no hay colores literales.
// ---------------------------------------------------------------------------

/// Barra superior: titulo a la izquierda, sin sombra, cerrada con un filete.
/// El filete sustituye a la sombra difusa porque marca el limite exacto del
/// contenido desplazable.
PreferredSizeWidget forensicAppBar(
  BuildContext context, {
  required String title,
  List<Widget> actions = const <Widget>[],
}) {
  final AlertaPalette p = AlertaPalette.of(context);
  return AppBar(
    toolbarHeight: 56,
    actions: actions,
    title: Text(title, style: AlertaType.title.copyWith(color: p.text)),
    bottom: PreferredSize(
      preferredSize: const Size.fromHeight(1),
      child: Container(height: 1, color: p.line),
    ),
  );
}

/// Titulo de seccion con regla hasta el margen y contador opcional.
/// La regla separa bloques de un informe; el numero dice cuantos registros
/// hay debajo.
class SectionHeading extends StatelessWidget {
  const SectionHeading(this.label, {super.key, this.count, this.color});

  final String label;
  final int? count;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final Color tone = color ?? p.text;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.center,
      children: <Widget>[
        Flexible(
          child: Text(
            label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: AlertaType.section.copyWith(color: tone),
          ),
        ),
        const SizedBox(width: AlertaSpace.md),
        Expanded(child: Container(height: 1, color: p.line)),
        if (count != null) ...<Widget>[
          const SizedBox(width: AlertaSpace.sm),
          Text(
            count.toString(),
            style: AlertaType.label.copyWith(
              color: p.textFaint,
              fontWeight: FontWeight.w700,
            ),
          ),
        ],
      ],
    );
  }
}

/// Bloque de contenido delimitado por filete. Sin sombra, sin elevacion:
/// el filete marca donde empieza y acaba el dato, que es lo que hace falta
/// saber; la sombra solo simularia profundidad.
///
/// No lleva cabecera propia: el unico dispositivo de titulo de la app es
/// SectionHeading, encima del bloque.
class ForensicPanel extends StatelessWidget {
  const ForensicPanel({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(AlertaSpace.lg),
    this.background,
  });

  final Widget child;
  final EdgeInsetsGeometry padding;
  final Color? background;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);

    return Container(
      padding: padding,
      decoration: BoxDecoration(
        color: background ?? p.panel,
        borderRadius: AlertaRadius.panel,
        border: Border.all(color: p.line),
      ),
      child: child,
    );
  }
}

/// URL en monoespaciada con el host destacado. La monoespaciada se reserva
/// para la evidencia tecnica: enlace, dominio e identificador de senal.
class MonoUrl extends StatelessWidget {
  const MonoUrl(
    this.url, {
    super.key,
    this.size = 13.5,
    this.maxLines,
    this.hostColor,
  });

  final String url;
  final double size;
  final int? maxLines;
  final Color? hostColor;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);

    String prefix = '';
    String rest = url;
    final int sep = url.indexOf('://');
    if (sep != -1) {
      prefix = url.substring(0, sep + 3);
      rest = url.substring(sep + 3);
    }

    int cut = rest.length;
    for (final String ch in const <String>['/', '?', '#']) {
      final int i = rest.indexOf(ch);
      if (i != -1 && i < cut) cut = i;
    }
    final String host = rest.substring(0, cut);
    final String tail = rest.substring(cut);

    final TextStyle faint = AlertaType.mono(size: size, color: p.textFaint);
    final TextStyle strong = AlertaType.mono(
      size: size,
      weight: FontWeight.w700,
      color: hostColor ?? p.text,
      letterSpacing: 0.1,
    );
    final TextStyle muted = AlertaType.mono(size: size, color: p.textMuted);

    return Text.rich(
      TextSpan(
        children: <TextSpan>[
          if (prefix.isNotEmpty) TextSpan(text: prefix, style: faint),
          TextSpan(text: host, style: strong),
          if (tail.isNotEmpty) TextSpan(text: tail, style: muted),
        ],
      ),
      maxLines: maxLines,
      overflow: maxLines == null ? TextOverflow.clip : TextOverflow.ellipsis,
    );
  }
}

/// Franja de rayas diagonales. La densidad codifica el riesgo sin depender
/// del color (daltonismo): plana = seguro, densa = maliciosa.
/// Se usa en un solo lugar de la app: el veredicto.
class HazardBand extends StatelessWidget {
  const HazardBand({
    super.key,
    required this.color,
    required this.density,
    this.height = 10,
    this.background,
  });

  final Color color;

  /// 0 = barra solida, 1 = rayas separadas, 2 = medias, 3 = densas.
  final int density;
  final double height;
  final Color? background;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: height,
      width: double.infinity,
      child: CustomPaint(
        painter: _HazardPainter(
          color: color,
          density: density,
          background: background,
        ),
      ),
    );
  }
}

class _HazardPainter extends CustomPainter {
  _HazardPainter({
    required this.color,
    required this.density,
    required this.background,
  });

  final Color color;
  final int density;
  final Color? background;

  @override
  void paint(Canvas canvas, Size size) {
    final Rect rect = Offset.zero & size;
    if (background != null) {
      canvas.drawRect(rect, Paint()..color = background!);
    }
    if (density <= 0) {
      canvas.drawRect(rect, Paint()..color = color);
      return;
    }

    final double step = density == 1 ? 20.0 : (density == 2 ? 13.0 : 9.0);
    final double stroke = density == 1 ? 2.5 : (density == 2 ? 3.5 : 5.0);

    final Paint paint = Paint()
      ..color = color
      ..strokeWidth = stroke
      ..strokeCap = StrokeCap.butt;

    canvas.save();
    canvas.clipRect(rect);
    for (double x = -size.height; x < size.width + size.height; x += step) {
      canvas.drawLine(
        Offset(x, size.height),
        Offset(x + size.height, 0),
        paint,
      );
    }
    canvas.restore();
  }

  @override
  bool shouldRepaint(_HazardPainter old) {
    return old.color != color ||
        old.density != density ||
        old.background != background;
  }
}

/// Token de estado. Unico sitio donde la app usa mayusculas: es una
/// clasificacion cerrada (ALTA, ACTIVA, CONFIANZA), no un rotulo decorativo.
class StateTag extends StatelessWidget {
  const StateTag(
    this.label, {
    super.key,
    this.color,
    this.filled = false,
    this.icon,
  });

  final String label;
  final Color? color;
  final bool filled;
  final IconData? icon;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final Color tone = color ?? p.textMuted;

    return Container(
      padding: EdgeInsets.fromLTRB(icon == null ? 6 : 5, 3, 6, 3),
      decoration: BoxDecoration(
        color: filled ? tone : tone.withValues(alpha: 0.10),
        borderRadius: AlertaRadius.chip,
        border: Border.all(color: filled ? tone : tone.withValues(alpha: 0.45)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          if (icon != null) ...<Widget>[
            Icon(icon, size: 11, color: filled ? p.onFilled(tone) : tone),
            const SizedBox(width: 4),
          ],
          // Flexible: en un hueco estrecho el token se recorta en vez de
          // desbordar su fila.
          Flexible(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: AlertaType.tag.copyWith(
                color: filled ? p.onFilled(tone) : tone,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Testigo cuadrado de estado. Cuadrado, no circulo: lee como piloto de equipo.
class StatusLed extends StatelessWidget {
  const StatusLed(this.color, {super.key, this.on = true, this.size = 9});

  final Color color;
  final bool on;
  final double size;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: on ? color : Colors.transparent,
        border: Border.all(color: color, width: 1.5),
      ),
    );
  }
}

/// Linea de estado de un subsistema: filete de color, nombre, token y accion.
/// El filete da la lectura rapida; el token la da sin depender del color.
class StatusLine extends StatelessWidget {
  const StatusLine({
    super.key,
    required this.name,
    required this.detail,
    required this.state,
    required this.tone,
    this.actionLabel,
    this.onAction,
    this.active = true,
  });

  final String name;
  final String detail;
  final String state;
  final Color tone;
  final String? actionLabel;
  final VoidCallback? onAction;
  final bool active;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);

    return Container(
      margin: const EdgeInsets.only(bottom: AlertaSpace.sm),
      decoration: BoxDecoration(
        color: p.panel,
        border: Border(
          left: BorderSide(color: tone, width: 3),
          top: BorderSide(color: p.line),
          right: BorderSide(color: p.line),
          bottom: BorderSide(color: p.line),
        ),
        // Sin borderRadius: Flutter no puede redondear un borde con lados de
        // distinto color (falla al pintar). El filete de color manda.
      ),
      padding: const EdgeInsets.fromLTRB(
        AlertaSpace.md,
        AlertaSpace.md,
        AlertaSpace.sm,
        AlertaSpace.md,
      ),
      // En un telefono la accion va debajo del detalle: al lado le quitaria
      // casi la mitad del ancho al nombre y al token.
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) {
          final bool accionDebajo =
              actionLabel != null && constraints.maxWidth < 420;
          final Widget? accion = actionLabel == null
              ? null
              : TextButton(onPressed: onAction, child: Text(actionLabel!));
          return Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Padding(
                padding: const EdgeInsets.only(top: 3),
                child: StatusLed(tone, on: active),
              ),
              const SizedBox(width: AlertaSpace.md),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    // Wrap y no Row: si el nombre y el token no caben en una
                    // linea (telefono estrecho, texto grande), el token baja.
                    Wrap(
                      spacing: AlertaSpace.sm,
                      runSpacing: AlertaSpace.xs,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: <Widget>[
                        Text(
                          name,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: AlertaType.section.copyWith(
                            fontSize: 13.5,
                            color: p.text,
                          ),
                        ),
                        StateTag(state, color: tone),
                      ],
                    ),
                    const SizedBox(height: 3),
                    Text(
                      detail,
                      style: AlertaType.bodySm.copyWith(color: p.textMuted),
                    ),
                    if (accionDebajo) ...<Widget>[
                      const SizedBox(height: AlertaSpace.xs),
                      Transform.translate(
                        // Alinea el rotulo del boton con el texto de arriba.
                        offset: const Offset(-10, 0),
                        child: accion!,
                      ),
                    ],
                  ],
                ),
              ),
              if (accion != null && !accionDebajo) ...<Widget>[
                const SizedBox(width: AlertaSpace.sm),
                accion,
              ],
            ],
          );
        },
      ),
    );
  }
}

/// Fila de dato: etiqueta, regla y valor. La monoespaciada solo se activa
/// cuando el valor es evidencia tecnica.
class MetaRow extends StatelessWidget {
  const MetaRow(
    this.label,
    this.value, {
    super.key,
    this.valueColor,
    this.mono = false,
  });

  final String label;
  final String value;
  final Color? valueColor;
  final bool mono;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 6),
      // La etiqueta y el valor se reparten el ancho con topes, para que en
      // un telefono estrecho o con texto grande ninguno empuje al otro fuera.
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) {
          final double ancho = constraints.maxWidth;
          return Row(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: <Widget>[
              ConstrainedBox(
                constraints: BoxConstraints(maxWidth: ancho * 0.42),
                child: Text(
                  label,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: AlertaType.label.copyWith(color: p.textMuted),
                ),
              ),
              const SizedBox(width: AlertaSpace.sm),
              Expanded(
                child: Padding(
                  padding: const EdgeInsets.only(bottom: 4),
                  child: Container(height: 1, color: p.line),
                ),
              ),
              const SizedBox(width: AlertaSpace.sm),
              ConstrainedBox(
                constraints: BoxConstraints(
                  maxWidth: (ancho * 0.58 - 2 * AlertaSpace.sm).clamp(0, 200),
                ),
                child: Text(
                  value,
                  textAlign: TextAlign.right,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: mono
                      ? AlertaType.mono(
                          size: 12.5,
                          weight: FontWeight.w600,
                          color: valueColor ?? p.text,
                        )
                      : AlertaType.bodySm.copyWith(
                          fontWeight: FontWeight.w600,
                          color: valueColor ?? p.text,
                        ),
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}

/// Pantalla vacia: dice que falta y ofrece la accion que la llena.
class EmptyBlock extends StatelessWidget {
  const EmptyBlock({
    super.key,
    required this.title,
    required this.detail,
    this.action,
  });

  final String title;
  final String detail;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(AlertaSpace.lg),
      decoration: BoxDecoration(
        color: p.panelAlt.withValues(alpha: p.isDark ? 0.45 : 0.6),
        borderRadius: AlertaRadius.panel,
        border: Border.all(color: p.line),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(title, style: AlertaType.section.copyWith(color: p.text)),
          const SizedBox(height: AlertaSpace.xs),
          Text(detail, style: AlertaType.bodySm.copyWith(color: p.textMuted)),
          if (action != null) ...<Widget>[
            const SizedBox(height: AlertaSpace.md),
            Align(alignment: Alignment.centerLeft, child: action!),
          ],
        ],
      ),
    );
  }
}

/// Boton primario: bloque de tinta. El rotulo dice lo que ocurre al pulsarlo
/// y conserva el mismo nombre durante todo el flujo.
class PrimaryAction extends StatelessWidget {
  const PrimaryAction({
    super.key,
    required this.label,
    required this.onPressed,
    this.icon,
    this.busy = false,
    this.color,
  });

  final String label;
  final VoidCallback? onPressed;
  final IconData? icon;
  final bool busy;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final Color fill = color ?? p.text;
    final Color ink = p.onFilled(fill);

    return SizedBox(
      width: double.infinity,
      child: ElevatedButton(
        onPressed: busy ? null : onPressed,
        style: ElevatedButton.styleFrom(
          backgroundColor: fill,
          foregroundColor: ink,
          disabledBackgroundColor: p.lineStrong,
          disabledForegroundColor: p.onFilled(p.lineStrong),
        ),
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: <Widget>[
            if (busy)
              SizedBox(
                width: 13,
                height: 13,
                child: CircularProgressIndicator(
                  strokeWidth: 2,
                  color: p.onFilled(p.lineStrong),
                ),
              )
            else if (icon != null)
              Icon(icon, size: 17),
            if (busy || icon != null) const SizedBox(width: AlertaSpace.sm),
            Flexible(
              child: Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: AlertaType.action,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
