import 'package:flutter/material.dart';

import '../theme/app_theme.dart';
import 'forensic.dart';

/// Estado "analizando": el barrido recorre el enlace y el cronometro corre.
/// Responde a una accion del usuario y comunica dos cosas reales: que hay
/// trabajo en curso y cuanto lleva. El cronometro va en monoespaciada porque
/// cambia diez veces por segundo y si no, baila.
class ScanPanel extends StatefulWidget {
  const ScanPanel({super.key, required this.url, required this.startedAt});

  final String url;
  final DateTime startedAt;

  @override
  State<ScanPanel> createState() => _ScanPanelState();
}

class _ScanPanelState extends State<ScanPanel>
    with SingleTickerProviderStateMixin {
  late final AnimationController _controller = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1500),
  )..repeat();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);

    return Container(
      decoration: BoxDecoration(
        color: p.panel,
        borderRadius: AlertaRadius.panel,
        border: Border.all(color: p.lineStrong),
      ),
      clipBehavior: Clip.antiAlias,
      child: AnimatedBuilder(
        animation: _controller,
        builder: (BuildContext context, Widget? child) {
          final double t = _controller.value;
          final double seconds =
              DateTime.now().difference(widget.startedAt).inMilliseconds /
                  1000.0;

          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Container(
                color: p.panelAlt,
                padding: const EdgeInsets.symmetric(
                  horizontal: AlertaSpace.md,
                  vertical: AlertaSpace.sm,
                ),
                child: Row(
                  children: <Widget>[
                    // El testigo parpadea con el barrido, no por decorado.
                    StatusLed(p.text, on: t < 0.5),
                    const SizedBox(width: AlertaSpace.sm),
                    Text(
                      'Analizando enlace',
                      style: AlertaType.section.copyWith(
                        fontSize: 13,
                        color: p.text,
                      ),
                    ),
                    const Spacer(),
                    Text(
                      '${seconds.toStringAsFixed(1)} s',
                      style: AlertaType.mono(
                        size: 12,
                        weight: FontWeight.w700,
                        color: p.textMuted,
                      ),
                    ),
                  ],
                ),
              ),
              Container(height: 1, color: p.line),
              SizedBox(
                height: 58,
                child: Stack(
                  children: <Widget>[
                    Positioned.fill(
                      child: FractionallySizedBox(
                        alignment: Alignment.centerLeft,
                        widthFactor: t,
                        heightFactor: 1,
                        child: ColoredBox(
                          color: p.text.withValues(alpha: 0.06),
                        ),
                      ),
                    ),
                    Positioned.fill(
                      child: Align(
                        alignment: Alignment(-1 + 2 * t, 0),
                        child: Container(width: 2, color: p.text),
                      ),
                    ),
                    Positioned.fill(
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: AlertaSpace.md,
                        ),
                        child: Align(
                          alignment: Alignment.centerLeft,
                          child: MonoUrl(widget.url, size: 13, maxLines: 2),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}
