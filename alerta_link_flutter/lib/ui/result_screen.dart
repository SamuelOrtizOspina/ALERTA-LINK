import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../models/explicacion.dart';
import '../models/url_analysis.dart';
import '../services/api_service.dart';
import 'theme/app_theme.dart';
import 'widgets/explanation.dart';
import 'widgets/forensic.dart';
import 'widgets/verdict.dart';

/// Resultado del analisis.
///
/// La pantalla esta ordenada como un dictamen: veredicto, evidencia que lo
/// sostiene, por que lo dijo el modelo, que hacer, y al final la ficha
/// tecnica.
class ResultScreen extends StatefulWidget {
  final UrlAnalysis analysis;

  /// Trae la explicacion del modelo. Por defecto llama a POST /explain;
  /// las pruebas pasan una funcion simulada.
  final Future<Explicacion> Function(String url) explicar;

  const ResultScreen({
    super.key,
    required this.analysis,
    this.explicar = ApiService.explain,
  });

  @override
  State<ResultScreen> createState() => _ResultScreenState();
}

class _ResultScreenState extends State<ResultScreen>
    with SingleTickerProviderStateMixin {
  /// Evita reportes duplicados del mismo analisis
  bool _yaReportado = false;
  bool _enviandoReporte = false;

  /// Unico movimiento no solicitado de la app: la llegada del veredicto.
  /// El puntaje sube y el marcador se coloca en la escala; el resto de la
  /// pantalla entra quieta.
  late final AnimationController _entrada = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 700),
  );
  bool _entradaIniciada = false;

  UrlAnalysis get analysis => widget.analysis;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_entradaIniciada) return;
    _entradaIniciada = true;
    // Si el sistema pide menos movimiento, el veredicto aparece ya colocado.
    if (MediaQuery.of(context).disableAnimations) {
      _entrada.value = 1.0;
    } else {
      _entrada.forward();
    }
  }

  @override
  void dispose() {
    _entrada.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final List<String> recomendaciones = analysis.recommendations;

    return Scaffold(
      appBar: forensicAppBar(
        context,
        title: 'Resultado del analisis',
        actions: <Widget>[
          IconButton(
            tooltip: 'Copiar enlace',
            icon: const Icon(Icons.content_copy, size: 18),
            onPressed: _copiarUrl,
          ),
          const SizedBox(width: AlertaSpace.xs),
        ],
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(
          AlertaSpace.gutter,
          AlertaSpace.lg,
          AlertaSpace.gutter,
          AlertaSpace.xxl,
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            AnimatedBuilder(
              animation: _entrada,
              builder: (BuildContext context, Widget? child) {
                return VerdictPanel(
                  analysis: analysis,
                  progress: Curves.easeOutCubic.transform(_entrada.value),
                  onCopyUrl: _copiarUrl,
                );
              },
            ),
            const SizedBox(height: AlertaSpace.xl),

            SectionHeading('Evidencia', count: analysis.signals.length),
            const SizedBox(height: AlertaSpace.sm),
            Text(
              'Cada fila es un control que el motor aplico sobre el enlace. '
              'El peso indica cuanto empuja ese hallazgo hacia el riesgo.',
              style: AlertaType.bodySm.copyWith(color: p.textMuted),
            ),
            const SizedBox(height: AlertaSpace.md),
            EvidenceTable(signals: analysis.signals),
            const SizedBox(height: AlertaSpace.xl),

            // Explicabilidad del modelo (POST /explain), bajo demanda.
            const SectionHeading('Por que'),
            const SizedBox(height: AlertaSpace.md),
            ExplanationSection(
              cargar: () => widget.explicar(analysis.url),
            ),
            const SizedBox(height: AlertaSpace.xl),

            if (recomendaciones.isNotEmpty) ...<Widget>[
              const SectionHeading('Que hacer ahora'),
              const SizedBox(height: AlertaSpace.md),
              _buildRecomendaciones(p, recomendaciones),
              const SizedBox(height: AlertaSpace.xl),
            ],

            // RF-10: reporte voluntario
            SectionHeading(
              _yaReportado ? 'Enlace reportado' : 'Reportar el enlace',
            ),
            const SizedBox(height: AlertaSpace.md),
            _buildReporte(p),
            const SizedBox(height: AlertaSpace.xl),

            const SectionHeading('Ficha tecnica'),
            const SizedBox(height: AlertaSpace.md),
            _buildFichaTecnica(p),
          ],
        ),
      ),
    );
  }

  Widget _buildRecomendaciones(AlertaPalette p, List<String> recomendaciones) {
    final Color tone = p.risk(analysis.riskLevel);
    return ForensicPanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          for (int i = 0; i < recomendaciones.length; i++)
            Padding(
              padding: EdgeInsets.only(
                bottom: i == recomendaciones.length - 1 ? 0 : AlertaSpace.md,
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  // Marca de accion, no numeracion: estas medidas no son
                  // pasos en orden, son cosas que conviene hacer.
                  Container(
                    width: 11,
                    height: 2,
                    margin: const EdgeInsets.only(top: 9, right: AlertaSpace.md),
                    color: tone,
                  ),
                  Expanded(
                    child: Text(
                      recomendaciones[i],
                      style: AlertaType.body.copyWith(color: p.text),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }

  // ==========================================================
  // RF-10: Reporte voluntario de enlaces sospechosos
  // ==========================================================

  Widget _buildReporte(AlertaPalette p) {
    return ForensicPanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            _yaReportado
                ? 'El reporte quedo registrado y entra en el ciclo de '
                    'retroalimentacion del motor.'
                : 'Si este enlace es fraudulento, reportalo: se envia el '
                    'enlace, el tipo de amenaza y tu comentario. Nada mas.',
            style: AlertaType.bodySm.copyWith(color: p.textMuted),
          ),
          const SizedBox(height: AlertaSpace.lg),
          if (_yaReportado)
            Row(
              children: <Widget>[
                StateTag('ENVIADO', color: p.safe, icon: Icons.check),
                const SizedBox(width: AlertaSpace.sm),
                Text(
                  'Gracias por contribuir.',
                  style: AlertaType.bodySm.copyWith(color: p.textMuted),
                ),
              ],
            )
          else
            PrimaryAction(
              label: _enviandoReporte ? 'Enviando reporte' : 'Reportar enlace',
              icon: Icons.flag_outlined,
              busy: _enviandoReporte,
              onPressed: _mostrarDialogoReporte,
            ),
        ],
      ),
    );
  }

  /// Pide confirmacion antes de enviar, como exige el RF-10.
  /// Permite elegir el tipo de amenaza y agregar un comentario opcional.
  Future<void> _mostrarDialogoReporte() async {
    final AlertaPalette p = AlertaPalette.of(context);
    String tipoSeleccionado = 'phishing';
    final controladorComentario = TextEditingController();

    InputDecoration decoracion(String label, String? hint) {
      return InputDecoration(
        labelText: label,
        hintText: hint,
        isDense: true,
        labelStyle: AlertaType.label.copyWith(color: p.textMuted),
        border: OutlineInputBorder(
          borderRadius: AlertaRadius.panel,
          borderSide: BorderSide(color: p.line),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: AlertaRadius.panel,
          borderSide: BorderSide(color: p.line),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: AlertaRadius.panel,
          borderSide: BorderSide(color: p.text, width: 1.6),
        ),
      );
    }

    final confirmado = await showDialog<bool>(
      context: context,
      builder: (contextoDialogo) => StatefulBuilder(
        builder: (contexto, actualizarDialogo) => AlertDialog(
          backgroundColor: p.panel,
          surfaceTintColor: Colors.transparent,
          shape: RoundedRectangleBorder(
            borderRadius: AlertaRadius.panel,
            side: BorderSide(color: p.line),
          ),
          titlePadding: const EdgeInsets.fromLTRB(
            AlertaSpace.lg,
            AlertaSpace.lg,
            AlertaSpace.lg,
            AlertaSpace.md,
          ),
          title: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Text(
                'Reportar este enlace',
                style: AlertaType.section.copyWith(color: p.text),
              ),
              const SizedBox(height: AlertaSpace.sm),
              MonoUrl(analysis.url, size: 12.5, maxLines: 2),
            ],
          ),
          content: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                // Los valores deben coincidir con el enum del backend:
                // phishing | malware | scam | unknown
                DropdownButtonFormField<String>(
                  initialValue: tipoSeleccionado,
                  decoration: decoracion('Tipo de amenaza', null),
                  style: AlertaType.bodySm.copyWith(color: p.text),
                  items: const [
                    DropdownMenuItem(
                        value: 'phishing',
                        child: Text('Phishing / suplantacion')),
                    DropdownMenuItem(value: 'malware', child: Text('Malware')),
                    DropdownMenuItem(value: 'scam', child: Text('Estafa')),
                    DropdownMenuItem(
                        value: 'unknown', child: Text('No estoy seguro')),
                  ],
                  onChanged: (valor) => actualizarDialogo(
                      () => tipoSeleccionado = valor ?? 'phishing'),
                ),
                const SizedBox(height: AlertaSpace.md),
                TextField(
                  controller: controladorComentario,
                  maxLines: 2,
                  maxLength: 500,
                  style: AlertaType.bodySm.copyWith(color: p.text),
                  decoration: decoracion(
                    'Comentario (opcional)',
                    'Lo recibi por SMS del banco',
                  ),
                ),
                Text(
                  'El reporte es anonimo: no se envia ningun dato personal.',
                  style: AlertaType.bodySm.copyWith(
                    fontSize: 11.5,
                    color: p.textFaint,
                  ),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(contextoDialogo, false),
              child: const Text('Cancelar'),
            ),
            ElevatedButton(
              onPressed: () => Navigator.pop(contextoDialogo, true),
              child: const Text('Enviar reporte'),
            ),
          ],
        ),
      ),
    );

    if (confirmado != true) return;

    setState(() => _enviandoReporte = true);

    final comentario = controladorComentario.text.trim();
    final exito = await ApiService.reportUrl(
      url: analysis.url,
      label: tipoSeleccionado,
      comment: comentario.isEmpty ? null : comentario,
    );

    if (!mounted) return;

    setState(() {
      _enviandoReporte = false;
      _yaReportado = exito;
    });

    _mostrarAviso(
      exito
          ? 'Enlace reportado. Gracias por contribuir.'
          : 'No se pudo enviar el reporte: el servidor no respondio. '
              'Revisa tu conexion y vuelve a intentarlo.',
      exito,
    );
  }

  Widget _buildFichaTecnica(AlertaPalette p) {
    final bool hayNormalizada = analysis.normalizedUrl.isNotEmpty &&
        analysis.normalizedUrl != analysis.url;

    return ForensicPanel(
      padding: const EdgeInsets.fromLTRB(
        AlertaSpace.lg,
        AlertaSpace.sm,
        AlertaSpace.lg,
        AlertaSpace.md,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          MetaRow('Motor', analysis.modelDisplayName),
          MetaRow('Modo', analysis.modeUsed),
          MetaRow('Senales', analysis.signals.length.toString()),
          MetaRow('Origen', analysis.sourcePackage ?? 'Entrada manual'),
          MetaRow('Analizado', _formatDateTime(analysis.analyzedAt)),
          if (hayNormalizada) ...<Widget>[
            const SizedBox(height: AlertaSpace.md),
            Text(
              'Enlace normalizado',
              style: AlertaType.label.copyWith(color: p.textMuted),
            ),
            const SizedBox(height: AlertaSpace.xs),
            MonoUrl(analysis.normalizedUrl, size: 12.5),
          ],
        ],
      ),
    );
  }

  Future<void> _copiarUrl() async {
    await Clipboard.setData(ClipboardData(text: analysis.url));
    if (!mounted) return;
    _mostrarAviso('Enlace copiado', true);
  }

  void _mostrarAviso(String mensaje, bool exito) {
    final AlertaPalette p = AlertaPalette.of(context);
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Icon(
              exito ? Icons.check : Icons.error_outline,
              size: 16,
              color: exito ? p.safe : p.high,
            ),
            const SizedBox(width: AlertaSpace.sm),
            Expanded(child: Text(mensaje)),
          ],
        ),
      ),
    );
  }

  String _formatDateTime(DateTime dt) {
    String dos(int v) => v.toString().padLeft(2, '0');
    return '${dos(dt.day)}/${dos(dt.month)}/${dt.year} ${dos(dt.hour)}:${dos(dt.minute)}';
  }
}
