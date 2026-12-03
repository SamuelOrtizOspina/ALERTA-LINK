import 'package:flutter/material.dart';

import '../logic/url_analyzer.dart';
import '../models/url_analysis.dart';
import 'result_screen.dart';
import 'theme/app_theme.dart';
import 'widgets/forensic.dart';
import 'widgets/verdict.dart';

/// Analisis hechos en esta sesion.
class HistoryScreen extends StatefulWidget {
  const HistoryScreen({super.key});

  @override
  State<HistoryScreen> createState() => _HistoryScreenState();
}

class _HistoryScreenState extends State<HistoryScreen> {
  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final List<UrlAnalysis> history = UrlAnalyzer.history;

    return Scaffold(
      appBar: forensicAppBar(
        context,
        title: 'Analisis recientes',
        actions: <Widget>[
          if (history.isNotEmpty)
            IconButton(
              tooltip: 'Borrar el historial',
              icon: const Icon(Icons.delete_outline, size: 20),
              onPressed: _confirmClearHistory,
            ),
          const SizedBox(width: AlertaSpace.xs),
        ],
      ),
      body: history.isEmpty
          ? _buildEmptyState()
          : ListView.builder(
              padding: const EdgeInsets.fromLTRB(
                AlertaSpace.gutter,
                AlertaSpace.lg,
                AlertaSpace.gutter,
                AlertaSpace.xxl,
              ),
              itemCount: history.length + 1,
              itemBuilder: (context, index) {
                if (index == 0) {
                  return Padding(
                    padding: const EdgeInsets.only(bottom: AlertaSpace.lg),
                    child: Text(
                      _resumen(history),
                      style: AlertaType.body.copyWith(color: p.textMuted),
                    ),
                  );
                }
                final UrlAnalysis analysis = history[index - 1];
                return AnalysisListRow(
                  analysis: analysis,
                  onTap: () => Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (context) => ResultScreen(analysis: analysis),
                    ),
                  ),
                );
              },
            ),
    );
  }

  /// Resumen en prosa: cuantos enlaces y cuantos preocupantes.
  String _resumen(List<UrlAnalysis> history) {
    final int total = history.length;
    final int peligrosos = history
        .where((UrlAnalysis a) =>
            a.riskLevel == RiskLevel.high || a.riskLevel == RiskLevel.medium)
        .length;

    final String base = total == 1
        ? '1 enlace analizado en esta sesion'
        : '$total enlaces analizados en esta sesion';

    if (peligrosos == 0) {
      return '$base. Ninguno resulto sospechoso.';
    }
    if (peligrosos == 1) {
      return '$base, 1 de ellos sospechoso o malicioso.';
    }
    return '$base, $peligrosos de ellos sospechosos o maliciosos.';
  }

  Widget _buildEmptyState() {
    return SingleChildScrollView(
      padding: const EdgeInsets.fromLTRB(
        AlertaSpace.gutter,
        AlertaSpace.xl,
        AlertaSpace.gutter,
        AlertaSpace.xxl,
      ),
      child: EmptyBlock(
        title: 'Todavia no has analizado ningun enlace',
        detail: 'Los analisis de esta sesion se guardan aqui para que puedas '
            'volver a consultarlos.',
        action: OutlinedButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Analizar un enlace'),
        ),
      ),
    );
  }

  void _confirmClearHistory() {
    final AlertaPalette p = AlertaPalette.of(context);
    final ScaffoldMessengerState messenger = ScaffoldMessenger.of(context);

    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        backgroundColor: p.panel,
        surfaceTintColor: Colors.transparent,
        shape: RoundedRectangleBorder(
          borderRadius: AlertaRadius.panel,
          side: BorderSide(color: p.line),
        ),
        title: Text(
          'Borrar el historial',
          style: AlertaType.section.copyWith(color: p.text),
        ),
        content: Text(
          'Se eliminaran los analisis de esta sesion. No se puede deshacer.',
          style: AlertaType.bodySm.copyWith(color: p.textMuted),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('Cancelar'),
          ),
          TextButton(
            onPressed: () {
              UrlAnalyzer.clearHistory();
              Navigator.pop(context);
              setState(() {});
              messenger.showSnackBar(
                const SnackBar(content: Text('Historial borrado')),
              );
            },
            style: TextButton.styleFrom(foregroundColor: p.high),
            child: const Text('Borrar'),
          ),
        ],
      ),
    );
  }
}
