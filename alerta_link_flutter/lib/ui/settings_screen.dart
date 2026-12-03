import 'package:flutter/material.dart';

import '../logic/url_analyzer.dart';
import '../services/api_service.dart';
import 'theme/app_theme.dart';
import 'widgets/forensic.dart';

/// Configuracion: estado del servidor, motor de analisis y servicios.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({super.key});

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  String _currentModel = UrlAnalyzer.currentModel;
  bool _isLoading = false;
  bool _isServerOnline = false;
  Map<String, dynamic>? _serverSettings;

  @override
  void initState() {
    super.initState();
    _loadSettings();
  }

  Future<void> _loadSettings() async {
    setState(() => _isLoading = true);

    try {
      _isServerOnline = await ApiService.checkHealth();
      if (_isServerOnline) {
        _serverSettings = await ApiService.getSettings();
      }
    } catch (e) {
      _isServerOnline = false;
    }

    if (!mounted) return;
    setState(() => _isLoading = false);
  }

  Future<void> _changeModel(String model) async {
    if (model == _currentModel) return;

    try {
      await UrlAnalyzer.setModel(model);
      if (!mounted) return;
      setState(() => _currentModel = model);
      final modelName = model == 'ml' ? 'Aprendizaje automatico' : 'Heuristico';
      _showSnackBar('Los proximos analisis usaran el motor $modelName');
    } catch (e) {
      if (!mounted) return;
      _showSnackBar('No se pudo cambiar el motor de analisis');
    }
  }

  void _showSnackBar(String message) {
    ScaffoldMessenger.of(
      context,
    ).showSnackBar(SnackBar(content: Text(message)));
  }

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);

    return Scaffold(
      appBar: forensicAppBar(context, title: 'Configuracion'),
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
            const SectionHeading('Servidor de analisis'),
            const SizedBox(height: AlertaSpace.md),
            _buildServerStatus(p),
            const SizedBox(height: AlertaSpace.xl),

            const SectionHeading('Motor de analisis'),
            const SizedBox(height: AlertaSpace.sm),
            Text(
              'Elige con que motor se analizan los enlaces. El cambio se '
              'aplica al proximo analisis.',
              style: AlertaType.bodySm.copyWith(color: p.textMuted),
            ),
            const SizedBox(height: AlertaSpace.md),
            _buildModelOption(
              p,
              'heuristic',
              'Heuristico',
              'Reglas calibradas con consulta a APIs externas. '
                  '71,2 % de acierto sin las APIs; da menos falsas alarmas.',
            ),
            const SizedBox(height: AlertaSpace.sm),
            _buildModelOption(
              p,
              'ml',
              'Aprendizaje automatico',
              'Gradient Boosting entrenado con 22 rasgos del enlace. '
                  '88,6 % de acierto con dominios que no vio al entrenar.',
            ),

            if (_serverSettings != null) ...<Widget>[
              const SizedBox(height: AlertaSpace.xl),
              const SectionHeading('Servicios externos'),
              const SizedBox(height: AlertaSpace.md),
              _buildServicesSection(p),
            ],

            const SizedBox(height: AlertaSpace.xxl),
            _buildAppInfo(p),
          ],
        ),
      ),
    );
  }

  Widget _buildServerStatus(AlertaPalette p) {
    final Color tone = _isServerOnline ? p.safe : p.high;

    return ForensicPanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              StatusLed(_isLoading ? p.neutral : tone, on: !_isLoading),
              const SizedBox(width: AlertaSpace.md),
              Expanded(
                child: Text(
                  _isLoading
                      ? 'Comprobando el servidor'
                      : (_isServerOnline ? 'Conectado' : 'Sin conexion'),
                  style: AlertaType.section.copyWith(
                    color: _isLoading ? p.textMuted : tone,
                  ),
                ),
              ),
              if (_isLoading)
                SizedBox(
                  width: 15,
                  height: 15,
                  child: CircularProgressIndicator(
                    strokeWidth: 2,
                    color: p.textMuted,
                  ),
                )
              else
                IconButton(
                  tooltip: 'Volver a comprobar',
                  icon: const Icon(Icons.refresh, size: 18),
                  color: p.textMuted,
                  visualDensity: VisualDensity.compact,
                  onPressed: _loadSettings,
                ),
            ],
          ),
          const SizedBox(height: AlertaSpace.sm),
          // La direccion es un dato tecnico: va en monoespaciada.
          MonoUrl(ApiService.baseUrl, size: 12.5),
          if (!_isServerOnline && !_isLoading) ...<Widget>[
            const SizedBox(height: AlertaSpace.sm),
            Text(
              'Sin servidor no se pueden analizar enlaces. Comprueba tu '
              'conexion a internet.',
              style: AlertaType.bodySm.copyWith(color: p.textMuted),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildModelOption(
    AlertaPalette p,
    String model,
    String title,
    String description,
  ) {
    final bool isSelected = _currentModel == model;

    return Semantics(
      button: true,
      selected: isSelected,
      child: InkWell(
        onTap: () => _changeModel(model),
        borderRadius: AlertaRadius.panel,
        // Ink (y no Container) para que el pulsado se vea sobre el relleno.
        child: Ink(
          decoration: BoxDecoration(
            color: isSelected ? p.panel : p.panel.withValues(alpha: 0.4),
            borderRadius: AlertaRadius.panel,
            border: Border.all(
              color: isSelected ? p.text : p.line,
              width: isSelected ? 1.5 : 1,
            ),
          ),
          padding: const EdgeInsets.all(AlertaSpace.md),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              // Selector cuadrado: la app no usa circulos para estados.
              Container(
                width: 15,
                height: 15,
                margin: const EdgeInsets.only(top: 2),
                decoration: BoxDecoration(
                  border: Border.all(
                    color: isSelected ? p.text : p.lineStrong,
                    width: 1.5,
                  ),
                ),
                child: isSelected
                    ? Center(
                        child: Container(width: 7, height: 7, color: p.text),
                      )
                    : null,
              ),
              const SizedBox(width: AlertaSpace.md),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Row(
                      children: <Widget>[
                        Expanded(
                          child: Text(
                            title,
                            style: AlertaType.section.copyWith(
                              color: isSelected ? p.text : p.textMuted,
                            ),
                          ),
                        ),
                        if (isSelected) const StateTag('EN USO'),
                      ],
                    ),
                    const SizedBox(height: 3),
                    Text(
                      description,
                      style: AlertaType.bodySm.copyWith(color: p.textMuted),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildServicesSection(AlertaPalette p) {
    final services =
        _serverSettings?['services'] as Map<String, dynamic>? ?? {};

    return ForensicPanel(
      padding: const EdgeInsets.symmetric(
        horizontal: AlertaSpace.lg,
        vertical: AlertaSpace.sm,
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          _buildServiceItem(
            p,
            'Tranco',
            services['tranco']?['enabled'] ?? false,
            services['tranco']?['message'] ?? 'Estado desconocido',
          ),
          Container(height: 1, color: p.line),
          _buildServiceItem(
            p,
            'VirusTotal',
            services['virustotal']?['enabled'] ?? false,
            services['virustotal']?['message'] ?? 'Estado desconocido',
          ),
        ],
      ),
    );
  }

  Widget _buildServiceItem(
    AlertaPalette p,
    String name,
    bool enabled,
    String message,
  ) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: AlertaSpace.md),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  name,
                  style: AlertaType.section.copyWith(
                    fontSize: 13.5,
                    color: p.text,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  message,
                  style: AlertaType.bodySm.copyWith(color: p.textMuted),
                ),
              ],
            ),
          ),
          const SizedBox(width: AlertaSpace.sm),
          StateTag(
            enabled ? 'ACTIVO' : 'INACTIVO',
            color: enabled ? p.safe : p.neutral,
          ),
        ],
      ),
    );
  }

  Widget _buildAppInfo(AlertaPalette p) {
    final version = _serverSettings?['app_version'] ?? '0.1.0';

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Container(height: 1, color: p.line),
        const SizedBox(height: AlertaSpace.md),
        Text(
          'ALERTA-LINK',
          style: AlertaType.section.copyWith(color: p.text, letterSpacing: 0.5),
        ),
        const SizedBox(height: 2),
        Text(
          'Sistema forense de deteccion de phishing. Version $version.',
          style: AlertaType.bodySm.copyWith(color: p.textFaint),
        ),
      ],
    );
  }
}
