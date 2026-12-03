import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../logic/url_analyzer.dart';
import '../models/url_analysis.dart';
import '../platform/notification_channel.dart';
import '../services/api_service.dart';
import '../services/sms_service.dart';
import 'result_screen.dart';
import 'settings_screen.dart';
import 'history_screen.dart';
import 'sms_protection_screen.dart';
import 'theme/app_theme.dart';
import 'widgets/forensic.dart';
import 'widgets/scan.dart';
import 'widgets/verdict.dart';

/// Pantalla principal: entrada del enlace y estado de la proteccion.
class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  final TextEditingController _urlController = TextEditingController();
  bool _isAnalyzing = false;
  bool _hasNotificationPermission = false;
  bool _hasSmsProtection = false;

  /// Enlace y momento del analisis en curso, para el barrido y el cronometro.
  String _urlEnCurso = '';
  DateTime _inicioAnalisis = DateTime.now();

  /// Ultimo fallo, explicado en la pantalla y no solo en un aviso efimero.
  String? _error;

  @override
  void initState() {
    super.initState();
    _initializeApp();
  }

  Future<void> _initializeApp() async {
    // Inicializar canal de notificaciones
    NotificationChannel.initialize();

    // Verificar permiso de notificaciones
    _hasNotificationPermission =
        await NotificationChannel.hasNotificationPermission();

    // Verificar estado de protección SMS
    final smsStatus = await SmsService.getPermissionsStatus();
    _hasSmsProtection = smsStatus['all_granted'] ?? false;

    if (!mounted) return;
    setState(() {});

    // Escuchar URLs detectadas en notificaciones
    NotificationChannel.onNotificationReceived.listen((notification) {
      _analyzeUrl(notification.url, sourcePackage: notification.packageName);
    });

    // Escuchar URLs analizadas desde SMS
    SmsService.onSmsUrlAnalyzed = (url, score, riskLevel, sender) {
      _showSmsAlert(url, score, riskLevel, sender);
    };

    // Escuchar cuando el usuario abre una notificación de SMS
    SmsService.onNotificationOpened = (url, score, riskLevel) {
      _analyzeUrl(url, sourcePackage: 'SMS');
    };
  }

  void _showSmsAlert(String url, int score, String riskLevel, String sender) {
    final AlertaPalette p = AlertaPalette.of(context);
    final RiskLevel nivel = RiskLevel.fromString(riskLevel);
    final Color tone = p.risk(nivel);

    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        duration: const Duration(seconds: 6),
        content: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Padding(
              padding: const EdgeInsets.only(top: 3),
              child: StatusLed(tone),
            ),
            const SizedBox(width: AlertaSpace.md),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Text(
                    'Enlace sospechoso en un SMS de $sender',
                    style: const TextStyle(fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 2),
                  Text('Puntaje de riesgo $score de 100'),
                ],
              ),
            ),
          ],
        ),
        action: SnackBarAction(
          label: 'Ver informe',
          onPressed: () => _analyzeUrl(url, sourcePackage: 'SMS'),
        ),
      ),
    );
  }

  Future<void> _analyzeUrl(String url, {String? sourcePackage}) async {
    if (url.trim().isEmpty) {
      _showSnackBar('Escribe o pega un enlace para analizarlo');
      return;
    }

    setState(() {
      _isAnalyzing = true;
      _error = null;
      _urlEnCurso = url.trim();
      _inicioAnalisis = DateTime.now();
    });

    try {
      final result = await UrlAnalyzer.analyze(
        url,
        sourcePackage: sourcePackage,
      );
      if (!mounted) return;
      _navigateToResult(result);
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = _mensajeDeError(e));
    } finally {
      if (mounted) setState(() => _isAnalyzing = false);
    }
  }

  /// Traduce el fallo a algo accionable: que paso y que puede hacer el usuario.
  String _mensajeDeError(Object e) {
    if (e is ApiException) {
      if (e.statusCode == 0) {
        return 'El servidor de analisis no respondio. Revisa tu conexion y '
            'vuelve a intentarlo.';
      }
      return 'El servidor respondio con el codigo ${e.statusCode}. Espera unos '
          'segundos y vuelve a intentarlo.';
    }
    if (e is ArgumentError) {
      return 'Eso no parece un enlace. Comprueba que empiece por https:// y '
          'no tenga espacios.';
    }
    return 'No se pudo completar el analisis. Vuelve a intentarlo.';
  }

  void _navigateToResult(UrlAnalysis result) {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (context) => ResultScreen(analysis: result),
      ),
    ).then((_) {
      // Al volver, el bloque de analisis recientes refleja lo ultimo hecho.
      if (mounted) setState(() {});
    });
  }

  Future<void> _pegarEnlace() async {
    final ClipboardData? datos = await Clipboard.getData(Clipboard.kTextPlain);
    if (!mounted) return;
    final String texto = datos?.text?.trim() ?? '';
    if (texto.isEmpty) {
      _showSnackBar('El portapapeles esta vacio');
      return;
    }
    setState(() {
      _urlController.text = texto;
      _urlController.selection = TextSelection.collapsed(offset: texto.length);
    });
  }

  void _showSnackBar(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message)),
    );
  }

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final List<UrlAnalysis> historial = UrlAnalyzer.history;
    final List<UrlAnalysis> recientes =
        historial.length > 3 ? historial.sublist(0, 3) : historial;

    return Scaffold(
      appBar: forensicAppBar(
        context,
        title: 'ALERTA-LINK',
        actions: <Widget>[
          IconButton(
            tooltip: 'Analisis recientes',
            icon: const Icon(Icons.history, size: 20),
            onPressed: () => Navigator.push(
              context,
              MaterialPageRoute(builder: (context) => const HistoryScreen()),
            ).then((_) {
              if (mounted) setState(() {});
            }),
          ),
          IconButton(
            tooltip: 'Configuracion',
            icon: const Icon(Icons.tune, size: 20),
            onPressed: () => Navigator.push(
              context,
              MaterialPageRoute(builder: (context) => const SettingsScreen()),
            ),
          ),
          const SizedBox(width: AlertaSpace.xs),
        ],
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(
          AlertaSpace.gutter,
          AlertaSpace.xl,
          AlertaSpace.gutter,
          AlertaSpace.xxl,
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Text(
              'Comprueba un enlace\nantes de abrirlo.',
              style: AlertaType.display.copyWith(color: p.text),
            ),
            const SizedBox(height: AlertaSpace.sm),
            Text(
              'Pega el enlace que recibiste por SMS, WhatsApp o correo. '
              'El motor lo analiza y te muestra en que se basa.',
              style: AlertaType.body.copyWith(color: p.textMuted),
            ),
            const SizedBox(height: AlertaSpace.xl),

            _buildCampoUrl(p),
            const SizedBox(height: AlertaSpace.md),

            if (_isAnalyzing)
              ScanPanel(url: _urlEnCurso, startedAt: _inicioAnalisis)
            else
              PrimaryAction(
                label: 'Analizar enlace',
                icon: Icons.search,
                onPressed: () => _analyzeUrl(_urlController.text),
              ),

            if (_error != null) ...<Widget>[
              const SizedBox(height: AlertaSpace.md),
              _buildError(p, _error!),
            ],

            const SizedBox(height: AlertaSpace.xxl),
            const SectionHeading('Proteccion automatica'),
            const SizedBox(height: AlertaSpace.md),
            _buildProteccion(p),

            if (recientes.isNotEmpty) ...<Widget>[
              const SizedBox(height: AlertaSpace.xl),
              SectionHeading(
                'Analisis recientes',
                count: historial.length,
              ),
              const SizedBox(height: AlertaSpace.sm),
              for (final UrlAnalysis a in recientes)
                AnalysisListRow(
                  analysis: a,
                  onTap: () => _navigateToResult(a),
                ),
              if (historial.length > recientes.length)
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton(
                    onPressed: () => Navigator.push(
                      context,
                      MaterialPageRoute(
                        builder: (context) => const HistoryScreen(),
                      ),
                    ).then((_) {
                      if (mounted) setState(() {});
                    }),
                    child: const Text('Ver todos los analisis'),
                  ),
                ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildCampoUrl(AlertaPalette p) {
    final bool vacio = _urlController.text.isEmpty;

    OutlineInputBorder borde(Color color, double ancho) {
      return OutlineInputBorder(
        borderRadius: AlertaRadius.panel,
        borderSide: BorderSide(color: color, width: ancho),
      );
    }

    return TextField(
      controller: _urlController,
      style: AlertaType.mono(size: 14, weight: FontWeight.w600, color: p.text),
      decoration: InputDecoration(
        hintText: 'https://',
        hintStyle: AlertaType.mono(size: 14, color: p.textFaint),
        filled: true,
        fillColor: p.panel,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 14,
          vertical: 17,
        ),
        border: borde(p.line, 1),
        enabledBorder: borde(p.lineStrong, 1),
        focusedBorder: borde(p.text, 1.8),
        suffixIcon: vacio
            ? IconButton(
                tooltip: 'Pegar del portapapeles',
                icon: const Icon(Icons.content_paste, size: 18),
                color: p.textMuted,
                onPressed: _pegarEnlace,
              )
            : IconButton(
                tooltip: 'Borrar el enlace',
                icon: const Icon(Icons.close, size: 18),
                color: p.textMuted,
                onPressed: () {
                  _urlController.clear();
                  setState(() {});
                },
              ),
      ),
      keyboardType: TextInputType.url,
      textInputAction: TextInputAction.go,
      onSubmitted: (url) => _analyzeUrl(url),
      onChanged: (value) => setState(() {}),
    );
  }

  Widget _buildError(AlertaPalette p, String mensaje) {
    return Container(
      decoration: BoxDecoration(
        color: p.riskWash(RiskLevel.high),
        border: Border(left: BorderSide(color: p.high, width: 3)),
      ),
      padding: const EdgeInsets.all(AlertaSpace.md),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'No se pudo analizar el enlace',
            style: AlertaType.section.copyWith(fontSize: 13.5, color: p.high),
          ),
          const SizedBox(height: AlertaSpace.xs),
          Text(mensaje, style: AlertaType.bodySm.copyWith(color: p.text)),
          const SizedBox(height: AlertaSpace.sm),
          Align(
            alignment: Alignment.centerLeft,
            child: OutlinedButton(
              onPressed: () => _analyzeUrl(_urlController.text),
              child: const Text('Analizar enlace'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildProteccion(AlertaPalette p) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        StatusLine(
          name: 'Mensajes SMS',
          detail: _hasSmsProtection
              ? 'Los enlaces que lleguen por SMS se analizan solos.'
              : 'Activala para que los enlaces de tus SMS se analicen solos.',
          state: _hasSmsProtection ? 'ACTIVA' : 'INACTIVA',
          tone: _hasSmsProtection ? p.safe : p.neutral,
          active: _hasSmsProtection,
          actionLabel: _hasSmsProtection ? 'Configurar' : 'Activar',
          onAction: _abrirProteccionSms,
        ),
        StatusLine(
          name: 'Notificaciones',
          detail: _hasNotificationPermission
              ? 'ALERTA-LINK revisa los enlaces que llegan en notificaciones.'
              : 'Sin este permiso no se pueden revisar los enlaces que '
                  'llegan en notificaciones.',
          state: _hasNotificationPermission ? 'ACTIVA' : 'SIN PERMISO',
          tone: _hasNotificationPermission ? p.safe : p.low,
          active: _hasNotificationPermission,
          actionLabel: _hasNotificationPermission ? null : 'Dar permiso',
          onAction: NotificationChannel.openNotificationSettings,
        ),
      ],
    );
  }

  Future<void> _abrirProteccionSms() async {
    await Navigator.push(
      context,
      MaterialPageRoute(
        builder: (context) => const SmsProtectionScreen(),
      ),
    );
    // Actualizar estado al volver
    final smsStatus = await SmsService.getPermissionsStatus();
    if (!mounted) return;
    setState(() {
      _hasSmsProtection = smsStatus['all_granted'] ?? false;
    });
  }

  @override
  void dispose() {
    _urlController.dispose();
    NotificationChannel.dispose();
    // Limpiar callbacks de SMS
    SmsService.onSmsUrlAnalyzed = null;
    SmsService.onNotificationOpened = null;
    super.dispose();
  }
}
