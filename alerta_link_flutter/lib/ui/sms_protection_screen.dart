import 'package:flutter/material.dart';

import '../services/sms_service.dart';
import 'theme/app_theme.dart';
import 'widgets/forensic.dart';

/// SmsProtectionScreen - Pantalla para configurar la protección SMS
///
/// Permite al usuario:
/// - Ver el estado de los permisos
/// - Activar/desactivar la protección
/// - Solicitar permisos necesarios
class SmsProtectionScreen extends StatefulWidget {
  const SmsProtectionScreen({super.key});

  @override
  State<SmsProtectionScreen> createState() => _SmsProtectionScreenState();
}

class _SmsProtectionScreenState extends State<SmsProtectionScreen> {
  bool _isLoading = true;
  Map<String, bool> _permissions = {};

  @override
  void initState() {
    super.initState();
    _loadPermissions();
    _setupListeners();
  }

  void _setupListeners() {
    SmsService.onSmsPermissionResult = (granted) {
      _loadPermissions();
      _showSnackBar(
        granted
            ? 'Permiso de SMS concedido'
            : 'Sin el permiso de SMS no se pueden revisar los mensajes',
        granted,
      );
    };

    SmsService.onNotificationPermissionResult = (granted) {
      _loadPermissions();
      _showSnackBar(
        granted
            ? 'Permiso de notificaciones concedido'
            : 'Sin el permiso de notificaciones no podemos avisarte',
        granted,
      );
    };
  }

  Future<void> _loadPermissions() async {
    setState(() => _isLoading = true);
    final permissions = await SmsService.getPermissionsStatus();
    if (!mounted) return;
    setState(() {
      _permissions = permissions;
      _isLoading = false;
    });
  }

  void _showSnackBar(String message, bool ok) {
    final AlertaPalette p = AlertaPalette.of(context);
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Row(
          children: <Widget>[
            Icon(
              ok ? Icons.check : Icons.error_outline,
              size: 16,
              color: ok ? p.safe : p.low,
            ),
            const SizedBox(width: AlertaSpace.sm),
            Expanded(child: Text(message)),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final AlertaPalette p = AlertaPalette.of(context);
    final bool activa = _permissions['all_granted'] ?? false;

    return Scaffold(
      appBar: forensicAppBar(context, title: 'Proteccion de SMS'),
      body: _isLoading
          ? Center(
              child: SizedBox(
                width: 18,
                height: 18,
                child: CircularProgressIndicator(
                  strokeWidth: 2,
                  color: p.textMuted,
                ),
              ),
            )
          : SingleChildScrollView(
              padding: const EdgeInsets.fromLTRB(
                AlertaSpace.gutter,
                AlertaSpace.lg,
                AlertaSpace.gutter,
                AlertaSpace.xxl,
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  _buildEstado(p, activa),
                  const SizedBox(height: AlertaSpace.xl),

                  const SectionHeading('Como funciona'),
                  const SizedBox(height: AlertaSpace.md),
                  _buildSecuencia(p),
                  const SizedBox(height: AlertaSpace.xl),

                  const SectionHeading('Permisos'),
                  const SizedBox(height: AlertaSpace.md),
                  _buildPermisos(p),

                  if (!activa) ...<Widget>[
                    const SizedBox(height: AlertaSpace.lg),
                    PrimaryAction(
                      label: 'Activar la proteccion de SMS',
                      icon: Icons.shield_outlined,
                      onPressed: () => SmsService.requestAllPermissions(),
                    ),
                  ],

                  const SizedBox(height: AlertaSpace.xl),
                  const SectionHeading('Privacidad'),
                  const SizedBox(height: AlertaSpace.md),
                  _buildPrivacidad(p),
                ],
              ),
            ),
    );
  }

  Widget _buildEstado(AlertaPalette p, bool activa) {
    final Color tone = activa ? p.safe : p.low;

    return Container(
      decoration: BoxDecoration(
        color: tone.withValues(alpha: p.isDark ? 0.13 : 0.10),
        border: Border(left: BorderSide(color: tone, width: 3)),
      ),
      padding: const EdgeInsets.all(AlertaSpace.lg),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              StatusLed(tone, on: activa),
              const SizedBox(width: AlertaSpace.md),
              // Expanded: con texto grande el titulo baja de linea en vez
              // de salirse de la pantalla.
              Expanded(
                child: Text(
                  activa ? 'Proteccion activa' : 'Proteccion inactiva',
                  style: AlertaType.display.copyWith(fontSize: 20, color: tone),
                ),
              ),
            ],
          ),
          const SizedBox(height: AlertaSpace.sm),
          Text(
            activa
                ? 'Los enlaces que lleguen por SMS se analizan en cuanto '
                      'llega el mensaje.'
                : 'Concede los permisos de abajo para que los enlaces de tus '
                      'SMS se analicen solos.',
            style: AlertaType.body.copyWith(color: p.text),
          ),
        ],
      ),
    );
  }

  /// Los pasos si son una secuencia: cada uno ocurre despues del anterior.
  /// Por eso aqui si van numerados y unidos por una linea.
  Widget _buildSecuencia(AlertaPalette p) {
    const List<String> pasos = <String>[
      'Recibes un SMS con un enlace.',
      'ALERTA-LINK detecta el enlace en el mensaje.',
      'El motor analiza el enlace contra sus controles.',
      'Si es peligroso, recibes un aviso al momento.',
    ];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        for (int i = 0; i < pasos.length; i++)
          IntrinsicHeight(
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                SizedBox(
                  width: 18,
                  child: Column(
                    children: <Widget>[
                      Text(
                        '${i + 1}',
                        style: AlertaType.label.copyWith(
                          fontWeight: FontWeight.w800,
                          color: p.text,
                        ),
                      ),
                      if (i != pasos.length - 1)
                        Expanded(
                          child: Center(
                            child: Container(width: 1, color: p.line),
                          ),
                        ),
                    ],
                  ),
                ),
                const SizedBox(width: AlertaSpace.md),
                Expanded(
                  child: Padding(
                    padding: EdgeInsets.only(
                      bottom: i == pasos.length - 1 ? 0 : AlertaSpace.lg,
                    ),
                    child: Text(
                      pasos[i],
                      style: AlertaType.body.copyWith(color: p.text),
                    ),
                  ),
                ),
              ],
            ),
          ),
      ],
    );
  }

  Widget _buildPermisos(AlertaPalette p) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _buildPermiso(
          p,
          'Recibir SMS',
          'Para saber cuando llega un mensaje nuevo.',
          _permissions['sms_receive'] ?? false,
        ),
        _buildPermiso(
          p,
          'Leer SMS',
          'Para extraer el enlace del mensaje.',
          _permissions['sms_read'] ?? false,
        ),
        _buildPermiso(
          p,
          'Notificaciones',
          'Para avisarte cuando un enlace sea peligroso.',
          _permissions['notification'] ?? true,
        ),
      ],
    );
  }

  Widget _buildPermiso(
    AlertaPalette p,
    String title,
    String description,
    bool granted,
  ) {
    final Color tone = granted ? p.safe : p.low;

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
      ),
      padding: const EdgeInsets.all(AlertaSpace.md),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  title,
                  style: AlertaType.section.copyWith(
                    fontSize: 13.5,
                    color: p.text,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  description,
                  style: AlertaType.bodySm.copyWith(color: p.textMuted),
                ),
              ],
            ),
          ),
          const SizedBox(width: AlertaSpace.sm),
          StateTag(
            granted ? 'CONCEDIDO' : 'FALTA',
            color: tone,
            icon: granted ? Icons.check : null,
          ),
        ],
      ),
    );
  }

  Widget _buildPrivacidad(AlertaPalette p) {
    const List<String> puntos = <String>[
      'Solo se analiza el enlace, no el texto del mensaje.',
      'Los mensajes no se guardan ni se envian a ningun sitio.',
      'Puedes retirar los permisos cuando quieras desde Android.',
    ];

    return ForensicPanel(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          for (int i = 0; i < puntos.length; i++)
            Padding(
              padding: EdgeInsets.only(
                bottom: i == puntos.length - 1 ? 0 : AlertaSpace.md,
              ),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Container(
                    width: 11,
                    height: 2,
                    margin: const EdgeInsets.only(
                      top: 9,
                      right: AlertaSpace.md,
                    ),
                    color: p.lineStrong,
                  ),
                  Expanded(
                    child: Text(
                      puntos[i],
                      style: AlertaType.bodySm.copyWith(color: p.textMuted),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }

  @override
  void dispose() {
    SmsService.onSmsPermissionResult = null;
    SmsService.onNotificationPermissionResult = null;
    super.dispose();
  }
}
