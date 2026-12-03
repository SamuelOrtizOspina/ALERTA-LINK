import 'package:flutter/material.dart';
import 'ui/home_screen.dart';
import 'ui/theme/app_theme.dart';
import 'services/sms_service.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();

  // Inicializar el servicio de SMS para detección automática
  SmsService.initialize();

  runApp(const AlertaLinkApp());
}

/// Aplicacion principal ALERTA-LINK
class AlertaLinkApp extends StatelessWidget {
  const AlertaLinkApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ALERTA-LINK',
      debugShowCheckedModeBanner: false,
      // Todos los tokens visuales viven en ui/theme/app_theme.dart
      theme: buildAlertaTheme(Brightness.light),
      darkTheme: buildAlertaTheme(Brightness.dark),
      themeMode: ThemeMode.system,
      home: const HomeScreen(),
    );
  }
}
