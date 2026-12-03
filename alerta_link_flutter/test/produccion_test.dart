// Prueba de integracion contra el backend REAL de produccion (Render).
//
// Usa el cliente http de verdad (ApiService.httpClient queda en null), sin
// MockClient ni emulador. Por defecto se salta, para que `flutter test` no
// dependa de internet. Para correrla:
//
//   flutter test --dart-define=PRODUCCION=1 --tags produccion test/produccion_test.dart
//
// Otro servidor: --dart-define=API_URL=https://... (por defecto, Render).
//
// No llama a reportUrl: un reporte de prueba quedaria guardado en produccion.
@Tags(<String>['produccion'])
@Timeout(Duration(minutes: 6))
library;

import 'package:alerta_link/models/explicacion.dart';
import 'package:alerta_link/models/url_analysis.dart';
import 'package:alerta_link/services/api_service.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;

const bool _activa = String.fromEnvironment('PRODUCCION') == '1';
const String _urlServidor = String.fromEnvironment(
  'API_URL',
  defaultValue: ApiConfig.productionUrl,
);

const String _phishingBancolombia =
    'https://bancolombia.com.verificacion-cuenta.top/personas/ingresar';
const String _phishingPaypal = 'http://paypal-login-security-update.com/signin';

/// Letras con tilde o enie bien decodificadas (UTF-8 leido como UTF-8).
final RegExp _tildes = RegExp('[áéíóúñÁÉÍÓÚÑ]');

/// Huellas de UTF-8 leido como latin-1 ("ExtensiÃ³n") o de bytes
/// invalidos (caracter de reemplazo).
final RegExp _mojibake = RegExp('[ÃÂ�]');

/// El plan gratuito de Render se duerme: se despierta con GET /health y una
/// espera larga antes de las pruebas, que usan los tiempos de la app (40 s).
Future<void> _calentarServidor() async {
  final Uri salud = Uri.parse('$_urlServidor/health');
  final DateTime limite = DateTime.now().add(const Duration(minutes: 3));
  Object? ultimoError;
  while (DateTime.now().isBefore(limite)) {
    try {
      final http.Response r =
          await http.get(salud).timeout(const Duration(seconds: 150));
      if (r.statusCode == 200) return;
      ultimoError = 'HTTP ${r.statusCode}';
    } catch (e) {
      ultimoError = e;
    }
    await Future<void>.delayed(const Duration(seconds: 5));
  }
  fail('El servidor $_urlServidor no desperto en 3 minutos: $ultimoError');
}

void main() {
  group(
    'Backend de produccion',
    () {
      setUpAll(() async {
        ApiService.httpClient = null; // cliente http real
        ApiService.setBaseUrl(_urlServidor);
        await _calentarServidor();
      });

      tearDownAll(ApiService.resetBaseUrl);

      test('checkHealth responde true', () async {
        expect(await ApiService.checkHealth(), isTrue);
      });

      test('getSettings devuelve la configuracion del servidor', () async {
        final Map<String, dynamic> ajustes = await ApiService.getSettings();
        expect(ajustes['app_name'], 'ALERTA-LINK');
      });

      for (final String url in <String>[
        'https://www.bancolombia.com',
        'https://www.nequi.com.co',
      ]) {
        test('analyzeUrl ml: $url es legitima (SAFE o LOW, score <= 30)',
            () async {
          final UrlAnalysis r = await ApiService.analyzeUrl(url, model: 'ml');
          printOnFailure('score=${r.score} riesgo=${r.riskLevel}');
          expect(r.modelUsed, 'ml');
          expect(r.riskLevel, isIn(<RiskLevel>[RiskLevel.safe, RiskLevel.low]));
          expect(r.score, lessThanOrEqualTo(30));
        });
      }

      for (final String url in <String>[_phishingBancolombia, _phishingPaypal]) {
        test('analyzeUrl ml: $url es HIGH', () async {
          final UrlAnalysis r = await ApiService.analyzeUrl(url, model: 'ml');
          printOnFailure('score=${r.score} riesgo=${r.riskLevel}');
          expect(r.modelUsed, 'ml');
          expect(r.riskLevel, RiskLevel.high);
          expect(r.score, greaterThan(70));
        });
      }

      test('analyzeUrl sin argumento model usa ml (el valor de la app)',
          () async {
        final UrlAnalysis r = await ApiService.analyzeUrl(_phishingPaypal);
        expect(r.modelUsed, 'ml');
      });

      test('explain de phishing: aportes en espanol con tildes y resumen',
          () async {
        final Explicacion e = await ApiService.explain(_phishingBancolombia);
        final List<String> nombres =
            e.aportes.map((AporteExplicacion a) => a.nombre).toList();
        printOnFailure('nombres=$nombres\nresumen=${e.resumen}');

        expect(e.probabilidadPhishing, greaterThan(50));
        expect(e.aportes, isNotEmpty);
        for (final AporteExplicacion a in e.aportes) {
          expect(a.nombre, isNot(a.caracteristica),
              reason: 'cada aporte trae un nombre para personas');
          expect(a.nombre, isNot(matches(_mojibake)));
        }
        expect(nombres.any(_tildes.hasMatch), isTrue,
            reason: 'algun nombre lleva tilde (p. ej. "Extensión ...")');

        expect(e.resumen, startsWith('El modelo estima'));
        expect(e.resumen, contains('más'));
        expect(e.resumen, isNot(matches(_mojibake)));
      });

      test('reportUrl existe, pero no se llama en produccion', () {
        // Solo se comprueba la firma: un reporte real ensuciaria los datos.
        const Future<bool> Function({
          required String url,
          required String label,
          String? comment,
          String? contact,
        }) reportar = ApiService.reportUrl;
        expect(reportar, isNotNull);
      });
    },
    skip: _activa
        ? false
        : 'Prueba contra produccion: correr con --dart-define=PRODUCCION=1',
  );
}
