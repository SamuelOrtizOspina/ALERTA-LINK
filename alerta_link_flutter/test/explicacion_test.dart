// Pruebas de la seccion "Por que" (explicabilidad del modelo) y de que la
// pantalla de resultado no se desborda en un telefono de 360x690.
//
// La red se simula con MockClient (package:http/testing.dart) inyectado en
// ApiService.httpClient, o con una funcion `explicar` inyectada en
// ResultScreen. Ninguna prueba sale a internet.

import 'dart:convert';

import 'package:alerta_link/models/explicacion.dart';
import 'package:alerta_link/models/url_analysis.dart';
import 'package:alerta_link/services/api_service.dart';
import 'package:alerta_link/ui/result_screen.dart';
import 'package:alerta_link/ui/theme/app_theme.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

/// Respuesta con la misma forma que devuelve backend/app/api/routes/explain.py.
const Map<String, dynamic> _respuestaExplain = <String, dynamic>{
  'url': 'http://secure-login-bancolombia.xyz/verify',
  'probabilidad_phishing': 91.4,
  'aportes': <Map<String, dynamic>>[
    <String, dynamic>{
      'caracteristica': 'tld_risk',
      'nombre': 'Extensión muy usada en fraudes',
      'valor': 1,
      'valor_tipico': 0,
      'puntos': 35.2,
      'sentido': 'sube el riesgo',
    },
    <String, dynamic>{
      'caracteristica': 'num_hyphens',
      'nombre': 'Cantidad de guiones',
      'valor': 2,
      'valor_tipico': 0,
      'puntos': 12.0,
      'sentido': 'sube el riesgo',
    },
    <String, dynamic>{
      'caracteristica': 'entropy',
      'nombre': 'Desorden del texto (entropía)',
      'valor': 3.87,
      'valor_tipico': 4.04,
      'puntos': -4.6,
      'sentido': 'baja el riesgo',
    },
  ],
  'resumen':
      'El modelo estima 91 % de probabilidad de phishing. Lo que más '
      'sube el riesgo: extensión muy usada en fraudes (+35), cantidad de '
      'guiones (+12). Lo que más lo baja: desorden del texto (entropía) (-5).',
  'importancia_global': <Map<String, dynamic>>[
    <String, dynamic>{
      'caracteristica': 'tld_risk',
      'nombre': 'Extensión muy usada en fraudes',
      'puntos': 7.3,
    },
  ],
};

UrlAnalysis _analisis({String? url}) {
  final String u =
      url ??
      'http://secure-login-bancolombia-verificacion-cuenta.xyz/'
          'actualizar/datos/personales?token=8f3a9c1e7b2d4f6a&ref=sms';
  return UrlAnalysis(
    url: u,
    normalizedUrl: '$u&normalizada=1',
    score: 86,
    riskLevel: RiskLevel.high,
    modelUsed: 'ml',
    modeUsed: 'online',
    signals: <Signal>[
      Signal(
        id: 'BRAND_IMPERSONATION_SUSPECTED',
        message:
            'El dominio contiene el nombre de una marca conocida pero '
            'no pertenece a ella.',
        severity: 'HIGH',
        weight: 35,
        category: 'brand',
      ),
      Signal(
        id: 'RISKY_TOP_LEVEL_DOMAIN_EXTENSION',
        message:
            'La extension .xyz aparece con mucha frecuencia en campanas '
            'de fraude.',
        severity: 'MEDIUM',
        weight: 20,
        category: 'domain',
      ),
      Signal(
        id: 'SUSPICIOUS_WORDS_IN_PATH',
        message: 'La ruta usa palabras como "actualizar" y "verificacion".',
        severity: 'LOW',
        weight: 8,
        category: 'lexical',
      ),
      Signal(
        id: 'HTTPS_MISSING',
        message: 'El enlace no usa una conexion cifrada.',
        severity: 'MEDIUM',
        weight: 12,
        category: 'transport',
      ),
      Signal(
        id: 'DOMAIN_AGE_UNKNOWN',
        message: 'No se pudo consultar la antiguedad del dominio.',
        severity: 'info',
        weight: 0,
        category: 'context',
      ),
      Signal(
        id: 'NOT_IN_BLOCKLIST',
        message: 'El dominio no figura en las listas de bloqueo consultadas.',
        severity: 'LOW',
        weight: -5,
        category: 'reputation',
      ),
    ],
    recommendations: <String>[
      'No introduzcas usuario, contrasena ni codigos en este sitio.',
      'Si el mensaje dice venir de tu banco, entra escribiendo tu mismo la '
          'direccion oficial o llama al numero del reverso de tu tarjeta.',
      'Reporta el mensaje como fraude y borralo.',
    ],
    analyzedAt: DateTime(2026, 12, 3, 10, 30),
    sourcePackage: 'com.google.android.apps.messaging',
  );
}

Widget _app(Widget home, {ThemeMode modo = ThemeMode.light}) {
  return MaterialApp(
    theme: buildAlertaTheme(Brightness.light),
    darkTheme: buildAlertaTheme(Brightness.dark),
    themeMode: modo,
    home: home,
  );
}

/// Telefono de referencia: 360x690 puntos logicos.
void _telefono(WidgetTester tester) {
  tester.view.physicalSize = const Size(360, 690);
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.reset);
}

http.Response _json(Object cuerpo, int codigo) {
  // Sin charset en la cabecera, como FastAPI: el cliente debe leer UTF-8.
  return http.Response.bytes(
    utf8.encode(jsonEncode(cuerpo)),
    codigo,
    headers: <String, String>{'content-type': 'application/json'},
  );
}

Future<void> _pulsarVerPorQue(WidgetTester tester) async {
  final Finder boton = find.byKey(const Key('explicacion-ver'));
  await tester.ensureVisible(boton);
  await tester.pumpAndSettle();
  await tester.tap(boton);
  await tester.pump();
}

void main() {
  setUp(() => ApiService.setBaseUrl('http://servidor-de-prueba'));
  tearDown(() {
    ApiService.httpClient = null;
    ApiService.resetBaseUrl();
  });

  group('ApiService.explain', () {
    test('envia la URL a POST /explain y lee la respuesta en UTF-8', () async {
      late http.Request recibida;
      ApiService.httpClient = MockClient((http.Request r) async {
        recibida = r;
        return _json(_respuestaExplain, 200);
      });

      final Explicacion e = await ApiService.explain('http://ejemplo.xyz');

      expect(recibida.method, 'POST');
      expect(recibida.url.toString(), 'http://servidor-de-prueba/explain');
      expect(jsonDecode(recibida.body), <String, dynamic>{
        'url': 'http://ejemplo.xyz',
      });
      expect(e.probabilidadPhishing, 91.4);
      expect(e.aportes, hasLength(3));
      expect(e.aportes.first.nombre, 'Extensión muy usada en fraudes');
      expect(e.aportes.first.subeRiesgo, isTrue);
      expect(e.aportes.last.subeRiesgo, isFalse);
      expect(e.aportes.last.valor, 3.87);
      expect(e.importanciaGlobal.single.puntos, 7.3);
    });

    test('un 503 se convierte en un mensaje claro', () async {
      ApiService.httpClient = MockClient(
        (http.Request r) async =>
            _json(<String, String>{'detail': 'El modelo no esta cargado'}, 503),
      );

      await expectLater(
        ApiService.explain('http://ejemplo.xyz'),
        throwsA(
          isA<ApiException>()
              .having((ApiException e) => e.statusCode, 'statusCode', 503)
              .having(
                (ApiException e) => e.message,
                'message',
                contains('modelo no esta cargado'),
              ),
        ),
      );
    });

    test('un servidor antiguo sin /explain (404) se explica', () async {
      ApiService.httpClient = MockClient(
        (http.Request r) async =>
            _json(<String, String>{'detail': 'Not Found'}, 404),
      );

      await expectLater(
        ApiService.explain('http://ejemplo.xyz'),
        throwsA(
          isA<ApiException>().having(
            (ApiException e) => e.message,
            'message',
            contains('todavia no ofrece explicaciones'),
          ),
        ),
      );
    });

    test('un fallo de red no escapa como excepcion generica', () async {
      ApiService.httpClient = MockClient(
        (http.Request r) async => throw http.ClientException('sin red'),
      );

      await expectLater(
        ApiService.explain('http://ejemplo.xyz'),
        throwsA(
          isA<ApiException>().having(
            (ApiException e) => e.message,
            'message',
            contains('No se pudo conectar'),
          ),
        ),
      );
    });
  });

  group('Seccion "Por que"', () {
    testWidgets('no consulta al servidor hasta que se pide', (tester) async {
      _telefono(tester);
      int llamadas = 0;
      ApiService.httpClient = MockClient((http.Request r) async {
        llamadas++;
        return _json(_respuestaExplain, 200);
      });

      await tester.pumpWidget(_app(ResultScreen(analysis: _analisis())));
      await tester.pumpAndSettle();

      expect(find.text('Por que'), findsOneWidget);
      expect(find.byKey(const Key('explicacion-ver')), findsOneWidget);
      expect(llamadas, 0);
    });

    testWidgets('muestra resumen y aportes con cifra y sentido escrito', (
      tester,
    ) async {
      _telefono(tester);
      ApiService.httpClient = MockClient(
        (http.Request r) async => _json(_respuestaExplain, 200),
      );

      await tester.pumpWidget(_app(ResultScreen(analysis: _analisis())));
      await tester.pumpAndSettle();
      await _pulsarVerPorQue(tester);
      await tester.pumpAndSettle();

      expect(find.byKey(const Key('explicacion-lista')), findsOneWidget);
      expect(find.textContaining('El modelo estima 91 %'), findsOneWidget);
      expect(find.text('91,4 %'), findsOneWidget);

      // Cada aporte lleva su cifra de puntos con signo...
      expect(find.text('+35,2 pts'), findsOneWidget);
      expect(find.text('+12,0 pts'), findsOneWidget);
      expect(find.text('-4,6 pts'), findsOneWidget);
      // ...y el sentido escrito, no solo el color.
      expect(find.text('SUBE EL RIESGO'), findsNWidgets(2));
      expect(find.text('BAJA EL RIESGO'), findsOneWidget);
      // Las caracteristicas binarias se leen como si/no.
      expect(find.text('aqui si · normal no'), findsOneWidget);
      expect(find.text('aqui 3,87 · normal 4,04'), findsOneWidget);

      // Rojo para lo que sube, verde para lo que baja.
      final AlertaPalette p = AlertaPalette.light;
      final Text sube = tester.widget<Text>(find.text('+35,2 pts'));
      final Text baja = tester.widget<Text>(find.text('-4,6 pts'));
      expect(sube.style?.color, p.high);
      expect(baja.style?.color, p.safe);
    });

    testWidgets(
      'si falla muestra un mensaje claro y la pantalla sigue entera',
      (tester) async {
        _telefono(tester);
        int intentos = 0;
        Future<Explicacion> explicar(String url) async {
          intentos++;
          if (intentos == 1) {
            throw ApiException(
              'No se pudo conectar con el servidor (sin red). '
              'Revisa tu conexion a internet.',
              0,
            );
          }
          return Explicacion.fromJson(_respuestaExplain);
        }

        await tester.pumpWidget(
          _app(ResultScreen(analysis: _analisis(), explicar: explicar)),
        );
        await tester.pumpAndSettle();
        await _pulsarVerPorQue(tester);
        await tester.pumpAndSettle();

        expect(find.byKey(const Key('explicacion-error')), findsOneWidget);
        expect(find.text('No se pudo cargar la explicacion'), findsOneWidget);
        expect(find.textContaining('Revisa tu conexion'), findsOneWidget);
        // El resto del dictamen sigue en pantalla.
        expect(find.text('MALICIOSO'), findsWidgets);
        expect(find.text('Ficha tecnica'), findsOneWidget);
        expect(tester.takeException(), isNull);

        // Reintentar vuelve a pedir y esta vez carga.
        final Finder reintentar = find.byKey(
          const Key('explicacion-reintentar'),
        );
        await tester.ensureVisible(reintentar);
        await tester.tap(reintentar);
        await tester.pumpAndSettle();

        expect(intentos, 2);
        expect(find.byKey(const Key('explicacion-lista')), findsOneWidget);
      },
    );

    testWidgets('sin aportes lo dice en vez de quedar vacia', (tester) async {
      _telefono(tester);
      Future<Explicacion> explicar(String url) async => const Explicacion(
        probabilidadPhishing: 2.0,
        aportes: <AporteExplicacion>[],
        resumen: 'El modelo estima 2 % de probabilidad de phishing.',
      );

      await tester.pumpWidget(
        _app(ResultScreen(analysis: _analisis(), explicar: explicar)),
      );
      await tester.pumpAndSettle();
      await _pulsarVerPorQue(tester);
      await tester.pumpAndSettle();

      expect(find.textContaining('Ningun rasgo se aparta'), findsOneWidget);
    });
  });

  group('Telefono de 360x690 sin desbordes', () {
    for (final ThemeMode modo in <ThemeMode>[ThemeMode.light, ThemeMode.dark]) {
      for (final double escala in <double>[1.0, 1.3]) {
        testWidgets('resultado completo, tema ${modo.name}, texto x$escala', (
          tester,
        ) async {
          _telefono(tester);
          tester.platformDispatcher.textScaleFactorTestValue = escala;
          addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
          ApiService.httpClient = MockClient(
            (http.Request r) async => _json(_respuestaExplain, 200),
          );

          await tester.pumpWidget(
            _app(ResultScreen(analysis: _analisis()), modo: modo),
          );
          await tester.pumpAndSettle();
          await _pulsarVerPorQue(tester);
          await tester.pumpAndSettle();

          // Recorre la pantalla entera hasta el final: un desborde en
          // cualquier fila haria fallar la prueba con una excepcion.
          await tester.scrollUntilVisible(
            find.text('Ficha tecnica'),
            200,
            scrollable: find.byType(Scrollable).first,
          );
          await tester.pumpAndSettle();

          expect(tester.takeException(), isNull);
          expect(find.byKey(const Key('explicacion-lista')), findsOneWidget);
        });
      }
    }
  });
}
