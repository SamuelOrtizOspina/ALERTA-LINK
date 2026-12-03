// Pruebas de las pantallas que no cubre explicacion_test.dart (inicio con
// error, historial, configuracion y proteccion de SMS) en un telefono de
// 360x690 con texto al 100 % y al 130 %, y de que todas las llamadas de
// ApiService leen UTF-8 y tienen tiempo de espera.
//
// La red se simula con MockClient en ApiService.httpClient. Ninguna prueba
// sale a internet.

import 'dart:async';
import 'dart:convert';

import 'package:alerta_link/logic/url_analyzer.dart';
import 'package:alerta_link/services/api_service.dart';
import 'package:alerta_link/ui/history_screen.dart';
import 'package:alerta_link/ui/home_screen.dart';
import 'package:alerta_link/ui/settings_screen.dart';
import 'package:alerta_link/ui/sms_protection_screen.dart';
import 'package:alerta_link/ui/theme/app_theme.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

/// Respuesta de /analyze con la forma de backend/app/schemas.
Map<String, dynamic> _analisisJson(String url) => <String, dynamic>{
  'url': url,
  'normalized_url': url,
  'score': 82,
  'risk_level': 'HIGH',
  'model_used': 'ml',
  'mode_used': 'online',
  'signals': <Map<String, dynamic>>[
    <String, dynamic>{
      'id': 'BRAND_IMPERSONATION_SUSPECTED',
      'message': 'El dominio usa el nombre de una marca y no le pertenece.',
      'severity': 'HIGH',
      'weight': 35,
      'category': 'brand',
    },
  ],
  'recommendations': <String>['No ingrese contraseñas en sitios sin HTTPS'],
  'analyzed_at': '2026-12-03T10:30:00',
};

http.Response _json(Object cuerpo, int codigo) {
  // Sin charset en la cabecera, como FastAPI.
  return http.Response.bytes(
    utf8.encode(jsonEncode(cuerpo)),
    codigo,
    headers: <String, String>{'content-type': 'application/json'},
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

void _telefono(WidgetTester tester, double escala) {
  tester.view.physicalSize = const Size(360, 690);
  tester.view.devicePixelRatio = 1.0;
  tester.platformDispatcher.textScaleFactorTestValue = escala;
  addTearDown(tester.view.reset);
  addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
}

Future<void> _recorrer(WidgetTester tester) async {
  final Finder desplazables = find.byType(Scrollable);
  if (desplazables.evaluate().isNotEmpty) {
    await tester.drag(desplazables.first, const Offset(0, -3000));
    await tester.pumpAndSettle();
  }
}

void main() {
  setUp(() => ApiService.setBaseUrl('http://servidor-de-prueba'));
  tearDown(() {
    ApiService.httpClient = null;
    ApiService.resetBaseUrl();
    UrlAnalyzer.clearHistory();
  });

  group('ApiService', () {
    test(
      'analyzeUrl lee UTF-8 aunque el servidor no declare charset',
      () async {
        ApiService.httpClient = MockClient((http.Request r) async {
          expect(r.url.path, '/analyze');
          return _json(_analisisJson('https://ejemplo.xyz'), 200);
        });

        final resultado = await ApiService.analyzeUrl('https://ejemplo.xyz');

        expect(
          resultado.recommendations.single,
          'No ingrese contraseñas en sitios sin HTTPS',
        );
      },
    );

    // testWidgets corre con reloj simulado: pump(41 s) agota la espera sin
    // esperar de verdad.
    testWidgets('analyzeUrl convierte la espera agotada en ApiException', (
      tester,
    ) async {
      ApiService.httpClient = MockClient(
        (http.Request r) => Completer<http.Response>().future,
      );
      Object? error;
      unawaited(
        ApiService.analyzeUrl(
          'https://ejemplo.xyz',
        ).then<void>((_) {}, onError: (Object e) => error = e),
      );
      await tester.pump(const Duration(seconds: 41));
      expect(error, isA<ApiException>());
      expect((error as ApiException).statusCode, 0);
    });

    testWidgets('reportUrl no se queda colgado si el servidor no responde', (
      tester,
    ) async {
      ApiService.httpClient = MockClient(
        (http.Request r) => Completer<http.Response>().future,
      );
      bool? enviado;
      unawaited(
        ApiService.reportUrl(
          url: 'https://ejemplo.xyz',
          label: 'phishing',
        ).then((bool v) => enviado = v),
      );
      await tester.pump(const Duration(seconds: 41));
      expect(enviado, isFalse);
    });
  });

  for (final double escala in <double>[1.0, 1.3]) {
    group('Telefono de 360x690, texto x$escala', () {
      testWidgets('historial con analisis cabe sin desbordes', (tester) async {
        _telefono(tester, escala);
        ApiService.httpClient = MockClient(
          (http.Request r) async => _json(
            _analisisJson(
              'http://secure-login-bancolombia-verificacion-cuenta.xyz/'
              'actualizar/datos/personales?token=8f3a9c1e7b2d4f6a',
            ),
            200,
          ),
        );
        await tester.runAsync(() async {
          for (int i = 0; i < 3; i++) {
            await UrlAnalyzer.analyze('https://ejemplo$i.xyz');
          }
        });

        await tester.pumpWidget(_app(const HistoryScreen()));
        await tester.pumpAndSettle();
        await _recorrer(tester);

        expect(tester.takeException(), isNull);
        expect(UrlAnalyzer.history.length, 3);
      });

      testWidgets('inicio con error de red y analisis recientes cabe', (
        tester,
      ) async {
        _telefono(tester, escala);
        bool sinRed = false;
        ApiService.httpClient = MockClient((http.Request r) async {
          if (sinRed) throw http.ClientException('sin red');
          return _json(_analisisJson('https://ejemplo.xyz/ruta'), 200);
        });
        await tester.runAsync(() async {
          await UrlAnalyzer.analyze('https://ejemplo.xyz/ruta');
        });
        sinRed = true;

        await tester.pumpWidget(_app(const HomeScreen()));
        await tester.pumpAndSettle();
        await tester.enterText(find.byType(TextField), 'https://otro.xyz');
        final Finder boton = find.text('Analizar enlace').first;
        await tester.ensureVisible(boton);
        await tester.tap(boton);
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 50)),
        );
        await tester.pumpAndSettle();

        expect(find.textContaining('no respondio'), findsOneWidget);
        await _recorrer(tester);
        expect(tester.takeException(), isNull);
      });

      testWidgets('historial vacio cabe sin desbordes', (tester) async {
        _telefono(tester, escala);
        await tester.pumpWidget(_app(const HistoryScreen()));
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      });

      testWidgets('configuracion con servidor conectado cabe', (tester) async {
        _telefono(tester, escala);
        ApiService.httpClient = MockClient((http.Request r) async {
          if (r.url.path == '/health') {
            return _json(<String, dynamic>{'status': 'ok'}, 200);
          }
          return _json(<String, dynamic>{
            'mode': 'online',
            'virustotal_enabled': true,
            'tranco_enabled': true,
          }, 200);
        });

        await tester.pumpWidget(_app(const SettingsScreen()));
        await tester.pumpAndSettle();
        await _recorrer(tester);

        expect(tester.takeException(), isNull);
        expect(find.text('Aprendizaje automatico'), findsOneWidget);
      });

      testWidgets('configuracion sin servidor cabe', (tester) async {
        _telefono(tester, escala);
        ApiService.httpClient = MockClient(
          (http.Request r) async => throw http.ClientException('sin red'),
        );

        await tester.pumpWidget(_app(const SettingsScreen()));
        await tester.pumpAndSettle();
        await _recorrer(tester);

        expect(tester.takeException(), isNull);
        expect(find.text('Sin conexion'), findsOneWidget);
      });

      testWidgets('proteccion de SMS cabe sin desbordes', (tester) async {
        _telefono(tester, escala);
        // Lado nativo simulado: permisos sin conceder.
        tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          const MethodChannel('sms_channel'),
          (MethodCall llamada) async => <String, bool>{
            'sms_read': false,
            'sms_receive': false,
            'notification': false,
            'all_granted': false,
          },
        );
        addTearDown(
          () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
            const MethodChannel('sms_channel'),
            null,
          ),
        );
        await tester.pumpWidget(_app(const SmsProtectionScreen()));
        await tester.pumpAndSettle();
        await _recorrer(tester);

        expect(tester.takeException(), isNull);
      });
    });
  }
}
