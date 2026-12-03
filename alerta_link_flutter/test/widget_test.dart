// Prueba de humo de la interfaz: la app arranca y la pantalla de inicio
// ofrece la accion principal (analizar un enlace), tambien en un telefono
// pequeno (360x690) sin desbordes.

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:alerta_link/main.dart';

void main() {
  testWidgets('La pantalla de inicio ofrece analizar un enlace', (
    WidgetTester tester,
  ) async {
    await tester.pumpWidget(const AlertaLinkApp());
    await tester.pump();

    expect(find.text('Analizar enlace'), findsOneWidget);
    expect(find.text('Proteccion automatica'), findsOneWidget);
  });

  testWidgets('La pantalla de inicio cabe en un telefono de 360x690', (
    WidgetTester tester,
  ) async {
    tester.view.physicalSize = const Size(360, 690);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await tester.pumpWidget(const AlertaLinkApp());
    await tester.pump(const Duration(milliseconds: 500));

    // Recorre toda la pantalla: un desborde en cualquier fila lanzaria
    // una excepcion de layout.
    final Finder desplazable = find.byType(Scrollable).first;
    await tester.drag(desplazable, const Offset(0, -2000));
    await tester.pump(const Duration(milliseconds: 500));

    expect(tester.takeException(), isNull);
  });
}
