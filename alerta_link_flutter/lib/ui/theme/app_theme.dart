import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../models/url_analysis.dart';

// ---------------------------------------------------------------------------
// ALERTA-LINK / Sistema visual
//
// Principio rector: el color es informacion, no decoracion.
// Toda la interfaz es monocroma (tinta sobre papel); el unico color saturado
// de la app pertenece a la escala de riesgo. Asi, cuando aparece rojo o ambar,
// significa algo y se lee desde lejos.
//
// Este archivo es la unica fuente de verdad de color, tipografia, espaciado,
// radios y semantica de riesgo. Ninguna pantalla debe declarar colores sueltos.
// ---------------------------------------------------------------------------

/// Escala de espaciado (base 4).
class AlertaSpace {
  AlertaSpace._();

  static const double xxs = 2;
  static const double xs = 4;
  static const double sm = 8;
  static const double md = 12;
  static const double lg = 16;
  static const double xl = 24;
  static const double xxl = 32;

  /// Margen lateral de todas las pantallas.
  static const double gutter = 20;
}

/// Radios. Geometria dura, de instrumento: nada supera los 4px.
class AlertaRadius {
  AlertaRadius._();

  /// Token de estado: 2px, casi una etiqueta troquelada.
  static const BorderRadius chip = BorderRadius.all(Radius.circular(2));

  /// Panel de datos: 4px, lo justo para no parecer una tabla de sistema.
  static const BorderRadius panel = BorderRadius.all(Radius.circular(4));

  /// El veredicto no lleva radio: es una placa sellada, el unico objeto
  /// de la app que se cierra por completo.
  static const BorderRadius slab = BorderRadius.zero;
}

/// Tipografia. El contraste se consigue con peso, tamano y tracking,
/// no con familias de fuente adicionales (cero dependencias).
class AlertaType {
  AlertaType._();

  /// Familia monoespaciada del sistema. Las URLs, dominios e identificadores
  /// tecnicos son evidencia: se leen en monoespaciada.
  static const String monoFamily = 'monospace';
  static const List<String> monoFallback = <String>[
    'RobotoMono',
    'Roboto Mono',
    'DejaVu Sans Mono',
    'Menlo',
    'Consolas',
    'Courier New',
  ];

  static TextStyle mono({
    double size = 13,
    FontWeight weight = FontWeight.w500,
    Color? color,
    double letterSpacing = 0,
    double? height,
    TextDecoration? decoration,
  }) {
    return TextStyle(
      fontFamily: monoFamily,
      fontFamilyFallback: monoFallback,
      fontSize: size,
      fontWeight: weight,
      color: color,
      letterSpacing: letterSpacing,
      height: height,
      decoration: decoration,
    );
  }

  /// Veredicto: la palabra mas grande de la app.
  static const TextStyle verdict = TextStyle(
    fontSize: 38,
    fontWeight: FontWeight.w800,
    letterSpacing: -0.6,
    height: 1.0,
  );

  /// Numeral del score.
  static const TextStyle score = TextStyle(
    fontSize: 52,
    fontWeight: FontWeight.w800,
    letterSpacing: -2.5,
    height: 0.92,
  );

  static const TextStyle display = TextStyle(
    fontSize: 25,
    fontWeight: FontWeight.w800,
    letterSpacing: -0.5,
    height: 1.12,
  );

  static const TextStyle title = TextStyle(
    fontSize: 16,
    fontWeight: FontWeight.w700,
    letterSpacing: -0.1,
  );

  static const TextStyle body = TextStyle(
    fontSize: 14.5,
    fontWeight: FontWeight.w400,
    height: 1.45,
  );

  static const TextStyle bodySm = TextStyle(
    fontSize: 13,
    fontWeight: FontWeight.w400,
    height: 1.4,
  );

  /// Titulo de seccion del informe. En caja baja: el rotulo en mayusculas
  /// con tracking sobre cada titulo no clasifica nada que el titulo no diga.
  static const TextStyle section = TextStyle(
    fontSize: 14,
    fontWeight: FontWeight.w700,
    letterSpacing: -0.1,
  );

  /// Etiqueta de un dato concreto (acompana a un valor, no a un titulo).
  static const TextStyle label = TextStyle(
    fontSize: 11.5,
    fontWeight: FontWeight.w600,
    letterSpacing: 0,
  );

  /// Unico uso de mayusculas: el token de estado (ALTA, ACTIVA, CONFIANZA).
  /// Es una clasificacion cerrada, no un adorno tipografico.
  static const TextStyle tag = TextStyle(
    fontSize: 9.5,
    fontWeight: FontWeight.w800,
    letterSpacing: 1.1,
  );

  /// Rotulo de un boton: voz activa, caja baja.
  static const TextStyle action = TextStyle(
    fontSize: 14.5,
    fontWeight: FontWeight.w700,
    letterSpacing: 0,
  );
}

/// Paleta semantica. Dos instancias constantes: papel y noche.
@immutable
class AlertaPalette {
  const AlertaPalette({
    required this.isDark,
    required this.paper,
    required this.panel,
    required this.panelAlt,
    required this.line,
    required this.lineStrong,
    required this.text,
    required this.textMuted,
    required this.textFaint,
    required this.safe,
    required this.low,
    required this.medium,
    required this.high,
    required this.neutral,
  });

  final bool isDark;

  /// Fondo de pantalla.
  final Color paper;

  /// Fondo de panel / bloque de contenido.
  final Color panel;

  /// Fondo de cabecera de panel y celdas de datos.
  final Color panelAlt;

  /// Filete de 1px: sustituye a las sombras difusas.
  final Color line;
  final Color lineStrong;

  final Color text;
  final Color textMuted;
  final Color textFaint;

  // Escala de riesgo. Verificada para contraste AA (>=4.5:1) sobre `paper`.
  final Color safe;
  final Color low;
  final Color medium;
  final Color high;
  final Color neutral;

  /// Papel calido, no blanco puro: el blanco clinico aplana la jerarquia.
  static const AlertaPalette light = AlertaPalette(
    isDark: false,
    paper: Color(0xFFF2F0EA),
    panel: Color(0xFFFBFAF7),
    panelAlt: Color(0xFFEAE7DF),
    line: Color(0xFFD5D0C4),
    lineStrong: Color(0xFFA9A396),
    text: Color(0xFF14161A),
    textMuted: Color(0xFF55595F),
    textFaint: Color(0xFF7D8189),
    safe: Color(0xFF136B4A),
    low: Color(0xFF7D5A0B),
    medium: Color(0xFFA8400C),
    high: Color(0xFFA81019),
    neutral: Color(0xFF4A4E55),
  );

  static const AlertaPalette dark = AlertaPalette(
    isDark: true,
    paper: Color(0xFF0C0E11),
    panel: Color(0xFF14171C),
    panelAlt: Color(0xFF1C2026),
    line: Color(0xFF282D35),
    lineStrong: Color(0xFF3D444F),
    text: Color(0xFFEDEEF0),
    textMuted: Color(0xFF9CA3AE),
    textFaint: Color(0xFF6D747F),
    safe: Color(0xFF3FD197),
    low: Color(0xFFE2B341),
    medium: Color(0xFFFF8A3D),
    high: Color(0xFFFF5B5B),
    neutral: Color(0xFF8B939E),
  );

  static AlertaPalette of(BuildContext context) {
    return Theme.of(context).brightness == Brightness.dark ? dark : light;
  }

  /// Color de la escala de riesgo.
  Color risk(RiskLevel level) {
    switch (level) {
      case RiskLevel.safe:
        return safe;
      case RiskLevel.low:
        return low;
      case RiskLevel.medium:
        return medium;
      case RiskLevel.high:
        return high;
      case RiskLevel.unknown:
        return neutral;
    }
  }

  /// Fondo tenue del mismo tono, para franjas y celdas.
  Color riskWash(RiskLevel level) {
    return risk(level).withValues(alpha: isDark ? 0.13 : 0.10);
  }

  /// Color por severidad de senal (HIGH / MEDIUM / LOW segun el backend).
  Color severity(String value) {
    switch (value.toUpperCase()) {
      case 'CRITICAL':
      case 'HIGH':
        return high;
      case 'MEDIUM':
        return medium;
      case 'LOW':
        return low;
      default:
        return neutral;
    }
  }

  /// Tinta legible sobre un bloque relleno con `color`.
  Color onFilled(Color color) => isDark ? const Color(0xFF0C0E11) : paper;
}

/// Lectura semantica de un nivel de riesgo: palabra, posicion en la escala,
/// icono y rango numerico real del backend.
@immutable
class RiskSemantics {
  const RiskSemantics({
    required this.verdict,
    required this.summary,
    required this.icon,
    required this.step,
  });

  /// La palabra que debe leerse desde lejos.
  final String verdict;

  /// Linea de apoyo, en lenguaje de informe.
  final String summary;

  /// Redundancia no cromatica: forma reconocible sin color.
  final IconData icon;

  /// Posicion en la escala (0..3). Se muestra como "nivel 2 de 3".
  final int step;

  static RiskSemantics of(RiskLevel level) {
    switch (level) {
      case RiskLevel.safe:
        return const RiskSemantics(
          verdict: 'SEGURO',
          summary: 'No se encontraron indicadores de riesgo en los controles '
              'aplicados a este enlace.',
          icon: Icons.verified_user,
          step: 0,
        );
      case RiskLevel.low:
        return const RiskSemantics(
          verdict: 'PRECAUCION',
          summary: 'Hay indicadores menores. Conviene comprobar el dominio '
              'antes de continuar.',
          icon: Icons.info_outline,
          step: 1,
        );
      case RiskLevel.medium:
        return const RiskSemantics(
          verdict: 'SOSPECHOSO',
          summary: 'Varios indicadores coinciden con los de una suplantacion '
              'de marca.',
          icon: Icons.warning_amber_rounded,
          step: 2,
        );
      case RiskLevel.high:
        return const RiskSemantics(
          verdict: 'MALICIOSO',
          summary: 'La evidencia es consistente con un intento de phishing. '
              'No introduzca datos en este sitio.',
          icon: Icons.dangerous,
          step: 3,
        );
      case RiskLevel.unknown:
        return const RiskSemantics(
          verdict: 'SIN VEREDICTO',
          summary: 'El motor no pudo clasificar este enlace.',
          icon: Icons.help_outline,
          step: 0,
        );
    }
  }
}

/// Tramo de la escala de riesgo tal como lo define el backend
/// (`0` SAFE, `1-30` LOW, `31-70` MEDIUM, `71-100` HIGH).
@immutable
class RiskBand {
  const RiskBand(this.level, this.label, this.min, this.max);

  final RiskLevel level;
  final String label;
  final int min;
  final int max;
}

const List<RiskBand> kRiskBands = <RiskBand>[
  RiskBand(RiskLevel.low, 'BAJO', 0, 30),
  RiskBand(RiskLevel.medium, 'MEDIO', 30, 70),
  RiskBand(RiskLevel.high, 'ALTO', 70, 100),
];

/// Construye el tema para una luminosidad dada.
ThemeData buildAlertaTheme(Brightness brightness) {
  final AlertaPalette p =
      brightness == Brightness.dark ? AlertaPalette.dark : AlertaPalette.light;

  final ColorScheme scheme = ColorScheme(
    brightness: brightness,
    primary: p.text,
    onPrimary: p.paper,
    secondary: p.lineStrong,
    onSecondary: p.paper,
    error: p.high,
    onError: p.onFilled(p.high),
    surface: p.panel,
    onSurface: p.text,
    outline: p.line,
    outlineVariant: p.line,
  );

  final ThemeData base = ThemeData(brightness: brightness, useMaterial3: true);

  return base.copyWith(
    colorScheme: scheme,
    scaffoldBackgroundColor: p.paper,
    canvasColor: p.paper,
    dividerColor: p.line,
    splashFactory: InkRipple.splashFactory,
    visualDensity: VisualDensity.standard,
    textTheme: base.textTheme.apply(
      bodyColor: p.text,
      displayColor: p.text,
      decorationColor: p.text,
    ),
    iconTheme: IconThemeData(color: p.text, size: 20),
    dividerTheme: DividerThemeData(color: p.line, thickness: 1, space: 1),
    appBarTheme: AppBarTheme(
      backgroundColor: p.paper,
      foregroundColor: p.text,
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      scrolledUnderElevation: 0,
      centerTitle: false,
      titleSpacing: AlertaSpace.gutter,
      titleTextStyle: AlertaType.title.copyWith(color: p.text),
      iconTheme: IconThemeData(color: p.text, size: 20),
      actionsIconTheme: IconThemeData(color: p.textMuted, size: 20),
      systemOverlayStyle: brightness == Brightness.dark
          ? SystemUiOverlayStyle.light
          : SystemUiOverlayStyle.dark,
    ),
    elevatedButtonTheme: ElevatedButtonThemeData(
      style: ElevatedButton.styleFrom(
        backgroundColor: p.text,
        foregroundColor: p.paper,
        disabledBackgroundColor: p.lineStrong,
        disabledForegroundColor: p.paper,
        elevation: 0,
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 17),
        shape: const RoundedRectangleBorder(borderRadius: AlertaRadius.panel),
        textStyle: AlertaType.action,
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: p.text,
        side: BorderSide(color: p.lineStrong),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
        shape: const RoundedRectangleBorder(borderRadius: AlertaRadius.panel),
        textStyle: AlertaType.action.copyWith(fontSize: 13.5),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        foregroundColor: p.text,
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        shape: const RoundedRectangleBorder(borderRadius: AlertaRadius.chip),
        textStyle: AlertaType.action.copyWith(fontSize: 13.5),
      ),
    ),
    listTileTheme: ListTileThemeData(
      iconColor: p.textMuted,
      textColor: p.text,
      contentPadding: EdgeInsets.zero,
    ),
    progressIndicatorTheme: ProgressIndicatorThemeData(
      color: p.text,
      linearTrackColor: p.line,
      linearMinHeight: 2,
      circularTrackColor: p.line,
    ),
    textSelectionTheme: TextSelectionThemeData(
      cursorColor: p.text,
      selectionColor: p.text.withValues(alpha: 0.18),
      selectionHandleColor: p.text,
    ),
    snackBarTheme: SnackBarThemeData(
      // En claro el aviso es una placa de tinta sobre el papel; en oscuro,
      // un panel elevado. En los dos casos sale de la paleta.
      backgroundColor: p.isDark ? p.panelAlt : p.text,
      contentTextStyle: AlertaType.bodySm.copyWith(
        color: p.isDark ? p.text : p.paper,
        fontWeight: FontWeight.w500,
      ),
      behavior: SnackBarBehavior.floating,
      elevation: 0,
      shape: const RoundedRectangleBorder(borderRadius: AlertaRadius.panel),
      insetPadding: const EdgeInsets.all(AlertaSpace.lg),
    ),
  );
}
