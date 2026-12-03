import 'dart:async';
import 'dart:convert';
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:http/http.dart' as http;
import '../models/explicacion.dart';
import '../models/url_analysis.dart';

/// Configuracion de la API segun ambiente
class ApiConfig {
  // URL del servidor en produccion (Render, ver render.yaml en la raiz).
  // El tunel de Cloudflare de alerta.mirrorhub.tech ya no existe. Para usar
  // otro servidor sin recompilar el codigo: --dart-define=API_URL=https://...
  static const String productionUrl = 'https://alerta-link-api.onrender.com';

  // URL para desarrollo local (emulador Android)
  static const String developmentUrl = 'http://10.0.2.2:8000';

  // Determinar si estamos en modo produccion
  static bool get isProduction =>
      const bool.fromEnvironment('dart.vm.product', defaultValue: false);

  // URL base segun el ambiente
  static String get baseUrl {
    // Permitir override via variable de entorno
    const envUrl = String.fromEnvironment('API_URL', defaultValue: '');
    if (envUrl.isNotEmpty) return envUrl;

    return isProduction ? productionUrl : developmentUrl;
  }
}

/// Servicio para comunicarse con el backend ALERTA-LINK
class ApiService {
  // URL base configurable
  static String _customBaseUrl = '';

  /// Obtiene la URL base actual
  static String get baseUrl =>
      _customBaseUrl.isNotEmpty ? _customBaseUrl : ApiConfig.baseUrl;

  /// Configura la URL base del servidor (para testing o configuracion manual)
  static void setBaseUrl(String url) {
    _customBaseUrl = url;
  }

  /// Resetea a la URL por defecto
  static void resetBaseUrl() {
    _customBaseUrl = '';
  }

  /// Analiza una URL y retorna el resultado
  static Future<UrlAnalysis> analyzeUrl(
    String url, {
    String mode = 'online',
    String model = 'ml',
  }) async {
    try {
      final response = await http
          .post(
            Uri.parse('$baseUrl/analyze'),
            headers: {
              'Content-Type': 'application/json',
              'X-Requested-With': 'ALERTA-LINK-App',
            },
            body: jsonEncode({
              'url': url,
              'mode': mode,
              'model': model,
            }),
          )
          .timeout(const Duration(seconds: 15)); // Reducido de 30s

      if (response.statusCode == 200) {
        final json = jsonDecode(response.body);
        return UrlAnalysis.fromJson(json);
      } else {
        throw ApiException(
          'Error del servidor: ${response.statusCode}',
          response.statusCode,
        );
      }
    } on http.ClientException catch (e) {
      throw ApiException('Error de conexion: ${e.message}', 0);
    } catch (e) {
      if (e is ApiException) rethrow;
      throw ApiException('Error inesperado: $e', 0);
    }
  }

  /// Cliente HTTP para explain(). Las pruebas ponen aqui un MockClient de
  /// package:http/testing.dart; en la app queda en null y se usa el cliente
  /// por defecto del paquete http.
  @visibleForTesting
  static http.Client? httpClient;

  /// Pide al backend por que el modelo estimo lo que estimo (POST /explain).
  ///
  /// Lanza [ApiException] con un mensaje listo para mostrar si algo falla.
  /// El tiempo de espera es mas largo que el de analyzeUrl porque el servidor
  /// gratuito de Render se duerme y tarda en despertar.
  static Future<Explicacion> explain(String url) async {
    final Uri uri = Uri.parse('$baseUrl/explain');
    const Map<String, String> headers = {
      'Content-Type': 'application/json',
      'X-Requested-With': 'ALERTA-LINK-App',
    };
    final String body = jsonEncode({'url': url});
    final http.Client? cliente = httpClient;

    try {
      final http.Response response = await (cliente != null
              ? cliente.post(uri, headers: headers, body: body)
              : http.post(uri, headers: headers, body: body))
          .timeout(const Duration(seconds: 40));

      // Se decodifica como UTF-8 aunque el servidor no declare el charset:
      // los nombres de las caracteristicas llevan tildes.
      final String texto = utf8.decode(response.bodyBytes, allowMalformed: true);

      if (response.statusCode == 200) {
        final Object? json = jsonDecode(texto);
        if (json is! Map<String, dynamic>) {
          throw ApiException(
            'El servidor devolvio una explicacion con un formato inesperado.',
            response.statusCode,
          );
        }
        return Explicacion.fromJson(json);
      }
      throw ApiException(
        _mensajeErrorExplicacion(response.statusCode, texto),
        response.statusCode,
      );
    } on ApiException {
      rethrow;
    } on TimeoutException {
      throw ApiException(
        'El servidor tardo demasiado en responder. Si estaba en reposo puede '
        'tardar hasta un minuto en despertar: vuelve a intentarlo.',
        0,
      );
    } on http.ClientException catch (e) {
      throw ApiException(
        'No se pudo conectar con el servidor (${e.message}). '
        'Revisa tu conexion a internet.',
        0,
      );
    } on FormatException {
      throw ApiException(
        'El servidor devolvio una respuesta que no se pudo leer.',
        0,
      );
    } catch (e) {
      throw ApiException('Error inesperado al pedir la explicacion: $e', 0);
    }
  }

  static String _mensajeErrorExplicacion(int codigo, String cuerpo) {
    String? detalle;
    try {
      final Object? json = jsonDecode(cuerpo);
      if (json is Map && json['detail'] is String) {
        // Sin punto final: el mensaje de abajo pone el suyo.
        detalle = (json['detail'] as String).trim();
        while (detalle!.endsWith('.')) {
          detalle = detalle.substring(0, detalle.length - 1);
        }
      }
    } on FormatException {
      detalle = null;
    }
    switch (codigo) {
      case 400:
        return 'El servidor no acepto el enlace: ${detalle ?? 'URL no valida'}.';
      case 404:
        return 'Este servidor todavia no ofrece explicaciones (falta /explain).';
      case 429:
        return 'Demasiadas consultas seguidas. Espera un minuto y vuelve a '
            'intentarlo.';
      case 503:
        return 'El modelo no esta cargado en el servidor. Vuelve a intentarlo '
            'en unos minutos.';
      default:
        return 'El servidor respondio con un error ($codigo)'
            '${detalle != null ? ': $detalle' : ''}.';
    }
  }

  /// Verifica si el servidor esta disponible
  static Future<bool> checkHealth() async {
    try {
      final response = await http
          .get(
            Uri.parse('$baseUrl/health'),
            headers: {'X-Requested-With': 'ALERTA-LINK-App'},
          )
          .timeout(const Duration(seconds: 5));
      return response.statusCode == 200;
    } catch (e) {
      return false;
    }
  }

  /// Obtiene la configuracion actual del servidor
  static Future<Map<String, dynamic>> getSettings() async {
    try {
      final response = await http
          .get(
            Uri.parse('$baseUrl/settings'),
            headers: {'X-Requested-With': 'ALERTA-LINK-App'},
          )
          .timeout(const Duration(seconds: 10));

      if (response.statusCode == 200) {
        return jsonDecode(response.body);
      }
      throw ApiException('Error obteniendo settings', response.statusCode);
    } catch (e) {
      if (e is ApiException) rethrow;
      throw ApiException('Error de conexion', 0);
    }
  }

  /// Cambia el modo de conexion
  static Future<Map<String, dynamic>> setMode(String mode) async {
    try {
      final response = await http.post(
        Uri.parse('$baseUrl/settings/mode'),
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'ALERTA-LINK-App',
        },
        body: jsonEncode({
          'mode': mode,
          'sync_on_connect': true,
        }),
      );

      if (response.statusCode == 200) {
        return jsonDecode(response.body);
      }
      throw ApiException('Error cambiando modo', response.statusCode);
    } catch (e) {
      if (e is ApiException) rethrow;
      throw ApiException('Error de conexion', 0);
    }
  }

  /// Reporta una URL sospechosa
  static Future<bool> reportUrl({
    required String url,
    required String label,
    String? comment,
    String? contact,
  }) async {
    try {
      final response = await http.post(
        Uri.parse('$baseUrl/report'),
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'ALERTA-LINK-App',
        },
        body: jsonEncode({
          'url': url,
          'label': label,
          'comment': comment,
          'contact': contact,
        }),
      );
      return response.statusCode == 200;
    } catch (e) {
      return false;
    }
  }

  /// Obtiene informacion del ambiente actual
  static Map<String, dynamic> getEnvironmentInfo() {
    return {
      'baseUrl': baseUrl,
      'isProduction': ApiConfig.isProduction,
      'isCustomUrl': _customBaseUrl.isNotEmpty,
    };
  }
}

/// Excepcion personalizada para errores de API
class ApiException implements Exception {
  final String message;
  final int statusCode;

  ApiException(this.message, this.statusCode);

  @override
  String toString() => 'ApiException: $message (code: $statusCode)';
}
