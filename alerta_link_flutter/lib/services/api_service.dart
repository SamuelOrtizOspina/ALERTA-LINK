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

  /// Cliente HTTP de todas las llamadas. Las pruebas ponen aqui un MockClient
  /// de package:http/testing.dart; en la app queda en null y se usa el
  /// cliente por defecto del paquete http.
  @visibleForTesting
  static http.Client? httpClient;

  /// Tiempo de espera de las llamadas que pueden despertar al servidor: el
  /// plan gratuito de Render se duerme y tarda en responder la primera vez.
  static const Duration _esperaLarga = Duration(seconds: 40);

  static const Map<String, String> _cabecerasJson = {
    'Content-Type': 'application/json',
    'X-Requested-With': 'ALERTA-LINK-App',
  };

  static Future<http.Response> _post(
    String ruta,
    Object cuerpo, {
    Duration espera = _esperaLarga,
  }) {
    final Uri uri = Uri.parse('$baseUrl$ruta');
    final String body = jsonEncode(cuerpo);
    final http.Client? cliente = httpClient;
    return (cliente != null
            ? cliente.post(uri, headers: _cabecerasJson, body: body)
            : http.post(uri, headers: _cabecerasJson, body: body))
        .timeout(espera);
  }

  static Future<http.Response> _get(String ruta, {required Duration espera}) {
    final Uri uri = Uri.parse('$baseUrl$ruta');
    const Map<String, String> headers = {'X-Requested-With': 'ALERTA-LINK-App'};
    final http.Client? cliente = httpClient;
    return (cliente != null
            ? cliente.get(uri, headers: headers)
            : http.get(uri, headers: headers))
        .timeout(espera);
  }

  /// Cuerpo de la respuesta leido como UTF-8. El backend responde
  /// application/json sin charset y el paquete http lo leeria como latin-1:
  /// las tildes y las enes de los mensajes saldrian rotas.
  static String _texto(http.Response response) =>
      utf8.decode(response.bodyBytes, allowMalformed: true);

  /// Analiza una URL y retorna el resultado
  static Future<UrlAnalysis> analyzeUrl(
    String url, {
    String mode = 'online',
    String model = 'ml',
  }) async {
    try {
      final response = await _post('/analyze', {
        'url': url,
        'mode': mode,
        'model': model,
      });

      if (response.statusCode == 200) {
        final json = jsonDecode(_texto(response));
        return UrlAnalysis.fromJson(json);
      } else {
        throw ApiException(
          'Error del servidor: ${response.statusCode}',
          response.statusCode,
        );
      }
    } on TimeoutException {
      throw ApiException('El servidor tardo demasiado en responder.', 0);
    } on http.ClientException catch (e) {
      throw ApiException('Error de conexion: ${e.message}', 0);
    } catch (e) {
      if (e is ApiException) rethrow;
      throw ApiException('Error inesperado: $e', 0);
    }
  }

  /// Pide al backend por que el modelo estimo lo que estimo (POST /explain).
  ///
  /// Lanza [ApiException] con un mensaje listo para mostrar si algo falla.
  /// El tiempo de espera es mas largo que el de analyzeUrl porque el servidor
  /// gratuito de Render se duerme y tarda en despertar.
  static Future<Explicacion> explain(String url) async {
    try {
      final http.Response response = await _post('/explain', {'url': url});

      // Los nombres de las caracteristicas llevan tildes: ver _texto.
      final String texto = _texto(response);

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

  /// Verifica si el servidor esta disponible. Usa la espera larga porque el
  /// servidor de Render puede estar en reposo y tardar en despertar.
  static Future<bool> checkHealth() async {
    try {
      final response = await _get('/health', espera: _esperaLarga);
      return response.statusCode == 200;
    } catch (e) {
      return false;
    }
  }

  /// Obtiene la configuracion actual del servidor
  static Future<Map<String, dynamic>> getSettings() async {
    try {
      final response = await _get(
        '/settings',
        espera: const Duration(seconds: 10),
      );

      if (response.statusCode == 200) {
        return jsonDecode(_texto(response));
      }
      throw ApiException(
        'No se pudo leer la configuracion del servidor',
        response.statusCode,
      );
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
      final response = await _post('/report', {
        'url': url,
        'label': label,
        'comment': comment,
        'contact': contact,
      });
      return response.statusCode == 200;
    } catch (e) {
      return false;
    }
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
