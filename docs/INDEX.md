# ALERTA-LINK - Documentacion

> Sistema de Analisis Forense Automatico para deteccion de URLs de phishing/smishing

**Universidad Manuela Beltran** | Ingenieria de Software | 2025

**Autores:** Cristian Salazar, Samuel Ortiz Ospina, Juan Stiven Castro

---

## DOCUMENTO MAESTRO

**[DOCUMENTACION_MAESTRA.md](DOCUMENTACION_MAESTRA.md)** - Documento completo con TODA la documentacion del proyecto en un solo archivo. Incluye arquitectura, dataset, modelo ML, API, app, configuracion, despliegue, troubleshooting y manual de usuario.

---

## Tabla de Contenido

### Estado y Planificacion

1. [ESTADO_PROYECTO.md](ESTADO_PROYECTO.md) - Estado actual de todas las fases
2. [FASE2_PLAN.md](FASE2_PLAN.md) - Plan de Fase 2

### Documentacion Tecnica

3. [DATASET.md](DATASET.md) - Fuentes de datos, schema y estadisticas
4. [TRAINING_STEP1.md](TRAINING_STEP1.md) - Pipeline de entrenamiento baseline
5. [MODELO_ML.md](MODELO_ML.md) - Que algoritmo es, como aprende, como decide y que aprendio en realidad
6. [METODOLOGIA_DATASET.md](METODOLOGIA_DATASET.md) - Auditoria del dataset, splits disjuntos por dominio y metricas honestas
7. [API.md](API.md) - Documentacion de endpoints REST
8. [MOBILE_APP.md](MOBILE_APP.md) - Guia de la aplicacion movil Android
9. [DB_SCHEMA.md](DB_SCHEMA.md) - Esquema de base de datos
10. [database/DATABASE_INTEGRATION.md](database/DATABASE_INTEGRATION.md) - Integracion de BD

### Usuario Final

11. [MANUAL_USUARIO.md](MANUAL_USUARIO.md) - Manual de usuario de la app
12. [PRUEBA_PILOTO.md](PRUEBA_PILOTO.md) - Protocolo de prueba piloto (Fase 5)

### Operaciones y Despliegue

13. [RUNBOOK.md](RUNBOOK.md) - Guia de operaciones y troubleshooting
14. [GUIA_SERVIDOR.md](GUIA_SERVIDOR.md) - Como iniciar el servidor (local y remoto)
15. [DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md) - Opciones de despliegue en la nube
16. [GUIA_CAMBIO_DOMINIO.md](GUIA_CAMBIO_DOMINIO.md) - Como cambiar de dominio y reconfigurar el Cloudflare Tunnel
17. [GUIA_COMPILAR_APK.md](GUIA_COMPILAR_APK.md) - Como compilar el APK de Flutter e instalarlo en un celular
18. [GUIA_INSTALACION.md](GUIA_INSTALACION.md) - Instalacion completa del sistema desde cero

### Seguridad

19. [SECURITY_AUDIT.md](SECURITY_AUDIT.md) - Auditoria de seguridad
20. [SECURITY_FIXES.md](SECURITY_FIXES.md) - Correcciones de seguridad aplicadas

### Politicas

21. [PRIVACY_POLICY.md](PRIVACY_POLICY.md) - Politica de privacidad
22. [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) - Checklist para despliegue

---

## Inicio Rapido

### 1. Construir dataset
```bash
python scripts/build_large_dataset.py
```

### 2. Entrenar modelo
```bash
python scripts/train_step1.py
```

### 3. Evaluar modelo
```bash
python scripts/evaluate_step1.py
```

### 4. Iniciar backend
```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 5. Compilar app Flutter
```bash
cd alerta_link_flutter
flutter build apk --release
```

---

## Estado del Proyecto

| Componente | Estado | Descripcion |
|------------|--------|-------------|
| Dataset | OK | 6,000 URLs (3k legitimas + 3k phishing) |
| ML Model | OK | GradientBoosting 98.75% accuracy |
| Backend API | OK | FastAPI + VirusTotal integration |
| App Flutter | OK | Android APK con permisos minimos |
| Base de Datos | OK | PostgreSQL + fallback JSONL |
| Cloudflare Tunnel | OK | Acceso remoto sin abrir puertos |
| Manual Usuario | OK | Completo |

---

## Arquitectura del Sistema

```
+------------------+
|   App Flutter    |  ← APK Android
|   (Dart)         |
+--------+---------+
         |
         | HTTPS
         v
+------------------+
|  Cloudflare      |  ← Tunel seguro (opcional)
|  Tunnel          |
+--------+---------+
         |
         v
+------------------+
|  Backend FastAPI |  ← Tu PC o servidor cloud
|  (Python)        |
+--------+---------+
         |
    +----+----+----+
    |    |    |    |
    v    v    v    v
  ML   Tranco  VT   DB
Model  API   API  (JSONL)
```

---

## Progreso por Fases

| Fase | Descripcion | Progreso |
|------|-------------|----------|
| 1 | Recopilacion de Datos | 100% |
| 2 | Heuristicas | 100% |
| 3 | Prototipo | 100% |
| 4 | Modelo ML | 100% |
| 5 | Prueba Piloto | 25% |
| 6 | Documentacion | 90% |

**Progreso General: ~90%**

---

**Ultima actualizacion:** 2026-01-17
