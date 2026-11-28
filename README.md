# Universal Android Root & Frida Detection Bypass

Este script de Frida (`.js`) está diseñado para evadir las técnicas modernas de detección de root y análisis de integridad del sistema en Android. Utiliza un enfoque híbrido (hooks nativos a nivel de `libc` y hooks en el entorno de ejecución de Java/ART) para camuflar la presencia de frameworks como Magisk, KernelSU, APatch, y herramientas de instrumentación dinámica.

## 🚀 Características y Elementos Ocultos

El script divide su funcionamiento en varias capas para cubrir la mayoría de los vectores de detección comunes:

### Capa Nativa (C/C++)
*   **Propiedades del Sistema:** Hookea `__system_property_get` y `__system_property_read_callback` para falsear propiedades críticas como `ro.debuggable`, `ro.build.tags`, `ro.secure`, y `ro.build.selinux`.
*   **Archivos y Directorios:** Intercepta llamadas a `fopen`, `stat`, `access`, `open`, `openat`, entre otras. Redirige consultas a rutas prohibidas (ej. `/system/bin/su`, `/sbin/su`, `/data/local/magisk`) hacia un directorio inexistente (`/nonexistent`), simulando un error `ENOENT` natural.
*   **Puntos de Montaje:** Hookea la lectura de `/proc/mounts`, `/proc/self/mounts` y variantes. Reemplaza en tiempo real los tokens sospechosos (como `magisk`, `supersu`, `busybox`) por caracteres inofensivos (`x`) para ocultar la sobreescritura del sistema de archivos.

### Capa Java (ART)
*   **Clase Build:** Sobrescribe en memoria los campos `TAGS`, `TYPE` y `FINGERPRINT` de `android.os.Build` para simular un dispositivo de producción (`user`, `release-keys`).
*   **I/O y Sistema de Archivos:** Hookea `java.io.File` (`exists`, `canRead`, etc.) y `libcore.io.BlockOs/Posix` para bloquear comprobaciones de rutas de root con excepciones `FileNotFoundException`.
*   **Ejecución de Comandos:** Bloquea el uso de `Runtime.exec()` y `ProcessBuilder` si detectan invocaciones a `su` o `which su`. También intercepta y modifica comandos `getprop` para que devuelvan los valores falseados.
*   **PackageManager y Binder (Ocultación de Apps):** 
    *   Filtra las listas de `getInstalledPackages` y `getInstalledApplications`.
    *   Hookea `IPackageManager$Stub$Proxy` a nivel Binder (más profundo que la API pública).
    *   **Oculta aplicaciones de root** conocidas (Magisk, KernelSU, SuperSU, LSPosed, etc.).
    *   Hace que las apps de root parezcan "no lanzables" devolviendo `null` en `getLaunchIntentForPackage` y `LauncherApps.getActivityList`.

---

## 📋 Requisitos

*   **Dispositivo Android** con acceso root (Magisk, KernelSU, APatch) o un entorno de pruebas vulnerable.
*   **Frida Server** ejecutándose en el dispositivo (o usar Frida Gadget inyectado en el APK).
*   **Frida CLI** instalado en tu PC (`pip install frida-tools`).
*   El proceso objetivo debe poder ser "spawneado" (iniciado por Frida) para que los hooks nativos actúen antes de que la app ejecute sus comprobaciones.

---

## 🛠️ Instrucciones de Uso

### Opción 1: Modo Spawn (Recomendado)
Iniciar la aplicación desde cero con el script cargado antes de que arranque el código de detección.

```bash
frida -U -f com.ejemplo.app_detecta_root -l bypass.js --no-pause
