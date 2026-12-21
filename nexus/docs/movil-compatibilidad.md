# Compatibilidad Android y optimización

- minSdk: 23 (Android 6.0). Suelo por Android Keystore AES-GCM y
  permisos en runtime; 21-22 se descarta porque debilitaría la
  envoltura de la clave maestra del Vault.
- R8 + shrinkResources y core library desugaring (cubre
  `java.util.Base64` de la tarjeta, `removeIf`/APIs Java 8 y ZXing
  en API <24) sin cambiar ni un byte del protocolo.
- Guardas por versión: canales de notificación solo API 26+
  (NotificationCompat en 23-25, notificación genérica igual),
  `startForegroundService` 26+ con `startService` antes, tipos FGS
  condicionados, Bluetooth/L2CAP/permisos ya guardados (malla
  reducida o apagada en viejos, relé intacto), clip sensible 33+.
- Batería/memoria: polling con jitter y backoff en reposo hasta
  5 min (vuelve a 2,5-6 s al enviar/recibir), historial de chat
  renderizado por ventana de 200 mensajes.
- Ninguna función de seguridad se desactiva en Android viejos; se
  degrada comodidad (canales, malla, polling con Doze), no cifrado.
- Publicación: minSdk 23 solo se publica si el smoke en emulador
  API 23 (instalar, arrancar, proceso vivo) y lint/tests/APK en
  API 35 pasan en CI, más prueba manual QR/envío con R8.
