# Nexus Lite L4: GUI FLTK

Ventana de ordenador para Nexus Lite dentro del techo absoluto
Pentium III 500 MHz / 256 MB / 4 GB / 32 bits: FLTK 1.3.9
estático (tarball oficial fijado por SHA-256 en CMake), render
por software sin OpenGL ni Cairo, un solo hilo y buffers fijos.
En un PC actual consume lo mismo; solo responde antes.

## Qué hace

- Desbloquear el vault con contraseña (el KDF calibrado se paga
  una vez al desbloquear, no en cada sondeo) o crear una
  identidad nueva con alias y relé.
- Lista de contactos, conversación de la sesión con tope fijo
  de 64 KiB en memoria, enviar texto y sondear el relé cada
  20 segundos o con el botón Sondear.
- Mi tarjeta (de cuenta si la hay), añadir contacto pegando su
  tarjeta, vincular con el móvil enseñando la solicitud
  `nexuslink1:` y pegando la respuesta, y ver cuenta y
  dispositivos.
- Bloquear: cierra el vault y limpia sesiones, contactos y
  claves de memoria. La contraseña no se queda en memoria
  mientras la ventana está desbloqueada.

La lógica es la misma librería cliente que usa la CLI
(`src/client.c`, API en `include/nexus_lite/client.h`): la GUI
no duplica protocolo, sesiones ni vinculado. La salida de los
comandos llega por un sink; en la CLI sigue siendo
stdout/stderr como siempre.

## Límites honestos

- Un solo hilo: mientras sondea el relé o envía, la ventana
  espera. Es el precio de no gastar hilos en el hardware
  mínimo; el sondeo es cada 20 s y dura lo que tarde el relé.
- Lite todavía no guarda historial en disco: la conversación
  que se ve es la de esta sesión y se pierde al bloquear.
- Sin QR en pantalla todavía (la tarjeta y la solicitud se
  copian como texto), sin grupos, sin adjuntos y sin TCP
  directo, igual que la CLI Lite.
- En Windows el ejecutable conserva consola para que
  `--selftest` imprima; la ventana se abre igual.

## Uso

```text
nexus-lite-gui [carpeta-del-vault]
nexus-lite-gui --selftest    # sin ventana, para CI
nexus-lite-gui --smoke-quit  # abre la ventana y sale solo
```

Sin carpeta usa `nexus-lite-data` en el directorio actual.
Para no compilar la GUI: `-DNEXUS_LITE_GUI=OFF` en CMake; la
CLI y los tests no dependen de FLTK.

## Techos que verifica CI

- Binario GUI ≤ 4 MB y CLI ≤ 1,5 MB en Ubuntu, Windows y macOS.
- `--selftest` de la GUI en los tres sistemas; en Ubuntu,
  además, ventana real bajo Xvfb con `--smoke-quit`.
- RSS de la GUI (`--selftest`) ≤ 40 MB y de la CLI ≤ 16 MB en
  Ubuntu. El RSS con ventana e historial de sesión no se mide
  todavía en CI: queda para la prueba en hardware/86Box.
- i686 `-march=pentium3 -mno-sse2` sin SSE2 sobre todo `src/`
  (incluido el nuevo `client.c`) y la CLI. La cáscara C++ de
  FLTK no entra en ese escaneo: compilar FLTK para i686 queda
  para el empaquetado L6.
