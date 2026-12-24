# Lite L2a: CLI hablando con el rele v3

Primera mitad de L2, completa i verificable en un CI: transporte TCP
con prefijo de longitud, cliente del rele v3 actual (tras 5D3) i CLI
`nexus-lite` con `inbox-tag`, `claim-pub`, `relay-put` i `relay-poll`.

- Opcodes PUT=1, CLAIM=7, FETCH2=8, DELETE2=9, byte a byte como
  `RelayClient.kt`. Los v2 (4/5/6) ni se conocen.
- Claim/fetch/delete firmados con la clave efimera del buzon derivada
  de la seed de identidad i la etiqueta (5D3): el rele no ve kien
  reclama ni enlaza buzones entre si ni entre dias.
- Etiqueta de iniciacion rotativa por dia derivada de la clave publica
  del receptor i etiqueta de sesion por dia desde el secreto de buzon,
  listas para cuando lleguen sesiones (L2b).
- FETCH2 paginado sin destruir, respuesta validada entera antes de
  entregar blobs, DELETE2 solo de secuencias ya impresas.
- Sin hilos, sin asignacion dinamica en el cliente, buffers fijos:
  blob maximo 256 KiB, pagina pedida 256 KiB, respuesta maxima
  320 KiB. Techos Pentium III en CI: binario CLI <=1,5 MB, RSS
  <=16 MB, i686 `-march=pentium3` sin SSE2.
- CSPRNG del sistema (CryptGenRandom en Windows XP+, arc4random_buf
  en macOS, /dev/urandom en Linux); nonces nunca reutilizados a
  proposito: cada fetch/delete pide 16 bytes nuevos.

Honesto: todabia no hay vault ni sesiones, asi k la seed se lee de un
archivo k protege el usuario i los blobs son opacos (ya cifrados por
kien los produjo). L2b: vault con KDF calibrado, identidad de
dispositivo, tarjeta v2/v3, sesiones sealed sender + ratchet i
enviar/recibir texto contra Android/JVM por rele local. Despues L3
vinculado, L4 GUI FLTK, L5 fan-out/sincronizacion.
