# Modelo de amenazas y metadatos (fase 5C)

Qué ve cada actor, antes y después de la fase 5C. Nexus sigue siendo
experimental: esto describe metadatos, no promete anonimato. El contenido
de los mensajes va cifrado de extremo a extremo en todos los casos.

## Observador en la red local / proveedor de Internet

- Antes: conexiones TCP directas o a relés con tamaños que estimaban la
  longitud del mensaje en bloques de 64 B, polling a relés cada 3 s
  exactos, y la tarjeta de contacto con las IPs LAN del móvil.
- Después de 5C: tamaños por bucket grueso (512 B–64 KiB, escalera),
  polling con jitter de 2,5–6 s y orden de buzones barajado, y la tarjeta
  ya no publica IPs locales salvo que el usuario lo active en Ajustes
  («Publicar mi IP local en la tarjeta», desactivado por defecto).
- Sigue viendo: que el móvil habla con tal relé o tal IP, cuándo y cuánto
  en total. Sin TLS ni ofuscación de transporte: la IP destino y los
  horarios son visibles. La iniciación de sesión lleva la identidad del
  emisor en claro dentro del frame (ver 5D).

## Relé de Internet

- Antes y después: ve etiquetas de buzón (la de iniciación se deriva de la
  clave pública de identidad, es pública para quien tenga la tarjeta; las
  de sesión rotan por día), tamaños por bucket desde 5C, horarios, IP de
  quien deposita y de quien recoge, y qué etiquetas reclama cada identidad
  (el CLAIM firmado de la fase 1 le dice el dueño). Puede censurar o
  retrasar; no puede leer ni falsificar paquetes de sesión, ni vaciar un
  buzón reclamado.
- 5C reduce: precisión de tamaños y regularidad del polling. No oculta la
  relación etiqueta↔identidad del CLAIM ni la identidad del iniciador:
  eso exige el diseño 5D (sealed sender + reclamaciones no enlazables).

## Nodo Bluetooth cercano (malla)

- Antes: cualquier peer sin autenticar recibía el inventario completo:
  etiquetas reales de buzón, IDs estables de blob, caducidades y saltos,
  hasta 512 entradas ordenadas por caducidad. Podía enlazar el mismo blob
  y las mismas etiquetas entre encuentros. El HELLO además decía si el
  nodo actuaba como relé.
- Después de 5C (malla v2): inventario de hasta 128 entradas barajadas con
  solo hashes con sal de sesión (prueba de etiqueta de 16 B e ID efímero
  de 8 B). El peer reconoce sus propios buzones y pide blobs, pero no
  aprende etiquetas ajenas ni enlaza blobs entre sesiones. El HELLO ya no
  anuncia el rol de relé. Sigue viendo: el UUID de servicio fijo de Nexus
  en el anuncio BLE (presencia de la app), la dirección BLE rotativa, y la
  etiqueta real de los blobs que efectivamente pide y recibe (necesaria
  para reenviarlos). Un peer en modo relé puede pedir hasta 64 blobs por
  encuentro y aprender esas etiquetas: es el coste de store-and-forward
  sin autenticación entre nodos.
- Compatibilidad: la malla v2 no habla con la v1 (aceptar v1 reabriría la
  fuga, porque un atacante se presentaría como v1). La mensajería por
  relé/TCP no se ve afectada; solo la malla exige actualizar a la vez.

## Contacto

- Ve alias, clave de identidad, bundle de preclaves, relés y direcciones
  que la tarjeta publica (desde 5C, sin IP local por defecto), y los
  mensajes que le mandas con sus recibos. No ve tus otros contactos ni
  tus sesiones con terceros, salvo metadatos de grupo si compartís grupo.

## Atacante con tu tarjeta (QR/texto filtrado)

- Conoce alias, identidad, preclaves públicas, relés y direcciones
  publicadas; puede derivar tu etiqueta de buzón de iniciación y depositar
  iniciaciones (con cuotas y anti-replay de las fases 2 y 4A), pero no
  leer tu buzón (CLAIM firmado) ni suplantarte. Desde 5C la tarjeta ya no
  regala tu IP LAN. La tarjeta caduca a los 30 días y su generación impide
  resucitar una antigua.

## Residuos honestos tras 5C

1. ~~`sessionId` constante en la cabecera~~: retirado en la fase 5D2; la
   cabecera v2 lleva una etiqueta de enrutado rotativa por época, contador
   y dirección, derivada del secreto de buzón. La identidad del iniciador
   ya no va en claro desde la fase 5D (sealed sender).
2. ~~CLAIM del relé enlaza etiquetas con identidad~~: retirado en la
   fase 5D3; cada buzón se reclama con una clave efímera derivada de la
   seed y de la etiqueta, y la etiqueta de iniciación rota por día. Queda
   que quien tiene tu tarjeta puede derivar la etiqueta de hoy y, si llega
   antes que tú, okupar ese buzón hasta que caduque el claim (48 h).
3. UUID BLE fijo: presencia de Nexus detectable por radio cercana.
4. Sin TLS: destinos y horarios visibles para la red.
5. Tamaños por bucket y conteo de paquetes siguen filtrando actividad.

## Diseño 5D (sealed sender incluido en 5D; resto, siguiente paso)

- **Sealed sender**: la iniciación viaja en una envoltura cifrada para la
  preclave del receptor; la identidad del emisor va dentro, no en claro.
  El relé solo ve un blob opaco en el buzón de iniciación.
- **Etiquetas de sesión por época/mensaje** (hecho en 5D2): la etiqueta de
  enrutado se deriva del secreto de buzón por época, contador y dirección,
  y el `sessionId` constante ya no va en la cabecera.
- **Reclamaciones no enlazables** (hecho en 5D3): CLAIM con clave efímera
  por buzón derivada de la seed de identidad y de la etiqueta; el relé
  verifica propiedad sin aprender la identidad ni enlazar buzones.
- Compatibilidad 5D: frames v2 con capacidad anunciada en la tarjeta v2
  (campo de capacidades firmado); lectura dual durante una ventana de
  migración con fecha de corte, relé actualizado a la vez que los clientes
  que lo usen, y sesiones v1 que caducan solas a los 14 días.
