# Tarjeta de contacto v2 (fase 1B)

Las tarjetas nuevas (`nexus2:` en texto, `NEXUS2:` en QR) van firmadas enteras
con la clave de identidad Ed25519: versión, alias, bundle de preclaves,
direcciones TCP/relé, fecha de emisión, caducidad (30 días) y generación
monótona persistente. Cambiar el alias o una ruta invalida la firma.

Importación:

- Generación menor que la conocida, misma generación con contenido distinto,
  tarjeta caducada o fechada en el futuro: rechazada.
- Una tarjeta v1 (`nexus1:`/`NEXUS1:`, solo preclaves firmadas) se acepta como
  migración para contactos nuevos, marcada como antigua, pero nunca sustituye
  a una v2.
- Si alias, rutas o preclaves cambian en un contacto verificado, se suspende
  el verificado y se avisa; hay que volver a comparar la huella.
- Direcciones loopback/privadas/link-local exigen confirmación explícita del
  usuario al importar: una tarjeta no debe hacer que el móvil sondee la LAN.
- Máximo 8 direcciones, 128 caracteres por dirección, esquemas tcp:/relay:.

Las apps anteriores a 1B no leen tarjetas v2: hay que actualizar y regenerar
QR/tarjetas. Los grupos pueden llevar tarjetas v1 y v2 mezcladas; una tarjeta
recibida por grupo solo crea el contacto si no existía, nunca lo sustituye.
