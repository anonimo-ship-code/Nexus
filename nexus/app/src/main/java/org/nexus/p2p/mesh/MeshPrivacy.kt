package org.nexus.p2p.mesh

import java.security.MessageDigest

/**
 * Identificadores efimeros del inventario mesh (fase 5C, protocolo mesh v2).
 *
 * En v1 el inventario mandaba el tag real del buzon y el id estable del blob a
 * cualkier vecino cercano, asi que alguien escuchando por Bluetooth podia ir apuntando que
 * buzones lleva un movil y enlazar el mismo blob entre encuentros distintos.
 * En v2 cada lado elige un salt de sesion nuevo de 16 bytes y el inventario
 * solo lleva hashes con salt: el otro puede reconocer los tags de su buzon
 * (porque los sabe) y pedir blobs por el id efimero, pero no aprende ni
 * los tags ni ningun identificador que sirva entre sesiones. Los tags si que se enseñan dentro de
 * la fase BLOBS, para los blobs que el otro a pedido y recibido de verdad,
 * que eso lo necesita el store-and-forward; el inventario entero gratis ya no existe.
 */
object MeshPrivacy {
    const val SALT_BYTES = 16

    /** Prueba de 16 bytes para que el dueño del tag reconozca su buzon y nadie mas. */
    fun tagProof(tag: ByteArray, salt: ByteArray): ByteArray =
        hash("NEXUS/v2/mesh-tag", salt, tag).copyOf(16)

    /** Nombre de 8 bytes por sesion para un id de blob; no se puede enlazar entre sesiones. */
    fun ephemeralId(id: ByteArray, salt: ByteArray): ByteArray =
        hash("NEXUS/v2/mesh-blob", salt, id).copyOf(8)

    private fun hash(domain: String, salt: ByteArray, value: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").run {
            update(domain.toByteArray(Charsets.US_ASCII))
            update(salt)
            digest(value)
        }
}
