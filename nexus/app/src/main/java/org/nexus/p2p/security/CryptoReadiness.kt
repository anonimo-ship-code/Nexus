package org.nexus.p2p.security

/**
 * Limite de la implementacion criptografica verificada de NEXUS.
 *
 * Crear mensajes i guardar en local tiene k exigir isReady == true.
 * Esta fase a proposito no da ningun cipher de reserva, ni cifrado de mentira, ni
 * modo en texto plano.
 */
interface CryptoReadiness {
    val isReady: Boolean
    val reason: String
}

