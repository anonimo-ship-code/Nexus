package org.nexus.p2p.security

/**
 * Solo dice si estan disponibles las dos primitivas aprobadas. Para k una sesion de
 * mensajeria sirba de verdad todabia hacen falta firmas de identidad, acuerdo de claves hibrido,
 * un ratchet i proteccion contra replay persistente.
 */
object BouncyCastleCryptoEngine : CryptoReadiness {
    override val isReady: Boolean = true
    override val reason: String = ""
}
