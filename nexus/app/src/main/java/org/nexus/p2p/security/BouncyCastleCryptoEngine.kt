package org.nexus.p2p.security

/**
 * Reports only the availability of the two approved primitives. A usable
 * messaging session still requires identity signatures, hybrid key agreement,
 * a ratchet and persistent replay protection.
 */
object BouncyCastleCryptoEngine : CryptoReadiness {
    override val isReady: Boolean = true
    override val reason: String = ""
}
