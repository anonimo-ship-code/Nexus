package org.nexus.p2p.security

/**
 * Boundary for the verified NEXUS cryptographic implementation.
 *
 * Message creation and local persistence must require isReady == true.
 * This phase deliberately supplies no fallback cipher, mock encryption, or
 * plaintext mode.
 */
interface CryptoReadiness {
    val isReady: Boolean
    val reason: String
}

