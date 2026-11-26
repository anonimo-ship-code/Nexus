package org.nexus.p2p.transport

/**
 * Preference order is applied only among secure, user-authorized links.
 */
enum class TransportKind {
    BLUETOOTH,
    WIFI_DIRECT,
    LAN,
    INTERNET_P2P
}

