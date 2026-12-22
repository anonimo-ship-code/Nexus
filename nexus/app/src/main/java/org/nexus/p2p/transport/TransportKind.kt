package org.nexus.p2p.transport

/**
 * El orden de preferencia solo se aplica entre enlaces seguros y autorizados por el usuario.
 */
enum class TransportKind {
    BLUETOOTH,
    WIFI_DIRECT,
    LAN,
    INTERNET_P2P
}

