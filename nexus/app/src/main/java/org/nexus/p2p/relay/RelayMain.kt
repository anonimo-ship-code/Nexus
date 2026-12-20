package org.nexus.p2p.relay

import java.io.File

/** Standalone relay: java -jar nexus-relay.jar [port] [directory] [relayId host:port] */
fun main(args: Array<String>) {
    val port = args.getOrNull(0)?.toIntOrNull() ?: 9000
    val dir = args.getOrNull(1)?.let(::File)
    val server = RelayServer(port, dir, relayId = args.getOrNull(2) ?: "")
    server.start()
    println("NEXUS relay listening on port ${server.boundPort}" + (dir?.let { ", storing in $it" } ?: " (memory only)"))
    Thread.currentThread().join()
}
