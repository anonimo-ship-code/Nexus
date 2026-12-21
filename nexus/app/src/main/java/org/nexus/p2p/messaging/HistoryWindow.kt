package org.nexus.p2p.messaging

/** Chat history window (movil M2): render only the latest page so a
 * long conversation cannot exhaust RAM on an old phone. Older
 * messages stay in the Vault; this only bounds what the UI holds. */
object HistoryWindow {
    const val PAGE_SIZE = 200
    fun <T> latest(items: List<T>): List<T> =
        if (items.size <= PAGE_SIZE) items else items.subList(items.size - PAGE_SIZE, items.size)
}
