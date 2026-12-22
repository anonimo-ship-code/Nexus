package org.nexus.p2p.messaging

/** Ventana del historial del chat (movil M2): se pinta solo la ultima pagina para que una
 * conversacion larga no se coma la RAM de un movil viejo. Los mensajes viejos se quedan
 * en el Vault; esto solo pone un tope a lo que guarda la UI. */
object HistoryWindow {
    const val PAGE_SIZE = 200
    fun <T> latest(items: List<T>): List<T> =
        if (items.size <= PAGE_SIZE) items else items.subList(items.size - PAGE_SIZE, items.size)
}
