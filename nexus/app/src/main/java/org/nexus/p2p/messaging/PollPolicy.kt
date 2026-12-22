package org.nexus.p2p.messaging

/**
 * Cada cuanto se pregunta al relay: con jitter (5C) y frenando si no hay actividad (movil M2).
 * Si se esta usando se pregunta cada 2.5-6 s; si se pregunta y no hay nada barias veces seguidas
 * se va estirando asta 5 min, para que un movil viejo en el bolsillo casi no gaste bateria. Si se manda
 * o llega algo se llama a recordActivity() y la siguiente espera buelve a ser corta.
 * El jitter se deja en todos los pasos para que el periodo no nos delate nunca.
 */
object PollPolicy {
    const val MIN_DELAY_MS = 2_500L
    const val MAX_DELAY_MS = 6_000L
    const val IDLE_MAX_DELAY_MS = 300_000L

    @Volatile private var idlePolls = 0

    fun recordActivity() { idlePolls = 0 }

    /** [fraction] es un numero aleatorio uniforme en [0, 1). */
    fun nextDelayMillis(fraction: Double): Long {
        val f = fraction.coerceIn(0.0, 0.999999)
        val idle = idlePolls
        idlePolls = (idle + 1).coerceAtMost(32)
        // 0-2 consultas sin nada: ritmo normal. Luego se dobla el techo en cada
        // paso asta llegar a IDLE_MAX_DELAY_MS.
        val ceiling = when {
            idle < 3 -> MAX_DELAY_MS
            idle >= 9 -> IDLE_MAX_DELAY_MS
            else -> (MAX_DELAY_MS shl (idle - 2)).coerceAtMost(IDLE_MAX_DELAY_MS)
        }
        val floor = if (ceiling == MAX_DELAY_MS) MIN_DELAY_MS else ceiling / 2
        return floor + (f * (ceiling - floor)).toLong()
    }
}
