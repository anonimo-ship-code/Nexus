package org.nexus.p2p.messaging

/**
 * Relay polling cadence: jittered (5C) plus idle backoff (movil M2).
 * Active use polls every 2.5-6 s; repeated idle polls stretch towards
 * 5 min so an old phone in a pocket costs almost no battery. Any send
 * or arrival calls recordActivity() and the next wait is short again.
 * Jitter is kept at every step so the period never fingerprints us.
 */
object PollPolicy {
    const val MIN_DELAY_MS = 2_500L
    const val MAX_DELAY_MS = 6_000L
    const val IDLE_MAX_DELAY_MS = 300_000L

    @Volatile private var idlePolls = 0

    fun recordActivity() { idlePolls = 0 }

    /** [fraction] is a uniform random value in [0, 1). */
    fun nextDelayMillis(fraction: Double): Long {
        val f = fraction.coerceIn(0.0, 0.999999)
        val idle = idlePolls
        idlePolls = (idle + 1).coerceAtMost(32)
        // 0-2 idle polls: active cadence. Then double the ceiling each
        // step up to IDLE_MAX_DELAY_MS.
        val ceiling = when {
            idle < 3 -> MAX_DELAY_MS
            idle >= 9 -> IDLE_MAX_DELAY_MS
            else -> (MAX_DELAY_MS shl (idle - 2)).coerceAtMost(IDLE_MAX_DELAY_MS)
        }
        val floor = if (ceiling == MAX_DELAY_MS) MIN_DELAY_MS else ceiling / 2
        return floor + (f * (ceiling - floor)).toLong()
    }
}
