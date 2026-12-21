package org.nexus.p2p.messaging

/**
 * Relay polling cadence (phase 5C): jittered instead of a fixed 3 s tick,
 * so a relay or LAN observer cannot fingerprint the client by an exact
 * period and polls from many clients do not synchronise. Delivery latency
 * stays in the same range; sends and arrivals still wake the worker at once.
 */
object PollPolicy {
    const val MIN_DELAY_MS = 2_500L
    const val MAX_DELAY_MS = 6_000L

    /** [fraction] is a uniform random value in [0, 1). */
    fun nextDelayMillis(fraction: Double): Long {
        val f = fraction.coerceIn(0.0, 0.999999)
        return MIN_DELAY_MS + (f * (MAX_DELAY_MS - MIN_DELAY_MS)).toLong()
    }
}
