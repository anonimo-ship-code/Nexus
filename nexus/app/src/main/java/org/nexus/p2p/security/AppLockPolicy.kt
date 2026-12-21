package org.nexus.p2p.security

/**
 * Pure app-lock decision (phase 5B), unit-tested without Android.
 *
 * Times are monotonic elapsed-realtime milliseconds. The app locks on cold
 * start (never unlocked in this process) and when it returns to the
 * foreground after at least [TIMEOUT_MS] in the background. While it stays
 * in the foreground it never re-locks: the user is using it.
 */
object AppLockPolicy {
    const val TIMEOUT_MS = 60_000L

    fun shouldLock(
        enabled: Boolean,
        unlockedAtElapsed: Long?,
        backgroundedAtElapsed: Long?,
        nowElapsed: Long
    ): Boolean {
        if (!enabled) return false
        val unlockedAt = unlockedAtElapsed ?: return true // cold start
        if (nowElapsed < unlockedAt) return true // monotonic clock went backwards: fail closed
        val backgroundedAt = backgroundedAtElapsed ?: return false
        if (backgroundedAt < unlockedAt) return false // background stint already covered by the unlock
        if (nowElapsed < backgroundedAt) return true
        return nowElapsed - backgroundedAt >= TIMEOUT_MS
    }
}
