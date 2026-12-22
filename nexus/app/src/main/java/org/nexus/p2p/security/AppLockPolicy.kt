package org.nexus.p2p.security

/**
 * Desicion pura del bloqueo de la app (fase 5B), testeada sin Android.
 *
 * Los tiempos son milisegundos monotonos de elapsed-realtime. La app se bloquea al arrancar
 * en frio (si en este proceso todabia no se a desbloqueado nunca) i cuando buelve a
 * primer plano despues de estar al menos [TIMEOUT_MS] en segundo plano. Mientras siga
 * en primer plano no se buelve a bloquear nunca: es k el usuario la esta usando.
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
        val unlockedAt = unlockedAtElapsed ?: return true // arranque en frio
        if (nowElapsed < unlockedAt) return true // el reloj monotono fue para atras: fail closed, osea se bloquea
        val backgroundedAt = backgroundedAtElapsed ?: return false
        if (backgroundedAt < unlockedAt) return false // ese rato en segundo plano ya lo cubre el desbloqueo
        if (nowElapsed < backgroundedAt) return true
        return nowElapsed - backgroundedAt >= TIMEOUT_MS
    }
}
