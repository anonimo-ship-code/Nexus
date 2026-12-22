package org.nexus.p2p.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLockPolicyTest {
    @Test
    fun disabledNeverLocks() {
        assertFalse(AppLockPolicy.shouldLock(false, null, null, 0L))
        assertFalse(AppLockPolicy.shouldLock(false, null, 0L, 10_000_000L))
    }

    @Test
    fun coldStartLocks() {
        assertTrue(AppLockPolicy.shouldLock(true, null, null, 5_000L))
    }

    @Test
    fun briefBackgroundDoesNotLock() {
        // Desblokeado a los 10s, a segundo plano a los 20s, buelta 59.999s despues.
        assertFalse(AppLockPolicy.shouldLock(true, 10_000L, 20_000L, 79_999L))
        // Nunca a estado en segundo plano desde el desblokeo.
        assertFalse(AppLockPolicy.shouldLock(true, 10_000L, null, 10_000_000L))
    }

    @Test
    fun timeoutBoundaryLocks() {
        assertTrue(AppLockPolicy.shouldLock(true, 10_000L, 20_000L, 80_000L))
        assertTrue(AppLockPolicy.shouldLock(true, 10_000L, 20_000L, 10_000_000L))
    }

    @Test
    fun backgroundBeforeUnlockIsIgnoredAndClockBackwardsFailsClosed() {
        // El rato en segundo plano k acabo antes del ultimo desblokeo no cuenta.
        assertFalse(AppLockPolicy.shouldLock(true, 50_000L, 20_000L, 10_000_000L))
        assertTrue(AppLockPolicy.shouldLock(true, 50_000L, null, 40_000L))
        assertTrue(AppLockPolicy.shouldLock(true, 10_000L, 20_000L, 15_000L))
    }
}
