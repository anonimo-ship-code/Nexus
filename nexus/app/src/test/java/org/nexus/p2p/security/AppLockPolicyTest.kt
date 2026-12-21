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
        // Unlocked at 10s, backgrounded at 20s, back 59.999s later.
        assertFalse(AppLockPolicy.shouldLock(true, 10_000L, 20_000L, 79_999L))
        // Never backgrounded since the unlock.
        assertFalse(AppLockPolicy.shouldLock(true, 10_000L, null, 10_000_000L))
    }

    @Test
    fun timeoutBoundaryLocks() {
        assertTrue(AppLockPolicy.shouldLock(true, 10_000L, 20_000L, 80_000L))
        assertTrue(AppLockPolicy.shouldLock(true, 10_000L, 20_000L, 10_000_000L))
    }

    @Test
    fun backgroundBeforeUnlockIsIgnoredAndClockBackwardsFailsClosed() {
        // Background stint that ended before the last unlock does not count.
        assertFalse(AppLockPolicy.shouldLock(true, 50_000L, 20_000L, 10_000_000L))
        assertTrue(AppLockPolicy.shouldLock(true, 50_000L, null, 40_000L))
        assertTrue(AppLockPolicy.shouldLock(true, 10_000L, 20_000L, 15_000L))
    }
}
