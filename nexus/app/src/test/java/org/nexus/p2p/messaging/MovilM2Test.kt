package org.nexus.p2p.messaging

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Movil M2: backoff del poll y ventana del istorial. */
class MovilM2Test {
    @Test fun activePollStaysInRange() {
        PollPolicy.recordActivity()
        assertEquals(PollPolicy.MIN_DELAY_MS, PollPolicy.nextDelayMillis(0.0))
        PollPolicy.recordActivity()
        assertTrue(PollPolicy.nextDelayMillis(0.999) < PollPolicy.MAX_DELAY_MS)
    }
    @Test fun idlePollBacksOffAndActivityResets() {
        PollPolicy.recordActivity()
        var last = 0L
        repeat(20) { last = PollPolicy.nextDelayMillis(0.5) }
        assertTrue(last > PollPolicy.MAX_DELAY_MS)
        assertTrue(last <= PollPolicy.IDLE_MAX_DELAY_MS)
        PollPolicy.recordActivity()
        assertTrue(PollPolicy.nextDelayMillis(0.5) < PollPolicy.MAX_DELAY_MS)
    }
    @Test fun historyWindowKeepsLatestPage() {
        val items = (1..500).toList()
        assertEquals(200, HistoryWindow.latest(items).size)
        assertEquals(301, HistoryWindow.latest(items).first())
        assertEquals(listOf(1, 2), HistoryWindow.latest(listOf(1, 2)))
    }
}
