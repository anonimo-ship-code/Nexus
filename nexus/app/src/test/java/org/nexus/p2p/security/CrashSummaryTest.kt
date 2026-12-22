package org.nexus.p2p.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CrashSummaryTest {
    @Test
    fun formatKeepsOnlyTimeAndErrorClass() {
        assertEquals(
            "time=1970-01-01T00:00:00Z\nerror=java.lang.IllegalStateException\n",
            CrashSummary.format(0L, "java.lang.IllegalStateException")
        )
    }

    @Test
    fun messageLikeClassNamesAreDropped() {
        // Cualkier cosa k no sea un nombre de clase normal (espacios, dos puntos, texto)
        // no tiene k yegar nunca al archivo de crash.
        assertEquals(
            "time=1970-01-01T00:00:00Z\nerror=UnknownError\n",
            CrashSummary.format(0L, "IllegalStateException: secreto del mensaje")
        )
    }

    @Test
    fun legacyStackTracesAreNotMinimized() {
        assertTrue(CrashSummary.isMinimized(CrashSummary.format(1_800_000_000_000L, "java.io.IOException")))
        assertFalse(CrashSummary.isMinimized("main\njava.lang.RuntimeException: hola\n\tat org.nexus.Foo.bar(Foo.kt:1)\n"))
        assertFalse(CrashSummary.isMinimized("time=ayer\nerror=java.io.IOException\n"))
        assertFalse(CrashSummary.isMinimized(""))
    }
}
