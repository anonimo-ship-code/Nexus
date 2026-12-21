package org.nexus.p2p.security

import java.time.Instant

/**
 * Minimized crash record (phase 5A): only the time and the error class.
 * The API deliberately accepts no message and no stack trace, so message
 * content, aliases, addresses or secrets can never end up in the plain
 * text crash file. Pure JVM logic, unit-tested without Android.
 */
object CrashSummary {
    fun format(epochMillis: Long, errorClass: String): String =
        "time=${Instant.ofEpochMilli(epochMillis)}\nerror=${sanitize(errorClass)}\n"

    /** True only for records written by [format]; anything else is legacy. */
    fun isMinimized(text: String): Boolean {
        val lines = text.split("\n")
        if (lines.size != 3 || lines[2].isNotEmpty()) return false
        if (!lines[0].startsWith("time=") || !lines[1].startsWith("error=")) return false
        val error = lines[1].removePrefix("error=")
        if (error != sanitize(error)) return false
        return try {
            Instant.parse(lines[0].removePrefix("time="))
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun sanitize(errorClass: String): String =
        if (errorClass.isNotEmpty() && errorClass.all { it.isLetterOrDigit() || it in "_.$" }) errorClass
        else "UnknownError"
}
