package org.nexus.p2p.security

import java.time.Instant

/**
 * Registro de crash minimizado (fase 5A): solo la hora i la clase del error.
 * La API a proposito no acepta ni mensaje ni stack trace, asi k el contenido de
 * los mensajes, alias, direcciones ni secretos no pueden acabar nunca en el archivo
 * de crash en texto plano. Logica pura de JVM, testeada sin Android.
 */
object CrashSummary {
    fun format(epochMillis: Long, errorClass: String): String =
        "time=${Instant.ofEpochMilli(epochMillis)}\nerror=${sanitize(errorClass)}\n"

    /** True solo para registros escritos por [format]; cualquier otra cosa es legacy. */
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
