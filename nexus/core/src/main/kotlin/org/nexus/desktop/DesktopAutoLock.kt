package org.nexus.desktop

/**
 * Autobloqueo de la GUI por inactividad (fase D5b), en logica pura para
 * poder probarlo sin ventana.
 *
 * Blokea significa: parar el motor, soltar las referencias al vault
 * abierto i volver a la pantalla de contraseña. La contraseña no se
 * guarda en ningun sitio, asi k desbloquear es abrir el vault de nuevo
 * como al arrancar. Lo k esto NO ace, dicho claro: no borra de la memoria
 * del proceso cada clave k el Messenger ya tenia cargada (eso exigiria
 * reescribir el nucleo); corta la sesion visible i la red, k es lo mismo
 * k ace el blokeo de app de Android en la fase 5B.
 */
class DesktopAutoLock(timeoutMillis: Long, nowMillis: Long) {

    /** Minutos de inactividad antes de blokea; 0 o menos = nunca. */
    var timeoutMillis: Long = timeoutMillis
        set(value) {
            field = value
        }

    private var lastActivityMillis: Long = nowMillis

    /** El usuario a tocado algo: la cuenta atras empieza de nuevo. */
    fun touch(nowMillis: Long) {
        lastActivityMillis = nowMillis
    }

    /** True si toca blokea ya segun la ultima actividad conocida. */
    fun shouldLock(nowMillis: Long): Boolean =
        timeoutMillis > 0 && nowMillis - lastActivityMillis >= timeoutMillis

    /** Milisegundos k faltan para blokea, o null si el autobloqueo esta apagado. */
    fun millisUntilLock(nowMillis: Long): Long? =
        if (timeoutMillis <= 0) null
        else (timeoutMillis - (nowMillis - lastActivityMillis)).coerceAtLeast(0)

    companion object {
        /** Opciones k enseña la GUI, en minutos. 0 = nunca. */
        val OPTIONS_MINUTES = listOf(1, 5, 15, 0)

        /** Por defecto 5 minutos, como un blokeo de pantalla normal. */
        const val DEFAULT_MINUTES = 5
    }
}
