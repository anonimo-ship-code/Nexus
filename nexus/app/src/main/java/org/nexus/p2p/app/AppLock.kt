package org.nexus.p2p.app

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import org.nexus.p2p.security.AppLockPolicy

/**
 * Bloqueo opcional de la app (fase 5B) encima de la credencial del dispositivo
 * (PIN/patron/contraseña/biometria, segun este configurado en Android). Sin ninguna
 * dependencia nueva i sin PIN propio de Nexus: el prompt del sistema ace el trabajo.
 *
 * El flag de activado vive en SharedPreferences i no es un secreto; cambiarlo
 * desde la UI exige confirmar antes la credencial del dispositivo. Las marcas de
 * tiempo de desbloqueo/segundo plano son solo estado del proceso, asi k un arranque en
 * frio siempre bloquea. Esto no buelve a cifrar el Vault con otra clave: solo pone una puerta en la UI, no
 * sustituye al bloqueo del dispositivo ni al cifrado del Vault.
 */
object AppLock {
    private const val PREFS = "nexus"
    private const val KEY_ENABLED = "app_lock_enabled"

    @Volatile private var unlockedAtElapsed: Long? = null
    @Volatile private var backgroundedAtElapsed: Long? = null
    @Volatile private var lockShowing = false

    fun enabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_ENABLED, false)

    fun setEnabled(context: Context, value: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ENABLED, value).apply()
        if (!value) markUnlocked()
    }

    /** True cuando Android mismo tiene un bloqueo seguro (PIN/patron/contraseña). */
    fun isDeviceSecure(context: Context): Boolean =
        (context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager)?.isDeviceSecure == true

    /** Prompt de credencial del sistema, o null cuando el dispositivo no tiene bloqueo seguro. */
    fun credentialIntent(context: Context, title: String, description: String): Intent? =
        (context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager)
            ?.createConfirmDeviceCredentialIntent(title, description)

    fun shouldLock(context: Context): Boolean = AppLockPolicy.shouldLock(
        enabled(context), unlockedAtElapsed, backgroundedAtElapsed, SystemClock.elapsedRealtime()
    )

    fun markUnlocked() {
        unlockedAtElapsed = SystemClock.elapsedRealtime()
        backgroundedAtElapsed = null
    }

    /** Se llama cuando para la ultima activity de Nexus (la app se fue a segundo plano). */
    fun markBackgrounded() {
        backgroundedAtElapsed = SystemClock.elapsedRealtime()
    }

    /**
     * Enseña la pantalla de bloqueo como mucho una vez: k Main/Chat/Settings se reanuden en
     * cadena (o el onCreate + onResume de la misma pantalla) no tiene k apilar
     * varias pantallas de bloqueo ni prompts de credencial.
     */
    fun showLock(activity: Activity) {
        synchronized(this) {
            if (lockShowing) return
            lockShowing = true
        }
        try {
            activity.startActivity(Intent(activity, LockActivity::class.java))
        } catch (_: Exception) {
            synchronized(this) { lockShowing = false }
        }
    }

    fun lockShown() {
        synchronized(this) { lockShowing = true }
    }

    fun lockDismissed() {
        synchronized(this) { lockShowing = false }
    }
}
