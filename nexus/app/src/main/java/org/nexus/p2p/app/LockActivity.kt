package org.nexus.p2p.app

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/**
 * Minimal lock screen (phase 5B): FLAG_SECURE, no content, one button.
 * Cancelling or failing the system credential prompt stays here; Back
 * sends the whole task to the background instead of revealing the screen
 * underneath.
 */
@Suppress("DEPRECATION")
class LockActivity : Activity() {
    private var promptInFlight = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        secureWindow()
        AppLock.lockShown()
        if (failOpenIfCredentialGone()) return
        val root = column()
        root.applySystemInsets()
        root.addView(label("Nexus bloqueado", 22f))
        root.addView(label("Confirma el PIN, patrón, contraseña o biometría de tu móvil para entrar."))
        root.addView(button("Desbloquear") { unlock() })
        setContentView(root)
    }

    override fun onResume() {
        super.onResume()
        // The lock may have been turned off, or the device credential
        // removed, while this screen was in the background.
        failOpenIfCredentialGone()
    }

    /**
     * If the device credential was removed in Android settings (which
     * itself requires unlocking the device first), there is nothing left
     * to confirm against: keeping the lock would be a permanent lockout.
     * Turn the app lock off and let the user in, saying so.
     */
    private fun failOpenIfCredentialGone(): Boolean {
        if (!AppLock.enabled(this)) {
            AppLock.markUnlocked()
            finish()
            return true
        }
        if (!AppLock.isDeviceSecure(this)) {
            AppLock.setEnabled(this, false)
            toast("Bloqueo de app desactivado: el móvil ya no tiene PIN, patrón ni contraseña.")
            finish()
            return true
        }
        return false
    }

    private fun unlock() {
        if (promptInFlight) return
        val intent = AppLock.credentialIntent(
            this, "Desbloquear Nexus", "Confirma tu credencial para abrir Nexus"
        )
        if (intent == null) {
            if (!failOpenIfCredentialGone()) {
                toast("No se pudo mostrar la confirmación de credencial. Inténtalo de nuevo.")
            }
            return
        }
        promptInFlight = true
        startActivityForResult(intent, REQUEST_UNLOCK)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_UNLOCK) return
        promptInFlight = false
        if (resultCode == RESULT_OK) {
            AppLock.markUnlocked()
            finish()
        } else {
            toast("No se confirmó la credencial. Nexus sigue bloqueado.")
        }
    }

    override fun onBackPressed() {
        moveTaskToBack(true)
    }

    override fun onDestroy() {
        AppLock.lockDismissed()
        super.onDestroy()
    }

    private companion object {
        const val REQUEST_UNLOCK = 4712
    }
}
