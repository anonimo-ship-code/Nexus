package org.nexus.p2p.app

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/**
 * Pantalla de bloqueo minima (fase 5B): FLAG_SECURE, sin contenido, un boton.
 * Cancelar o fallar el prompt de credencial del sistema te deja aqui; el boton Back
 * manda toda la task a segundo plano en vez de enseñar la pantalla de
 * debajo.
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
        // Puede k el bloqueo se aya apagado, o k la credencial del dispositivo se
        // aya quitado, mientras esta pantalla estaba en segundo plano.
        failOpenIfCredentialGone()
    }

    /**
     * Si la credencial del dispositivo se quito en los ajustes de Android (k de por si
     * exige desbloquear antes el dispositivo), ya no queda nada contra lo k
     * confirmar: mantener el bloqueo seria quedarse fuera para siempre.
     * Se apaga el bloqueo de la app i se deja entrar al usuario, diciendoselo.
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
