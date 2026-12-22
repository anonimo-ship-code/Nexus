package org.nexus.p2p

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Reinicia el servicio en segundo plano despues de k arranca el movil (si el usuario lo dejo activado). */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if ((context.applicationContext as NexusApplication).backgroundEnabled) {
            try { NexusService.start(context) } catch (_: Exception) { }
        }
    }
}
