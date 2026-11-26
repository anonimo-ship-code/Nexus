package org.nexus.p2p

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Restarts the background service after the phone boots (if the user left it enabled). */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if ((context.applicationContext as NexusApplication).backgroundEnabled) {
            try { NexusService.start(context) } catch (_: Exception) { }
        }
    }
}
