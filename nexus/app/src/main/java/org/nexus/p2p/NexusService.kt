package org.nexus.p2p

import android.app.Notification
import androidx.core.app.NotificationCompat
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import org.nexus.p2p.app.BluetoothMeshTransport
import org.nexus.p2p.app.ChatActivity
import org.nexus.p2p.mesh.MeshMode
import org.nexus.p2p.messaging.ChatMessage
import org.nexus.p2p.messaging.MessengerListener

/**
 * Mantiene vivos el listener i el polling del relay mientras la app esta cerrada, i avisa de mensajes nuevos.
 * Android exige una notificacion persistente para esto; el usuario la puede apagar en Ajustes.
 */
class NexusService : Service(), MessengerListener {
    private val app get() = application as NexusApplication

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_SERVICE, "Conexión en segundo plano", NotificationManager.IMPORTANCE_MIN)
            )
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_MESSAGES, "Mensajes", NotificationManager.IMPORTANCE_HIGH)
            )
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notification = NotificationCompat.Builder(this, CHANNEL_SERVICE)
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setContentTitle("NEXUS")
            .setContentText("Escuchando mensajes")
            .setOngoing(true)
            .setContentIntent(openApp())
            .build()
        val bluetooth = Build.VERSION.SDK_INT >= 29 && app.meshMode != MeshMode.OFF && BluetoothMeshTransport.hasPermissions(this)
        if (Build.VERSION.SDK_INT >= 34) {
            val type = ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE or
                (if (bluetooth) ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE else 0)
            startForeground(SERVICE_ID, notification, type)
        } else if (bluetooth) {
            startForeground(SERVICE_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
        } else {
            startForeground(SERVICE_ID, notification)
        }
        try {
            app.messenger.start()
            app.addListener(this)
        } catch (_: Exception) {
            stopSelf()
            return START_NOT_STICKY
        }
        try { app.applyMeshMode() } catch (_: Exception) { /* los problemas de Bluetooth no tienen k parar la mensajeria */ }
        return START_STICKY
    }

    override fun onDestroy() {
        app.removeListener(this)
        super.onDestroy()
    }

    override fun onMessage(conversationId: String, message: ChatMessage) {
        if (message.outgoing || app.inForeground) return
        // Fase 5A: notificacion generica siempre — sin remitente, grupo ni contenido,
        // i un solo id de notificacion en vez de uno por conversacion.
        val intent = Intent(this, ChatActivity::class.java).putExtra(ChatActivity.EXTRA_CONVERSATION, conversationId)
        val pending = PendingIntent.getActivity(
            this, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val hidden = NotificationCompat.Builder(this, CHANNEL_MESSAGES)
            .setSmallIcon(android.R.drawable.stat_notify_chat).setContentTitle("NEXUS").setContentText("Nuevo mensaje en Nexus").build()
        val notification = NotificationCompat.Builder(this, CHANNEL_MESSAGES)
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setContentTitle("NEXUS")
            .setContentText("Nuevo mensaje en Nexus")
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(hidden)
            .setContentIntent(pending)
            .setAutoCancel(true)
            .build()
        (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).notify(MESSAGE_ID, notification)
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
    )

    companion object {
        private const val CHANNEL_SERVICE = "nexus_service"
        private const val CHANNEL_MESSAGES = "nexus_messages"
        private const val SERVICE_ID = 1
        private const val MESSAGE_ID = 2

        fun start(context: Context) {
            val intent = Intent(context, NexusService::class.java)
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent) else context.startService(intent)
        }

        fun stop(context: Context) { context.stopService(Intent(context, NexusService::class.java)) }
    }
}
