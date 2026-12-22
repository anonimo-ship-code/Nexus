package org.nexus.p2p

import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Handler
import android.os.Looper
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.CopyOnWriteArrayList
import org.nexus.p2p.app.AppLock
import org.nexus.p2p.app.BluetoothMeshTransport
import org.nexus.p2p.mesh.MeshMode
import org.nexus.p2p.mesh.MeshNode
import org.nexus.p2p.messaging.ChatMessage
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.messaging.MessengerListener
import org.nexus.p2p.recovery.EntornoCopias
import org.nexus.p2p.recovery.NodoCopias
import org.nexus.p2p.relay.RelayServer
import org.nexus.p2p.security.BouncyCastleCryptoEngine
import org.nexus.p2p.security.CrashSummary
import org.nexus.p2p.security.CryptoReadiness
import org.nexus.p2p.storage.AndroidKeystoreMasterKey
import org.nexus.p2p.storage.Vault

class NexusApplication : Application() {
    val cryptoReadiness: CryptoReadiness by lazy { BouncyCastleCryptoEngine }

    @Volatile private var started = 0
    /** True mientras se vea alguna pantalla de NEXUS (entonces sin notificaciones). */
    val inForeground: Boolean get() = started > 0

    var backgroundEnabled: Boolean
        get() = getSharedPreferences("nexus", Context.MODE_PRIVATE).getBoolean("background", true)
        set(value) { getSharedPreferences("nexus", Context.MODE_PRIVATE).edit().putBoolean("background", value).apply() }

    var meshMode: MeshMode
        get() = try {
            MeshMode.valueOf(getSharedPreferences("nexus", Context.MODE_PRIVATE).getString("mesh_mode", "OFF") ?: "OFF")
        } catch (_: IllegalArgumentException) { MeshMode.OFF }
        set(value) { getSharedPreferences("nexus", Context.MODE_PRIVATE).edit().putString("mesh_mode", value.name).apply() }

    /** True cuando el usuario ya a respondido a la pregunta de "join the network?". */
    var meshAsked: Boolean
        get() = getSharedPreferences("nexus", Context.MODE_PRIVATE).getBoolean("mesh_asked", false)
        set(value) { getSharedPreferences("nexus", Context.MODE_PRIVATE).edit().putBoolean("mesh_asked", value).apply() }

    /**
     * Fase 5C: publicar la direccion LAN en la tarjeta de contacto es opt-in
     * (apagado por defecto). La tarjeta sigue llevando relays i cualquier direccion publica
     * configurada en Settings; encender esto buelve a dar entrega directa por
     * LAN a cambio de enseñar la IP local a quien tenga la tarjeta.
     */
    var publishLocalAddresses: Boolean
        get() = getSharedPreferences("nexus", Context.MODE_PRIVATE).getBoolean("publish_local", false)
        set(value) { getSharedPreferences("nexus", Context.MODE_PRIVATE).edit().putBoolean("publish_local", value).apply() }

    /** Nodo mesh store-and-forward compartido por el transporte Bluetooth i el messenger. */
    val mesh: MeshNode by lazy {
        MeshNode({ messenger.interestTags() }, { messenger.handleMeshBlob(it) })
    }

    private var bluetooth: BluetoothMeshTransport? = null
    val bluetoothRunning: Boolean get() = bluetooth?.isRunning == true

    /** Aplica el modo mesh guardado: rol de relay, entrega de mensajes i la radio Bluetooth. Se puede llamar las veces k sea sin problema. */
    @Synchronized
    fun applyMeshMode() {
        val mode = meshMode
        mesh.relaying = mode == MeshMode.RELAY
        if (mode != MeshMode.RELAY) mesh.clearRelayed()
        messenger.meshPublisher = if (mode == MeshMode.OFF) null else mesh::publish
        // Fase 7F: en ENDPOINT la malla mueve tabla i sobres propios; en
        // RELAY tambien lleva sobres de copias de otros, con sus topes.
        mesh.backupExchange = if (mode == MeshMode.OFF) null else { payload ->
            messenger.intercambioMeshCopias(
                payload,
                if (mode == MeshMode.RELAY) NodoCopias.MODO_MESH_RELAY
                else NodoCopias.MODO_MESH_ENDPOINT
            )
        }
        if (mode != MeshMode.OFF && BluetoothMeshTransport.supported(this)) {
            val transport = bluetooth ?: BluetoothMeshTransport(this, mesh).also { bluetooth = it }
            transport.start()
        } else {
            bluetooth?.stop()
        }
    }

    private val crashFile get() = File(filesDir, "last_crash.txt")

    /**
     * Debuelve i borra el registro de crash minimizado (hora + clase del error),
     * si lo ay. Un archivo legacy con stack trace se tira sin enseñarlo.
     */
    fun takeLastCrash(): String? {
        val text = crashFile.takeIf { it.exists() }?.readText() ?: return null
        crashFile.delete()
        return if (CrashSummary.isMinimized(text)) text
        else CrashSummary.format(0L, "LegacyCrashDiscarded")
    }

    override fun onCreate() {
        super.onCreate()
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            try { crashFile.writeText(CrashSummary.format(System.currentTimeMillis(), error.javaClass.name)) } catch (_: Exception) { }
            previous?.uncaughtException(thread, error)
        }
        registerActivityLifecycleCallbacks(object : ActivityLifecycleCallbacks {
            override fun onActivityStarted(activity: Activity) { started++ }
            override fun onActivityStopped(activity: Activity) {
                started--
                // Fase 5B: ultima pantalla fuera = app en segundo plano; el
                // timeout del autobloqueo cuenta desde aqui.
                if (started == 0) AppLock.markBackgrounded()
            }
            override fun onActivityCreated(activity: Activity, savedInstanceState: android.os.Bundle?) {}
            override fun onActivityResumed(activity: Activity) {}
            override fun onActivityPaused(activity: Activity) {}
            override fun onActivitySaveInstanceState(activity: Activity, outState: android.os.Bundle) {}
            override fun onActivityDestroyed(activity: Activity) {}
        })
    }

    private val main = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArrayList<MessengerListener>()

    fun addListener(l: MessengerListener) { listeners.addIfAbsent(l) }
    fun removeListener(l: MessengerListener) { listeners.remove(l) }

    private val fanOut = object : MessengerListener {
        override fun onMessage(conversationId: String, message: ChatMessage) =
            main.post { listeners.forEach { it.onMessage(conversationId, message) } }.let { }
        override fun onMessageUpdated(conversationId: String, message: ChatMessage) =
            main.post { listeners.forEach { it.onMessageUpdated(conversationId, message) } }.let { }
        override fun onContactsChanged() = main.post { listeners.forEach { it.onContactsChanged() } }.let { }
        override fun onGroupsChanged() = main.post { listeners.forEach { it.onGroupsChanged() } }.let { }
        override fun onUnknownSender(fingerprint: String) =
            main.post { listeners.forEach { it.onUnknownSender(fingerprint) } }.let { }
    }

    /** Abre el vault cifrado en el primer uso. Lanza excepcion si el vault no se puede descifrar. */
    val messenger: Messenger by lazy {
        val key = AndroidKeystoreMasterKey(this).load()
        Messenger(
            Vault(File(filesDir, "nexus.vault"), key),
            { if (publishLocalAddresses) localHosts() else emptyList() },
            // Fase 7F: estado de copias en su propio Vault cifrado, con la
            // misma clave maestra. La foto de una copia no lo incluye.
            vaultCopias = Vault(File(filesDir, "nexus-backup.vault"), key),
            entornoCopias = { entornoCopias() }
        ).also { it.listener = fanOut }
    }

    /**
     * Wi-Fi i cargando para las transferencias de copias. APIs de Android 6
     * (minSdk 23): activeNetwork i getNetworkCapabilities son de API 23, i
     * el estado de bateria sale del intent pegajoso, sin permisos nuevos.
     * ACCESS_NETWORK_STATE ya estaba en el manifiesto.
     */
    private fun entornoCopias(): EntornoCopias {
        val wifi = try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val red = cm.activeNetwork
            val capacidades = if (red == null) null else cm.getNetworkCapabilities(red)
            capacidades?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        } catch (_: Exception) {
            false
        }
        val cargando = try {
            val bateria = registerReceiver(
                null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)
            )
            val estado = bateria?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
            estado == BatteryManager.BATTERY_STATUS_CHARGING ||
                estado == BatteryManager.BATTERY_STATUS_FULL
        } catch (_: Exception) {
            false
        }
        return EntornoCopias(wifi = wifi, cargando = cargando)
    }

    private var relay: RelayServer? = null
    val relayRunning: Boolean get() = relay != null

    fun setRelayEnabled(enabled: Boolean, port: Int = 9000) {
        if (enabled && relay == null) relay = RelayServer(port, File(filesDir, "relay")).also { it.start() }
        if (!enabled) { relay?.stop(); relay = null }
    }

    /** Fase 5C: bytes guardados para otros por nuestro relay (0 si nunca se uso). */
    fun relayStorageBytes(): Long = try {
        File(filesDir, "relay").listFiles()?.sumOf { it.length() } ?: 0L
    } catch (_: Exception) { 0L }

    /** Fase 5C: tira todos los blobs k nuestro relay lleva para otros. */
    fun purgeRelayStore() {
        relay?.purgeAll()
        try { File(filesDir, "relay").listFiles()?.forEach { if (it.name.endsWith(".blob")) it.delete() } } catch (_: Exception) { }
    }

    private fun localHosts(): List<String> = try {
        NetworkInterface.getNetworkInterfaces().toList()
            .filter { it.isUp && !it.isLoopback }
            .flatMap { it.inetAddresses.toList() }
            .filterIsInstance<Inet4Address>()
            .filter { it.isSiteLocalAddress }
            .mapNotNull { it.hostAddress }
    } catch (_: Exception) {
        emptyList()
    }
}
