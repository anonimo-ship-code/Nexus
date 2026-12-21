package org.nexus.p2p

import android.app.Activity
import android.app.Application
import android.content.Context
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
import org.nexus.p2p.relay.RelayServer
import org.nexus.p2p.security.BouncyCastleCryptoEngine
import org.nexus.p2p.security.CrashSummary
import org.nexus.p2p.security.CryptoReadiness
import org.nexus.p2p.storage.AndroidKeystoreMasterKey
import org.nexus.p2p.storage.Vault

class NexusApplication : Application() {
    val cryptoReadiness: CryptoReadiness by lazy { BouncyCastleCryptoEngine }

    @Volatile private var started = 0
    /** True while any NEXUS screen is visible (no notifications then). */
    val inForeground: Boolean get() = started > 0

    var backgroundEnabled: Boolean
        get() = getSharedPreferences("nexus", Context.MODE_PRIVATE).getBoolean("background", true)
        set(value) { getSharedPreferences("nexus", Context.MODE_PRIVATE).edit().putBoolean("background", value).apply() }

    var meshMode: MeshMode
        get() = try {
            MeshMode.valueOf(getSharedPreferences("nexus", Context.MODE_PRIVATE).getString("mesh_mode", "OFF") ?: "OFF")
        } catch (_: IllegalArgumentException) { MeshMode.OFF }
        set(value) { getSharedPreferences("nexus", Context.MODE_PRIVATE).edit().putString("mesh_mode", value.name).apply() }

    /** True once the user has answered the "join the network?" question. */
    var meshAsked: Boolean
        get() = getSharedPreferences("nexus", Context.MODE_PRIVATE).getBoolean("mesh_asked", false)
        set(value) { getSharedPreferences("nexus", Context.MODE_PRIVATE).edit().putBoolean("mesh_asked", value).apply() }

    /**
     * Phase 5C: publishing the LAN address in the contact card is opt-in
     * (off by default). The card still carries relays and any public
     * addresses configured in Settings; turning this on restores direct
     * LAN delivery at the cost of revealing the local IP to card holders.
     */
    var publishLocalAddresses: Boolean
        get() = getSharedPreferences("nexus", Context.MODE_PRIVATE).getBoolean("publish_local", false)
        set(value) { getSharedPreferences("nexus", Context.MODE_PRIVATE).edit().putBoolean("publish_local", value).apply() }

    /** Mesh store-and-forward node shared by the Bluetooth transport and the messenger. */
    val mesh: MeshNode by lazy { MeshNode({ messenger.interestTags() }, { messenger.handleFrame(it).consumed }) }

    private var bluetooth: BluetoothMeshTransport? = null
    val bluetoothRunning: Boolean get() = bluetooth?.isRunning == true

    /** Applies the saved mesh mode: relay role, message hand-off and the Bluetooth radio. Safe to call repeatedly. */
    @Synchronized
    fun applyMeshMode() {
        val mode = meshMode
        mesh.relaying = mode == MeshMode.RELAY
        if (mode != MeshMode.RELAY) mesh.clearRelayed()
        messenger.meshPublisher = if (mode == MeshMode.OFF) null else mesh::publish
        if (mode != MeshMode.OFF && BluetoothMeshTransport.supported(this)) {
            val transport = bluetooth ?: BluetoothMeshTransport(this, mesh).also { bluetooth = it }
            transport.start()
        } else {
            bluetooth?.stop()
        }
    }

    private val crashFile get() = File(filesDir, "last_crash.txt")

    /**
     * Returns and deletes the minimized crash record (time + error class),
     * if any. A legacy stack-trace file is discarded without being shown.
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
                // Phase 5B: last screen gone = app in background; the
                // auto-lock timeout counts from here.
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

    /** Opens the encrypted vault on first use. Throws if the vault cannot be decrypted. */
    val messenger: Messenger by lazy {
        val key = AndroidKeystoreMasterKey(this).load()
        Messenger(Vault(File(filesDir, "nexus.vault"), key), { if (publishLocalAddresses) localHosts() else emptyList() })
            .also { it.listener = fanOut }
    }

    private var relay: RelayServer? = null
    val relayRunning: Boolean get() = relay != null

    fun setRelayEnabled(enabled: Boolean, port: Int = 9000) {
        if (enabled && relay == null) relay = RelayServer(port, File(filesDir, "relay")).also { it.start() }
        if (!enabled) { relay?.stop(); relay = null }
    }

    /** Phase 5C: bytes stored for others by our relay (0 if never used). */
    fun relayStorageBytes(): Long = try {
        File(filesDir, "relay").listFiles()?.sumOf { it.length() } ?: 0L
    } catch (_: Exception) { 0L }

    /** Phase 5C: drops every blob our relay carries for others. */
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
