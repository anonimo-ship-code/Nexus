package org.nexus.p2p.app

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import org.nexus.p2p.mesh.MeshNode

/**
 * Transporte Bluetooth LE para la mesh. Descubrimiento: cada movil NEXUS anuncia un UUID de servicio mas el PSM de un
 * canal L2CAP inseguro (canal LE orientado a conexion, Android 10+). Los moviles k se ven entre ellos abren ese canal
 * i ejecutan [MeshNode.session] por encima. Sin emparejar, sin identidad a nivel de enlace: todo lo k viaja ya va
 * cifrado de extremo a extremo, i la direccion BLE rota sola.
 */
@SuppressLint("MissingPermission")
class BluetoothMeshTransport(context: Context, private val node: MeshNode) {
    private val context = context.applicationContext
    private val lock = Any()
    private var running = false
    private var server: BluetoothServerSocket? = null
    private var adapter: BluetoothAdapter? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var scanner: BluetoothLeScanner? = null
    private var stateReceiver: BroadcastReceiver? = null
    // Acotado: los peers cercanos no tienen k crear hilos sin limite (los slots ya limitan las sesiones a 2).
    private val pool = java.util.concurrent.ThreadPoolExecutor(
        4, 4, 0L, java.util.concurrent.TimeUnit.MILLISECONDS,
        java.util.concurrent.ArrayBlockingQueue(8),
        { r -> Thread(r, "nexus-bt").apply { isDaemon = true } }
    )
    private val watchdog = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "nexus-bt-watchdog").apply { isDaemon = true } }
    private val lastSync = ConcurrentHashMap<String, Long>()
    private val slots = Semaphore(2)
    private var psm = 0
    private var refresh: java.util.concurrent.ScheduledFuture<*>? = null

    val isRunning: Boolean get() = synchronized(lock) { running }

    fun start() = synchronized(lock) {
        registerStateReceiver()
        startRadio()
    }

    fun stop() = synchronized(lock) {
        stopRadio()
        stateReceiver?.let { try { context.unregisterReceiver(it) } catch (_: Exception) { } }
        stateReceiver = null
    }

    private fun startRadio() {
        // Guarda esplicita pal lint nuevo: supported() ya pide API 29, pero no sigue la llamada entre funciones.
        if (Build.VERSION.SDK_INT < 29) return
        if (running || !supported(context) || !hasPermissions(context)) return
        val adapter = (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter ?: return
        if (!adapter.isEnabled) return
        val srv = try { adapter.listenUsingInsecureL2capChannel() } catch (_: Exception) { return }
        this.adapter = adapter
        server = srv
        running = true
        pool.execute { acceptLoop(srv) }
        try { startAdvertising(adapter, srv.psm) } catch (_: Exception) { }
        try { startScanning(adapter) } catch (_: Exception) { }
        psm = srv.psm
        refresh = watchdog.scheduleWithFixedDelay({ refreshAdvertising() }, ADVERTISING_REFRESH_SECONDS, ADVERTISING_REFRESH_SECONDS, TimeUnit.SECONDS)
    }

    /** Algunos moviles dejan de anunciar en silencio despues de una conexion; reiniciarlo ace k sigamos siendo descubribles. */
    private fun refreshAdvertising() = synchronized(lock) {
        if (!running) return@synchronized
        val adapter = (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter ?: return@synchronized
        try { advertiser?.stopAdvertising(advertiseCallback) } catch (_: Exception) { }
        try { startAdvertising(adapter, psm) } catch (_: Exception) { }
    }

    private fun stopRadio() {
        running = false
        refresh?.cancel(false); refresh = null
        try { scanner?.stopScan(scanCallback) } catch (_: Exception) { }
        try { advertiser?.stopAdvertising(advertiseCallback) } catch (_: Exception) { }
        try { server?.close() } catch (_: Exception) { }
        scanner = null; advertiser = null; server = null
    }

    private fun startAdvertising(adapter: BluetoothAdapter, psm: Int) {
        val adv = adapter.bluetoothLeAdvertiser ?: return
        advertiser = adv
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .setTimeout(0)
            .build()
        val data = AdvertiseData.Builder().setIncludeDeviceName(false).addServiceUuid(ParcelUuid(SERVICE_UUID)).build()
        val response = AdvertiseData.Builder().setIncludeDeviceName(false)
            .addServiceData(ParcelUuid(SERVICE_UUID), byteArrayOf((psm shr 8).toByte(), psm.toByte()))
            .build()
        adv.startAdvertising(settings, data, response, advertiseCallback)
    }

    private fun startScanning(adapter: BluetoothAdapter) {
        val sc = adapter.bluetoothLeScanner ?: return
        scanner = sc
        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE_UUID)).build()
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_POWER).build()
        sc.startScan(listOf(filter), settings, scanCallback)
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartFailure(errorCode: Int) {
            if (errorCode != ADVERTISE_FAILED_ALREADY_STARTED) retryLater { adapter?.let { startAdvertising(it, psm) } }
        }
    }

    /** Las radios fallan a ratos (otras apps, reinicios de Bluetooth): se buelve a intentar en vez de quedarse sordo en silencio. */
    private fun retryLater(action: () -> Unit) {
        watchdog.schedule({ synchronized(lock) { if (running) try { action() } catch (_: Exception) { } } }, 15, TimeUnit.SECONDS)
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanFailed(errorCode: Int) {
            if (errorCode != SCAN_FAILED_ALREADY_STARTED) retryLater {
                try { scanner?.stopScan(this) } catch (_: Exception) { }
                adapter?.let { startScanning(it) }
            }
        }

        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val bytes = result.scanRecord?.getServiceData(ParcelUuid(SERVICE_UUID)) ?: return
            if (bytes.size < 2) return
            connect(result.device, ((bytes[0].toInt() and 0xff) shl 8) or (bytes[1].toInt() and 0xff))
        }
    }

    private fun connect(device: BluetoothDevice, psm: Int) {
        if (Build.VERSION.SDK_INT < 29) return
        val now = System.currentTimeMillis()
        val previous = lastSync[device.address]
        // Fase 5C: jitter por dispositivo para k los encuentros no reintenten con un periodo exacto.
        if (previous != null && now - previous < RESYNC_MILLIS + (device.address.hashCode() and 0x7fff) % 30_000L) return
        if (!slots.tryAcquire()) return
        lastSync[device.address] = now
        if (lastSync.size > 256) lastSync.entries.iterator().let { iter -> while (iter.hasNext()) { if (now - iter.next().value > 10 * 60_000L) iter.remove() } } // las direcciones rotan: k no crezca para siempre
        pool.execute {
            try {
                // La guarda de arriba se pierde al entrar en la lambda pal lint: se repite aki mismo.
                if (Build.VERSION.SDK_INT < 29) return@execute
                val socket = device.createInsecureL2capChannel(psm)
                socket.connect()
                runSession(socket)
            } catch (_: Exception) {
            } finally {
                slots.release()
            }
        }
    }

    private fun acceptLoop(srv: BluetoothServerSocket) {
        while (true) {
            val socket = try { srv.accept() } catch (_: IOException) { break }
            if (!slots.tryAcquire()) { try { socket.close() } catch (_: Exception) { }; continue }
            try { lastSync[socket.remoteDevice.address] = System.currentTimeMillis() } catch (_: Exception) { } // no sincronizar de buelta enseguida
            pool.execute {
                try { runSession(socket) } finally { slots.release() }
            }
        }
    }

    private fun runSession(socket: BluetoothSocket) {
        val timer = watchdog.schedule({ try { socket.close() } catch (_: Exception) { } }, SESSION_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        try {
            socket.use {
                node.session(
                    DataInputStream(BufferedInputStream(socket.inputStream)),
                    DataOutputStream(BufferedOutputStream(socket.outputStream))
                )
            }
        } catch (_: Exception) {
        } finally {
            timer.cancel(false)
        }
    }

    private fun registerStateReceiver() {
        if (stateReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                when (intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, -1)) {
                    BluetoothAdapter.STATE_ON -> synchronized(lock) { startRadio() }
                    BluetoothAdapter.STATE_OFF -> synchronized(lock) { stopRadio() }
                }
            }
        }
        val filter = IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED)
        if (Build.VERSION.SDK_INT >= 33) context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        else context.registerReceiver(receiver, filter)
        stateReceiver = receiver
    }

    companion object {
        val SERVICE_UUID: UUID = UUID.fromString("6e657875-7300-4e58-8000-4d4553480001")
        private const val RESYNC_MILLIS = 45_000L
        private const val SESSION_TIMEOUT_SECONDS = 30L
        private const val ADVERTISING_REFRESH_SECONDS = 120L

        /** Los canales L2CAP LE necesitan Android 10 i una radio BLE. */
        fun supported(context: Context): Boolean =
            Build.VERSION.SDK_INT >= 29 && context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)

        fun requiredPermissions(): Array<String> =
            if (Build.VERSION.SDK_INT >= 31) {
                arrayOf("android.permission.BLUETOOTH_SCAN", "android.permission.BLUETOOTH_ADVERTISE", "android.permission.BLUETOOTH_CONNECT")
            } else {
                arrayOf("android.permission.ACCESS_FINE_LOCATION")
            }

        fun hasPermissions(context: Context): Boolean =
            requiredPermissions().all { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }
    }
}
