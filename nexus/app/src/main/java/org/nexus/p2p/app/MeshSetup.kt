package org.nexus.p2p.app

import android.Manifest
import android.app.Activity
import android.os.Build
import android.app.AlertDialog
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import org.nexus.p2p.NexusService
import org.nexus.p2p.mesh.MeshMode

/** Pide consentimiento i, si se da, lo configura todo automaticamente (permisos, Bluetooth, servicio en segundo plano, rol de relay). */
internal object MeshSetup {
    const val REQUEST = 42

    fun shouldAsk(a: Activity): Boolean = !a.nexus.meshAsked && BluetoothMeshTransport.supported(a)

    fun askConsent(a: Activity) {
        AlertDialog.Builder(a)
            .setTitle("Red NEXUS por Bluetooth")
            .setMessage(
                "Los móviles con NEXUS que estén cerca pueden pasarse mensajes por Bluetooth, incluso sin Internet ni cobertura.\n\n" +
                    "¿Quieres formar parte de la red? Si aceptas, tu móvil se configura solo como relé: guardará y reenviará " +
                    "mensajes cifrados de otras personas (no puede leerlos), hasta 16 MB y como máximo 24 horas cada uno. " +
                    "Gasta algo de batería y puedes cambiarlo cuando quieras en Ajustes."
            )
            .setPositiveButton("Sí, unirme como relé") { _, _ -> configure(a, MeshMode.RELAY) }
            .setNeutralButton("Solo mis mensajes") { _, _ -> configure(a, MeshMode.ENDPOINT) }
            .setNegativeButton("Ahora no") { _, _ -> configure(a, MeshMode.OFF) }
            .setCancelable(false)
            .show()
    }

    fun configure(a: Activity, mode: MeshMode) {
        a.nexus.meshMode = mode
        a.nexus.meshAsked = true
        if (mode == MeshMode.OFF) { a.nexus.applyMeshMode(); return }
        a.nexus.backgroundEnabled = true
        if (!BluetoothMeshTransport.hasPermissions(a)) {
            a.requestPermissions(BluetoothMeshTransport.requiredPermissions(), REQUEST)
        } else {
            finish(a)
        }
    }

    fun onPermissionsResult(a: Activity, requestCode: Int, grantResults: IntArray) {
        if (requestCode != REQUEST) return
        if (grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) finish(a)
        else a.toast("Sin permisos de Bluetooth la red no puede funcionar. Puedes concederlos en Ajustes del sistema.")
    }

    private fun finish(a: Activity) {
        a.nexus.applyMeshMode()
        NexusService.start(a) // reinicia el servicio para k declare el tipo foreground de Bluetooth
        val adapter = (a.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter
        if (adapter != null && (Build.VERSION.SDK_INT < Build.VERSION_CODES.S || a.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED) && !adapter.isEnabled) {
            try { a.startActivity(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)) } catch (_: Exception) { }
        }
    }

    fun describe(a: Activity): String = when (a.nexus.meshMode) {
        MeshMode.OFF -> "apagada"
        MeshMode.ENDPOINT -> "solo mis mensajes"
        MeshMode.RELAY -> "relé"
    } + if (a.nexus.meshMode != MeshMode.OFF && !a.nexus.bluetoothRunning) " (esperando Bluetooth o permisos)" else ""
}
