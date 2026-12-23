package org.nexus.p2p

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertTrue
import org.junit.Test

/** Bijila el manifest: si falta un permiso o ay una pantalla sin declarar, si no solo se be en el movil. */
class ManifestTest {
    private val manifest: org.w3c.dom.Document by lazy {
        val file = listOf("src/main/AndroidManifest.xml", "app/src/main/AndroidManifest.xml").map(::File).first { it.exists() }
        DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }.newDocumentBuilder().parse(file)
    }
    private val android = "http://schemas.android.com/apk/res/android"

    private fun names(tag: String): Set<String> =
        (0 until manifest.getElementsByTagName(tag).length).map {
            (manifest.getElementsByTagName(tag).item(it) as org.w3c.dom.Element).getAttributeNS(android, "name")
        }.toSet()

    @Test
    fun declaresEveryPermissionTheCodeNeeds() {
        val permissions = names("uses-permission").map { it.removePrefix("android.permission.") }
        for (needed in listOf(
            "INTERNET", "ACCESS_NETWORK_STATE", "FOREGROUND_SERVICE", "FOREGROUND_SERVICE_SPECIAL_USE",
            "FOREGROUND_SERVICE_CONNECTED_DEVICE", "POST_NOTIFICATIONS", "RECEIVE_BOOT_COMPLETED",
            "BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE", "BLUETOOTH_CONNECT", "CAMERA"
        )) assertTrue("Missing permission $needed", needed in permissions)
    }

    @Test
    fun declaresEveryActivityServiceAndReceiver() {
        val activities = names("activity")
        for (c in listOf(".MainActivity", ".app.ChatActivity", ".app.SettingsActivity"))
            assertTrue("Activity $c not declared (startActivity would crash)", c in activities)
        assertTrue(".NexusService" in names("service"))
        assertTrue(".BootReceiver" in names("receiver"))
    }

    @Test
    fun everyActivityClassInTheSourceTreeIsDeclared() {
        val root = listOf("src/main/java", "app/src/main/java").map(::File).first { it.exists() }
        val declared = names("activity").map { it.substringAfterLast('.') }.toSet()
        val classes = root.walkTopDown().filter { it.extension == "kt" }
            .flatMap { f -> Regex("class (\\w+)\\s*:\\s*Activity\\b").findAll(f.readText()).map { it.groupValues[1] } }.toSet()
        assertTrue("No Activity classes found", classes.isNotEmpty())
        assertTrue("Undeclared activities: ${classes - declared}", declared.containsAll(classes))
    }

    /** Fase 6: ningun permiso nuevo se cuela sin rebisarlo a proposito. */
    @Test
    fun permissionsStayWithinAllowlist() {
        val allowed = setOf(
            "INTERNET", "ACCESS_NETWORK_STATE", "FOREGROUND_SERVICE", "FOREGROUND_SERVICE_SPECIAL_USE",
            "FOREGROUND_SERVICE_CONNECTED_DEVICE", "POST_NOTIFICATIONS", "RECEIVE_BOOT_COMPLETED",
            "BLUETOOTH", "BLUETOOTH_ADMIN", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
            "BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE", "BLUETOOTH_CONNECT",
            "CAMERA" // escaner QR de ZXing, declarado a proposito desde la 6B
        )
        val permissions = names("uses-permission").map { it.removePrefix("android.permission.") }.toSet()
        assertTrue("Permissions outside allowlist: ${permissions - allowed}", allowed.containsAll(permissions))
    }

    /** La camara es solo pal QR: sin ella la app se tiene k poder instalar igual. */
    @Test
    fun cameraFeatureStaysOptional() {
        val nodes = manifest.getElementsByTagName("uses-feature")
        val features = (0 until nodes.length).associate {
            val el = nodes.item(it) as org.w3c.dom.Element
            el.getAttributeNS(android, "name") to el.getAttributeNS(android, "required")
        }
        for (feature in listOf("android.hardware.camera", "android.hardware.camera.autofocus"))
            assertTrue("$feature must be declared required=false, was ${features[feature]}",
                features[feature] == "false")
    }

    /** Fase 6: solo el launcher y el boot receiver estan exportados. */
    @Test
    fun onlyLauncherAndBootReceiverAreExported() {
        val exported = mutableSetOf<String>()
        for (tag in listOf("activity", "service", "receiver", "provider")) {
            val nodes = manifest.getElementsByTagName(tag)
            for (i in 0 until nodes.length) {
                val el = nodes.item(i) as org.w3c.dom.Element
                val name = el.getAttributeNS(android, "name")
                assertTrue("Component $name must declare android:exported explicitly",
                    el.hasAttributeNS(android, "exported"))
                if (el.getAttributeNS(android, "exported") == "true") exported += name
            }
        }
        assertTrue("Exported components changed: $exported",
            exported == setOf(".MainActivity", ".BootReceiver"))
    }
}
