package org.nexus.p2p

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertTrue
import org.junit.Test

/** Guards the manifest: a missing permission or undeclared screen only shows up on the phone otherwise. */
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
            "BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE", "BLUETOOTH_CONNECT"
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
}
