package org.nexus.desktop

import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.messaging.MessengerListener
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.storage.Vault

/**
 * Desktop glue shared by the CLI and the GUI (phase D1).
 *
 * The protocol engine is the exact same [Messenger] the Android app runs;
 * only the master-key source and the local-address policy differ:
 *
 * - Android wraps a random master key with the Android Keystore. Desktop has
 *   no equivalent hardware-backed store on all three OSes, so the 64-byte
 *   master key is derived from the user's password with PBKDF2-HMAC-SHA512
 *   (600,000 iterations, random 32-byte salt kept in a plain sidecar file).
 *   Consequence, stated plainly: whoever copies the data folder can attack
 *   the password offline; a weak password means a weak vault. There is no
 *   recovery if the password is lost.
 * - The contact card does not publish LAN addresses unless the user opts in
 *   (same default as Android phase 5C); relay addresses still travel in it.
 */
class DesktopEngine private constructor(
    val dataDir: File,
    val messenger: Messenger
) {
    fun start() = messenger.start()
    fun stop() = messenger.stop()

    companion object {
        const val VAULT_FILE = "nexus.vault"
        const val SALT_FILE = "vault.salt"
        const val ITERATIONS = 600_000
        private const val MASTER_KEY_BYTES = 64

        /** Default data folder: ~/.nexus-desktop on Windows, macOS and Linux. */
        fun defaultDataDir(): File =
            File(System.getProperty("user.home"), ".nexus-desktop")

        fun exists(dataDir: File): Boolean = File(dataDir, VAULT_FILE).exists()

        /**
         * Opens (creating on first use) the encrypted vault in [dataDir].
         * Throws [CryptoFailure] if the password does not open an existing
         * vault. [publishLocalAddresses] mirrors the Android 5C opt-in.
         */
        fun open(
            dataDir: File,
            password: CharArray,
            publishLocalAddresses: Boolean = false,
            listener: MessengerListener? = null
        ): DesktopEngine {
            require(password.isNotEmpty()) { "Password must not be empty." }
            dataDir.mkdirs()
            val saltFile = File(dataDir, SALT_FILE)
            val salt = if (saltFile.exists()) {
                val raw = saltFile.readText().trim().split(":")
                require(raw.size == 2) { "Corrupt $SALT_FILE." }
                val iterations = raw[0].toInt()
                require(iterations >= 100_000) { "Refusing weak KDF parameters." }
                iterations to raw[1].chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            } else {
                val fresh = ByteArray(32).also(SecureRandom()::nextBytes)
                saltFile.writeText("$ITERATIONS:" + fresh.joinToString("") { "%02x".format(it) })
                ITERATIONS to fresh
            }
            val masterKey = deriveMasterKey(password, salt.second, salt.first)
            try {
                val vault = Vault(File(dataDir, VAULT_FILE), masterKey)
                val hosts: () -> List<String> =
                    if (publishLocalAddresses) ::localHosts else ({ emptyList() })
                val messenger = Messenger(vault, hosts)
                if (listener != null) messenger.listener = listener
                return DesktopEngine(dataDir, messenger)
            } finally {
                masterKey.fill(0)
            }
        }

        internal fun deriveMasterKey(password: CharArray, salt: ByteArray, iterations: Int): ByteArray {
            val spec = PBEKeySpec(password, salt, iterations, MASTER_KEY_BYTES * 8)
            try {
                return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
                    .generateSecret(spec).encoded
            } finally {
                spec.clearPassword()
            }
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
}
