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
 * Pegamento de desktop conpartido entre la CLI y la GUI (fase D1).
 *
 * El motor del protocolo es el mismo [Messenger] esacto k ejecuta la app de Android;
 * solo cambian de donde sale la master-key y la politica de local-address:
 *
 * - Android envuelbe una master key aleatoria con el Android Keystore. Desktop
 *   no tiene un almacen hardware-backed ekibalente en los tres OS, asi k la
 *   master key de 64 bytes se deriba de la contraseña del usuario con
 *   PBKDF2-HMAC-SHA512 (600,000 iteraciones, salt aleatorio de 32 bytes
 *   guardado en un archivo sidecar normal). Consecuencia, dicha sin rodeos:
 *   kien copie la carpeta de datos puede atacar la contraseña offline; una
 *   contraseña debil es un vault debil. Si se pierde, no ay recuperacion.
 * - La tarjeta de contacto no publica direcciones LAN si el usuario no lo
 *   actiba (mismo default k Android fase 5C); las direcciones relay sigen en ella.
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

        /** Carpeta de datos por defecto: ~/.nexus-desktop en Windows, macOS y Linux. */
        fun defaultDataDir(): File =
            File(System.getProperty("user.home"), ".nexus-desktop")

        fun exists(dataDir: File): Boolean = File(dataDir, VAULT_FILE).exists()

        /**
         * Abre (creandolo la primera bez k se usa) el vault cifrado en [dataDir].
         * Lanza [CryptoFailure] si la contraseña no abre un vault k ya
         * existe. [publishLocalAddresses] es como el opt-in de Android 5C.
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
