package org.nexus.p2p.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Clave maestra aleatoria de 64 bytes guardada envuelta por una clave AES no exportable del Android Keystore. */
class AndroidKeystoreMasterKey(context: Context) : MasterKeySource {
    private val file = File(context.filesDir, "master.key")

    override fun load(): ByteArray {
        val key = keystoreKey()
        if (file.exists()) {
            val raw = file.readBytes()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, raw.copyOfRange(0, 12)))
            return cipher.doFinal(raw.copyOfRange(12, raw.size))
        }
        val master = ByteArray(64).also(SecureRandom()::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        // Escritura atomica i durable: un master.key roto a medias dejaria el vault huerfano.
        val temp = File(file.parentFile, file.name + ".tmp")
        FileOutputStream(temp).use { out ->
            out.write(cipher.iv + cipher.doFinal(master)); out.flush(); out.fd.sync()
        }
        if (!temp.renameTo(file)) { temp.delete(); throw IllegalStateException("Could not write master key.") }
        return master
    }

    private fun keystoreKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    private companion object { const val ALIAS = "nexus_master_wrap" }
}
