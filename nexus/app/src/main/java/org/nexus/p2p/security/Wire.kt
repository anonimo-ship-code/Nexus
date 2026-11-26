package org.nexus.p2p.security

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

/** Unambiguous encoding for signed/hashed/stored structures: every field is length-prefixed (4 bytes, big endian). */
object Wire {
    fun concat(vararg fields: ByteArray): ByteArray = concat(fields.asList())

    fun concat(fields: List<ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        for (field in fields) {
            out.write(ByteBuffer.allocate(4).putInt(field.size).array())
            out.write(field)
        }
        return out.toByteArray()
    }

    fun split(data: ByteArray): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        var pos = 0
        while (pos < data.size) {
            if (data.size - pos < 4) throw CryptoFailure("Malformed structure.")
            val length = ByteBuffer.wrap(data, pos, 4).int
            pos += 4
            if (length < 0 || length > data.size - pos) throw CryptoFailure("Malformed structure.")
            out += data.copyOfRange(pos, pos + length)
            pos += length
        }
        return out
    }

    fun longBytes(value: Long): ByteArray = ByteBuffer.allocate(8).putLong(value).array()
    fun intBytes(value: Int): ByteArray = ByteBuffer.allocate(4).putInt(value).array()
    fun toLong(bytes: ByteArray): Long = ByteBuffer.wrap(bytes).long
    fun toInt(bytes: ByteArray): Int = ByteBuffer.wrap(bytes).int
    fun ascii(text: String): ByteArray = text.toByteArray(Charsets.US_ASCII)
    fun utf8(text: String): ByteArray = text.toByteArray(Charsets.UTF_8)
    fun string(bytes: ByteArray): String = String(bytes, Charsets.UTF_8)

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
    fun unhex(text: String): ByteArray {
        require(text.length % 2 == 0) { "Invalid hex." }
        return ByteArray(text.length / 2) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
}
