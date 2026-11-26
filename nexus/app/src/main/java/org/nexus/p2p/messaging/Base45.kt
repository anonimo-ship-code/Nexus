package org.nexus.p2p.messaging

/**
 * Base45 (RFC 9285). Its alphabet is exactly the QR "alphanumeric" mode, which holds ~45% more data
 * than byte mode, so a full contact card (ML-KEM-1024 key included) still fits in one QR code.
 */
object Base45 {
    private const val ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

    fun encode(data: ByteArray): String {
        val out = StringBuilder()
        var i = 0
        while (i + 1 < data.size) {
            val n = (data[i].toInt() and 0xff) * 256 + (data[i + 1].toInt() and 0xff)
            out.append(ALPHABET[n % 45]).append(ALPHABET[(n / 45) % 45]).append(ALPHABET[n / 2025])
            i += 2
        }
        if (i < data.size) {
            val n = data[i].toInt() and 0xff
            out.append(ALPHABET[n % 45]).append(ALPHABET[n / 45])
        }
        return out.toString()
    }

    fun decode(text: String): ByteArray {
        require(text.length % 3 != 1) { "Invalid Base45 length." }
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        fun v(c: Char) = ALPHABET.indexOf(c).also { require(it >= 0) { "Invalid Base45 character." } }
        while (i + 2 < text.length) {
            val n = v(text[i]) + v(text[i + 1]) * 45 + v(text[i + 2]) * 2025
            require(n <= 0xFFFF) { "Invalid Base45 value." }
            out.write(n shr 8); out.write(n and 0xff)
            i += 3
        }
        if (i < text.length) {
            val n = v(text[i]) + v(text[i + 1]) * 45
            require(n <= 0xFF) { "Invalid Base45 value." }
            out.write(n)
        }
        return out.toByteArray()
    }
}
