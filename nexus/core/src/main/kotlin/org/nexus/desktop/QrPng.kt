package org.nexus.desktop

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.MultiFormatReader
import com.google.zxing.WriterException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.awt.image.BufferedImage
import java.io.File
import javax.imageio.ImageIO

/**
 * QR en imagen para escritorio (fase D5b): enseñar la solicitud de
 * vinculacion i la tarjeta como QR de verdad, guardarlos en PNG i leer un
 * QR desde un archivo de imagen. Solo ZXing core, sin camara: emparejar se
 * sigue aciendo escaneando con el movil, k es kien confirma.
 *
 * Ojo con el tamaño: las solicitudes i tarjetas llevan bundles
 * post-cuanticos i pueden no caber en un QR. Cuando no caben, [render]
 * lanza [IllegalArgumentException] con un mensaje claro i la GUI/CLI caen
 * al texto de siempre, k nunca se pierde.
 */
object QrPng {

    /** Lado por defecto del PNG, en pixeles. */
    const val DEFAULT_SIZE = 720

    /** Dibuja [text] como QR en una imagen cuadrada de [size] pixeles. */
    fun render(text: String, size: Int = DEFAULT_SIZE): BufferedImage {
        require(text.isNotEmpty()) { "No hay texto que meter en el QR." }
        require(size >= 128) { "El QR tiene que medir al menos 128 píxeles." }
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 2,
            EncodeHintType.CHARACTER_SET to "UTF-8"
        )
        val matrix = try {
            QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, hints)
        } catch (e: WriterException) {
            throw IllegalArgumentException(
                "El texto no cabe en un código QR (${text.length} caracteres); usa el texto en su lugar.", e
            )
        }
        val image = BufferedImage(size, size, BufferedImage.TYPE_INT_RGB)
        for (y in 0 until size) {
            for (x in 0 until size) {
                image.setRGB(x, y, if (matrix[x, y]) 0x000000 else 0xFFFFFF)
            }
        }
        return image
    }

    /** Guarda [text] como QR PNG en [file], creando las carpetas k falten. */
    fun writePng(text: String, file: File, size: Int = DEFAULT_SIZE): File {
        file.parentFile?.mkdirs()
        val ok = ImageIO.write(render(text, size), "png", file)
        require(ok) { "No se pudo escribir el PNG en $file." }
        return file
    }

    /**
     * Lee el texto de un QR guardado en una imagen (PNG/JPG). Devuelve null
     * si la imagen no se puede abrir o no lleva un QR legible: el llamante
     * decide el mensaje, aki no se inventa nada.
     */
    fun readText(file: File): String? {
        val image = try {
            ImageIO.read(file)
        } catch (_: Exception) {
            null
        } ?: return null
        return readText(image)
    }

    /** Igual k [readText] pero desde una imagen ya cargada. */
    fun readText(image: BufferedImage): String? {
        val bitmap = BinaryBitmap(HybridBinarizer(ImageLuminanceSource(image)))
        val hints = mapOf(
            DecodeHintType.TRY_HARDER to true,
            DecodeHintType.CHARACTER_SET to "UTF-8"
        )
        return try {
            MultiFormatReader().decode(bitmap, hints).text
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Luminancia sacada de un BufferedImage sin el artefacto javase de
     * ZXing: gris simple por pixel, k para un QR en blanco i negro sobra.
     */
    private class ImageLuminanceSource(private val image: BufferedImage) :
        LuminanceSource(image.width, image.height) {

        override fun getRow(y: Int, row: ByteArray?): ByteArray {
            val out = if (row != null && row.size >= width) row else ByteArray(width)
            for (x in 0 until width) out[x] = gray(image.getRGB(x, y))
            return out
        }

        override fun getMatrix(): ByteArray {
            val out = ByteArray(width * height)
            for (y in 0 until height) {
                for (x in 0 until width) out[y * width + x] = gray(image.getRGB(x, y))
            }
            return out
        }

        private fun gray(rgb: Int): Byte {
            val r = (rgb shr 16) and 0xFF
            val g = (rgb shr 8) and 0xFF
            val b = rgb and 0xFF
            // Pesos de luminancia de toda la vida, en enteros.
            return ((r * 299 + g * 587 + b * 114) / 1000).toByte()
        }
    }
}
