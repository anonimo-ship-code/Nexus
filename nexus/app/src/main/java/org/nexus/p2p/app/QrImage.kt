package org.nexus.p2p.app

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.WriterException
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

internal object QrImage {
    /** QR negro sobre blanco (quiet zone incluida), escalado por modulos enteros asta mas o menos [sizePx]. */
    fun render(text: String, sizePx: Int): Bitmap {
        val matrix = encode(text)
        val scale = maxOf(1, sizePx / matrix.width)
        val side = matrix.width * scale
        val pixels = IntArray(side * side)
        for (y in 0 until side) {
            val row = y / scale
            for (x in 0 until side) pixels[y * side + x] = if (matrix.get(x / scale, row)) Color.BLACK else Color.WHITE
        }
        return Bitmap.createBitmap(pixels, side, side, Bitmap.Config.ARGB_8888)
    }

    private fun encode(text: String): BitMatrix {
        fun with(level: ErrorCorrectionLevel) = QRCodeWriter().encode(
            text, BarcodeFormat.QR_CODE, 0, 0,
            mapOf(EncodeHintType.ERROR_CORRECTION to level, EncodeHintType.MARGIN to 2)
        )
        return try { with(ErrorCorrectionLevel.M) } catch (_: WriterException) { with(ErrorCorrectionLevel.L) }
    }
}
