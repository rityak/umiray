package com.umiray.client

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import java.io.ByteArrayInputStream
import java.util.concurrent.CountDownLatch
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class UmirayQrImageDecoderTest {
    @Test(timeout = 3000)
    fun timesOutWhenReaderIgnoresInterrupts() {
        val release = CountDownLatch(1)
        var aborted = false
        try {
            val failure = assertThrows(UmirayQrImageDecoder.ReadFailure::class.java) {
                UmirayQrImageDecoder.readWithTimeout(100, { aborted = true }) {
                    while (release.count > 0) {
                        try {
                            release.await()
                        } catch (_: InterruptedException) {
                        }
                    }
                    byteArrayOf()
                }
            }
            assertEquals("import_read_failed", failure.code)
            assertTrue(aborted)
            assertEquals(1, UmirayQrImageDecoder.readWithTimeout(1000, {}) { byteArrayOf(42) }.size)
        } finally {
            release.countDown()
        }
    }

    @Test
    fun samplesLargePhotosAndPanoramasByTheLongestSide() {
        assertEquals(1, UmirayQrImageDecoder.sampleSize(800, 600))
        assertEquals(4, UmirayQrImageDecoder.sampleSize(8000, 6000))
        assertEquals(8, UmirayQrImageDecoder.sampleSize(10000, 50))
        assertThrows(UmirayQrImageDecoder.ReadFailure::class.java) {
            UmirayQrImageDecoder.sampleSize(-1, -1)
        }
    }

    @Test
    fun readsExactlyTheByteLimitAndRejectsAnExtraByte() {
        val limit = UmirayQrImageDecoder.MAX_FILE_BYTES
        assertEquals(limit, UmirayQrImageDecoder.readLimited(ByteArrayInputStream(ByteArray(limit)), limit).size)
        val failure = assertThrows(UmirayQrImageDecoder.ReadFailure::class.java) {
            UmirayQrImageDecoder.readLimited(ByteArrayInputStream(ByteArray(limit + 1)), limit)
        }
        assertEquals("payload_too_large", failure.code)
    }

    @Test
    fun acceptsUtf8WithBomAndRejectsBinaryOrMalformedUtf8() {
        assertEquals("{\"outbounds\": []}", UmirayQrImageDecoder.decodeText(
            "\uFEFF{\"outbounds\": []}\n".toByteArray(Charsets.UTF_8)
        ))
        for (bytes in listOf(byteArrayOf(0xC3.toByte(), 0x28), byteArrayOf(0, 1))) {
            val failure = assertThrows(UmirayQrImageDecoder.ReadFailure::class.java) {
                UmirayQrImageDecoder.decodeText(bytes)
            }
            assertEquals("unsupported_format", failure.code)
        }
    }

    @Test
    fun decodesQrPixelsInBothPolaritiesAndRejectsBlankImages() {
        val text = "https://vpn.example/subscription"
        val side = 256
        val code = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, side, side)
        for (invert in listOf(false, true)) {
            val pixels = IntArray(side * side) { i ->
                if (code[i % side, i / side] != invert) 0xff000000.toInt() else 0xffffffff.toInt()
            }
            assertEquals(text, UmirayQrImageDecoder.decodePixels(side, side, pixels))
        }
        val failure = assertThrows(UmirayQrImageDecoder.ReadFailure::class.java) {
            UmirayQrImageDecoder.decodePixels(side, side, IntArray(side * side))
        }
        assertEquals("qr_not_found", failure.code)
    }
}
