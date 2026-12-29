package com.umiray.client

import android.content.ContentResolver
import android.content.Intent
import android.content.res.AssetFileDescriptor
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.CancellationSignal
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

internal object UmirayQrImageDecoder {
    internal const val MAX_FILE_BYTES = 4 * 1024 * 1024
    private const val MAX_IMAGE_BYTES = 24 * 1024 * 1024
    private const val MAX_DECODED_SIDE = 2048
    private const val READ_TIMEOUT_MS = 10_000L
    private val worker = ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue(2))
    // Вызов внешнего провайдера может зависнуть даже после отмены. Он выполняется
    // отдельно от декодера, с ограниченным числом потоков и без очереди.
    private val reader = ThreadPoolExecutor(0, 2, 30L, TimeUnit.SECONDS, SynchronousQueue())
    private val closer = ThreadPoolExecutor(0, 2, 30L, TimeUnit.SECONDS, SynchronousQueue())
    private val canceller = ThreadPoolExecutor(0, 2, 30L, TimeUnit.SECONDS, SynchronousQueue())

    internal class ReadFailure(val code: String) : IOException(code)

    fun submit(onBusy: () -> Unit, work: () -> Unit) {
        try {
            worker.execute(work)
        } catch (_: RejectedExecutionException) {
            onBusy()
        }
    }

    fun imagePicker() = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = "image/*"
    }

    fun filePicker() = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = "*/*"
        putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("text/*", "application/json", "*/*"))
    }

    private fun readUri(resolver: ContentResolver, uri: Uri, limit: Int): ByteArray {
        if (uri.scheme != "content") throw ReadFailure("import_read_failed")
        val signal = CancellationSignal()
        val timedOut = AtomicBoolean()
        val descriptor = AtomicReference<AssetFileDescriptor>()
        return readWithTimeout(READ_TIMEOUT_MS, {
            timedOut.set(true)
            // Закрытие прерывает чтение из pipe. Отмена открытия может вызвать
            // провайдер, поэтому обе операции выполняются независимо от декодера.
            descriptor.getAndSet(null)?.let { asset ->
                scheduleCleanup(closer) {
                    try {
                        asset.close()
                    } catch (_: IOException) {
                    }
                }
            }
            scheduleCleanup(canceller) { signal.cancel() }
        }) {
            val asset = resolver.openAssetFileDescriptor(uri, "r", signal)
                ?: throw ReadFailure("import_read_failed")
            asset.use {
                descriptor.set(asset)
                try {
                    if (timedOut.get()) throw ReadFailure("import_read_failed")
                    asset.createInputStream().use { readLimited(it, limit) }
                } finally {
                    descriptor.compareAndSet(asset, null)
                }
            }
        }
    }

    private fun scheduleCleanup(executor: ThreadPoolExecutor, work: () -> Unit) {
        try {
            executor.execute(work)
        } catch (_: RejectedExecutionException) {
            // Все потоки очистки заняты. Если читатель вернётся, use сам закроет дескриптор.
        }
    }

    internal fun readWithTimeout(
        timeoutMs: Long,
        abort: () -> Unit,
        read: () -> ByteArray,
    ): ByteArray {
        val task = FutureTask(read)
        try {
            reader.execute(task)
            return task.get(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            task.cancel(true)
            abort()
            throw ReadFailure("import_read_failed")
        } catch (_: InterruptedException) {
            task.cancel(true)
            abort()
            Thread.currentThread().interrupt()
            throw ReadFailure("import_read_failed")
        } catch (e: ExecutionException) {
            when (val cause = e.cause) {
                is ReadFailure -> throw cause
                is Error -> throw cause
                else -> throw ReadFailure("import_read_failed")
            }
        } catch (_: RejectedExecutionException) {
            throw ReadFailure("import_read_failed")
        }
    }

    internal fun readLimited(input: InputStream, limit: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val count = input.read(buffer, 0, minOf(buffer.size, limit - out.size() + 1))
            if (count < 0) return out.toByteArray()
            if (count > limit - out.size()) throw ReadFailure("payload_too_large")
            out.write(buffer, 0, count)
        }
    }

    internal fun decodeText(bytes: ByteArray): String {
        val text = try {
            Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString().trimStart('\uFEFF').trim()
        } catch (_: CharacterCodingException) {
            throw ReadFailure("unsupported_format")
        }
        if (text.isEmpty() || text.any { it.isISOControl() && it !in "\r\n\t" }) {
            throw ReadFailure("unsupported_format")
        }
        return text
    }

    fun readText(resolver: ContentResolver, uri: Uri): String =
        decodeText(readUri(resolver, uri, MAX_FILE_BYTES))

    internal fun sampleSize(width: Int, height: Int): Int {
        if (width <= 0 || height <= 0) throw ReadFailure("qr_image_unreadable")
        var sample = 1
        val longest = maxOf(width, height)
        while (longest.toLong() > MAX_DECODED_SIDE.toLong() * sample) sample *= 2
        return sample
    }

    fun decodeQr(resolver: ContentResolver, uri: Uri): String {
        try {
            val bytes = readUri(resolver, uri, MAX_IMAGE_BYTES)
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
            val options = BitmapFactory.Options().apply {
                inSampleSize = sampleSize(bounds.outWidth, bounds.outHeight)
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            val bitmap = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)
                ?: throw ReadFailure("qr_image_unreadable")
            return try {
                val width = bitmap.width
                val height = bitmap.height
                if (width !in 1..MAX_DECODED_SIDE || height !in 1..MAX_DECODED_SIDE) {
                    throw ReadFailure("qr_image_unreadable")
                }
                val pixels = IntArray(width * height)
                bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
                decodePixels(width, height, pixels)
            } finally {
                bitmap.recycle()
            }
        } catch (_: IllegalArgumentException) {
            throw ReadFailure("qr_image_unreadable")
        } catch (_: OutOfMemoryError) {
            throw ReadFailure("qr_image_unreadable")
        }
    }

    internal fun decodePixels(width: Int, height: Int, pixels: IntArray): String {
        val source = RGBLuminanceSource(width, height, pixels)
        val reader = MultiFormatReader()
        val hints = mapOf(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            DecodeHintType.TRY_HARDER to true,
        )
        for (luminance in listOf(source, source.invert())) {
            try {
                val text = reader.decode(BinaryBitmap(HybridBinarizer(luminance)), hints).text
                return decodeText(text.toByteArray(Charsets.UTF_8))
            } catch (_: ReaderException) {
                reader.reset()
            }
        }
        throw ReadFailure("qr_not_found")
    }
}
