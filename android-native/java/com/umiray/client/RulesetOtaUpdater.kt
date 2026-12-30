package com.umiray.client

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FilterInputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.nio.ByteBuffer
import java.util.Base64
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.GZIPInputStream
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Учётные данные и срок жизни авторизованного loopback-входа Xray. */
internal class RulesetVerifyIn(
    val port: Int,
    val user: String,
    val password: String,
    val revoked: DnsCancelToken = DnsCancelToken(),
    private val isCurrent: () -> Boolean = { true },
) {
    fun isActive(): Boolean = port in 1..65535 && !revoked.isCancelled() && isCurrent()
}

internal fun interface RulesetOtaTransport {
    /** Один HTTPS-запрос через указанный verify-in. Редиректы обрабатывает загрузчик. */
    fun get(uri: URI, request: RulesetOtaRequest, maxBytes: Int): RulesetOtaResponse
}

internal class RulesetOtaRequest(
    val verifyIn: RulesetVerifyIn,
    private val isStillUnmeteredWifi: () -> Boolean,
    private val nanoTime: () -> Long,
) {
    private val deadline = nanoTime() + TimeUnit.MINUTES.toNanos(3)

    fun remainingNanos(): Long {
        val remaining = deadline - nanoTime()
        if (remaining <= 0) throw OtaFailure("deadline_exceeded")
        return remaining
    }

    fun ensureActive() {
        remainingNanos()
        if (!verifyIn.isActive()) throw OtaFailure("vpn_required")
        if (!isStillUnmeteredWifi()) throw OtaFailure("wifi_required")
    }
}

internal data class RulesetOtaResponse(
    val status: Int,
    val body: ByteArray = byteArrayOf(),
    val location: String? = null,
)

internal data class RulesetOtaAttempt(
    val atMs: Long,
    val status: String,
)

internal interface RulesetOtaHistory {
    fun read(): RulesetOtaAttempt?
    fun write(attempt: RulesetOtaAttempt)
}

internal class RulesetOtaUpdater(
    private val rulesetsDir: File,
    private val history: RulesetOtaHistory,
    private val transport: RulesetOtaTransport = VerifyInHttpsTransport,
    private val intervalMs: Long = DEFAULT_INTERVAL_MS,
    private val nowMs: () -> Long = System::currentTimeMillis,
    private val allowedHosts: Set<String> = DEFAULT_ALLOWED_HOSTS,
    private val nanoTime: () -> Long = System::nanoTime,
) {
    companion object {
        const val DEFAULT_BASE_URL = "https://github.com/rityak/umiray/releases/download/rulesets-v4"
        const val MAX_COMPRESSED_BYTES = 16 * 1024 * 1024
        const val DEFAULT_INTERVAL_MS = 72 * 60 * 60 * 1000L
        val DEFAULT_ALLOWED_HOSTS = setOf(
            "github.com", "objects.githubusercontent.com",
            "release-assets.githubusercontent.com", "github-releases.githubusercontent.com",
        )
        private val retryWithoutInterval = setOf(
            "invalid_manifest", "invalid_asset", "signature_missing", "signature_untrusted", "signature_invalid",
            "wifi_required",
        )
        private val assetName = Regex("[A-Za-z0-9._-]{1,255}")
        private val sha256 = Regex("[a-f0-9]{64}")
    }

    private val inProgress = AtomicBoolean()

    data class Status(
        val serial: Long?,
        val lastCheckAtMs: Long?,
        val lastStatus: String?,
        val hasTrustedKeys: Boolean,
        val inProgress: Boolean,
    )

    data class Result(val status: String, val error: String? = null)

    fun status(): Status {
        val last = history.read()
        return Status(
            serial = RulesetStore.otaLocalGeneration(rulesetsDir)?.serial,
            lastCheckAtMs = last?.atMs,
            lastStatus = last?.status,
            hasTrustedKeys = RulesetStore.trustedOtaKeys().isNotEmpty(),
            inProgress = inProgress.get(),
        )
    }

    fun check(
        force: Boolean,
        isWifiUnmetered: Boolean,
        verifyIn: RulesetVerifyIn?,
        isStillUnmeteredWifi: () -> Boolean = { isWifiUnmetered },
    ): Result {
        if (verifyIn == null || !verifyIn.isActive()) return Result("vpn_required")
        if (!force && !isWifiUnmetered) return Result("wifi_required")
        if (!inProgress.compareAndSet(false, true)) return Result("in_progress")
        try {
            val now = nowMs()
            val last = history.read()
            if (!force && last != null && last.status !in retryWithoutInterval &&
                now - last.atMs in 0 until intervalMs
            ) {
                return Result("throttled")
            }
            val request = RulesetOtaRequest(verifyIn, { force || isStillUnmeteredWifi() }, nanoTime)
            history.write(RulesetOtaAttempt(now, "checking"))
            val result = try {
                update(request)
            } catch (e: OtaFailure) {
                Result(e.status, e.detail)
            } catch (_: IOException) {
                Result(if (verifyIn.isActive()) "download_failed" else "vpn_required")
            }
            history.write(RulesetOtaAttempt(now, result.status))
            return result
        } finally {
            inProgress.set(false)
        }
    }

    private fun update(request: RulesetOtaRequest): Result {
        val bytes = download(RulesetStore.MANIFEST_NAME, request, RulesetStore.MAX_MANIFEST_BYTES)
        val manifest = try {
            Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
        } catch (_: IOException) {
            throw OtaFailure("invalid_manifest")
        }
        val root = runCatching { StrictJson.parse(manifest) as? Map<*, *> }.getOrNull()
            ?: throw OtaFailure("invalid_manifest")
        val keys = RulesetStore.trustedOtaKeys()
        val verification = RulesetStore.verifySignedOtaManifest(manifest, keys)
        if (!verification.valid) {
            val status = when {
                verification.serial == null -> "invalid_manifest"
                root["signature_b64"] == null || root["signature_alg"] == "unsigned" -> "signature_missing"
                verification.error in setOf("untrusted_key_id", "invalid_key_material") -> "signature_untrusted"
                else -> "signature_invalid"
            }
            return Result(status, verification.error)
        }
        val serial = verification.serial ?: throw OtaFailure("invalid_manifest")

        // Для формата v4 RulesetStore уже проверил состав и хеши files, а подпись покрывает и gz_files.
        val hashes = root["files"] as Map<*, *>
        val compressed = root["gz_files"] as? Map<*, *> ?: throw OtaFailure("invalid_manifest")
        val assets = RulesetStore.GEO_DATA_FILES.associateWith { name ->
            val entry = compressed[name] as? Map<*, *> ?: throw OtaFailure("invalid_manifest")
            val asset = entry["asset"] as? String ?: throw OtaFailure("invalid_asset", name)
            if (!assetName.matches(asset) || asset == "." || ".." in asset) {
                throw OtaFailure("invalid_asset", name)
            }
            val gzipHash = entry["sha256"]
            if (gzipHash != null && (gzipHash !is String || !sha256.matches(gzipHash))) {
                throw OtaFailure("invalid_manifest", name)
            }
            OtaAsset(asset, gzipHash as String?)
        }

        request.ensureActive()
        val local = RulesetStore.otaLocalGeneration(rulesetsDir, restoreBackup = true)
        request.ensureActive()
        if (local != null && serial <= local.serial) {
            return if (local.activeValid) Result("up_to_date") else Result("install_failed", "backup_restore_failed")
        }

        val incoming = RulesetStore.GEO_DATA_FILES.associateWith { name ->
            request.ensureActive()
            val hash = hashes[name] as String
            val data = if (local?.activeHashes?.get(name) == hash) {
                synchronized(RulesetStore) {
                    RulesetStore.readBoundedFile(File(rulesetsDir, name), RulesetStore.MAX_GEODATA_BYTES)
                } ?: throw OtaFailure("local_ruleset_changed", name)
            } else {
                val asset = assets.getValue(name)
                val gzip = download(asset.name, request, MAX_COMPRESSED_BYTES)
                if (asset.sha256 != null && asset.sha256 != RulesetStore.sha256Hex(gzip)) {
                    throw OtaFailure("hash_mismatch", name)
                }
                try {
                    GZIPInputStream(gzip.inputStream()).use {
                        RulesetStore.readBoundedStream(it, RulesetStore.MAX_GEODATA_BYTES)
                            ?: throw OtaFailure("size_limit", name)
                    }
                } catch (e: OtaFailure) {
                    throw e
                } catch (_: IOException) {
                    throw OtaFailure("invalid_gzip", name)
                }
            }
            if (RulesetStore.sha256Hex(data) != hash) throw OtaFailure("hash_mismatch", name)
            data
        }
        request.ensureActive()
        val report = try {
            RulesetStore.applySignedOtaRulesets(incoming, manifest, rulesetsDir)
        } catch (_: IOException) {
            return Result("install_failed")
        } catch (_: IllegalStateException) {
            return Result("install_failed")
        }
        return when {
            report.usable && "downgrade_rejected" in report.errors -> Result("up_to_date")
            report.usable && report.errors.isEmpty() -> Result("updated")
            else -> Result("install_failed", report.errors.firstOrNull())
        }
    }

    private data class OtaAsset(val name: String, val sha256: String?)

    private fun download(name: String, request: RulesetOtaRequest, maxBytes: Int): ByteArray {
        var uri = URI.create("$DEFAULT_BASE_URL/$name").takeIf(::isAllowedUri)
            ?: throw OtaFailure("invalid_base_url")
        repeat(6) {
            request.ensureActive()
            val response = try {
                transport.get(uri, request, maxBytes)
            } catch (e: IOException) {
                request.ensureActive()
                throw e
            }
            request.ensureActive()
            when (response.status) {
                200 -> {
                    if (response.body.size > maxBytes) throw OtaFailure("size_limit", name)
                    return response.body
                }
                301, 302, 303, 307, 308 -> {
                    uri = runCatching { uri.resolve(response.location ?: error("Missing Location")) }
                        .getOrNull()?.takeIf(::isAllowedUri) ?: throw OtaFailure("invalid_redirect")
                }
                else -> throw OtaFailure("http_error", response.status.toString())
            }
        }
        throw OtaFailure("redirect_limit")
    }

    private fun isAllowedUri(uri: URI): Boolean {
        if (!isOtaHttpsUri(uri)) return false
        val host = uri.host.lowercase()
        val tld = host.substringAfterLast('.', "")
        return tld.firstOrNull() in 'a'..'z' && tld != "localhost" && host in allowedHosts
    }
}

private class OtaFailure(val status: String, val detail: String? = null) : IOException(status)

private fun isOtaHttpsUri(uri: URI): Boolean =
    uri.scheme.equals("https", ignoreCase = true) && uri.host != null &&
        uri.rawFragment == null &&
        (uri.rawAuthority.equals(uri.host, ignoreCase = true) ||
            uri.rawAuthority.equals("${uri.host}:443", ignoreCase = true))

/** CONNECT самостоятельно передаёт сессионную авторизацию на loopback и сохраняет Location ответов GitHub. */
internal object VerifyInHttpsTransport : RulesetOtaTransport {
    private const val HEADER_LIMIT = 64 * 1024
    private val statusLine = Regex("HTTP/1\\.[01] ([0-9]{3}) [\\t -~\\x80-\\xff]*")
    private val deadlines = ScheduledThreadPoolExecutor(1) { task ->
        Thread(task, "umiray-rulesets-ota-deadline").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }

    override fun get(uri: URI, request: RulesetOtaRequest, maxBytes: Int): RulesetOtaResponse {
        if (!isOtaHttpsUri(uri)) throw OtaFailure("invalid_redirect")
        val url = URI.create(uri.toASCIIString())
        val port = 443
        val authority = "${url.host}:$port"
        val verifyIn = request.verifyIn
        Socket(Proxy.NO_PROXY).use { socket ->
            val timeout = minOf(request.remainingNanos(), TimeUnit.SECONDS.toNanos(120))
            val unregister = verifyIn.revoked.register { socket.close() }
            val deadline = deadlines.schedule({ runCatching { socket.close() } }, timeout, TimeUnit.NANOSECONDS)
            try {
                request.ensureActive()
                try {
                    socket.connect(InetSocketAddress("127.0.0.1", verifyIn.port), 4_000)
                } catch (_: IOException) {
                    throw OtaFailure("vpn_required")
                }
                socket.soTimeout = 12_000
                val auth = Base64.getEncoder()
                    .encodeToString("${verifyIn.user}:${verifyIn.password}".toByteArray(Charsets.UTF_8))
                socket.getOutputStream().write(
                    ("CONNECT $authority HTTP/1.1\r\nHost: $authority\r\n" +
                        "Proxy-Authorization: Basic $auth\r\n\r\n").toByteArray(Charsets.US_ASCII),
                )
                val proxyStatus = try {
                    readHeaders(socket.getInputStream()).status
                } catch (_: IOException) {
                    throw OtaFailure("vpn_required")
                }
                if (proxyStatus == 407) throw OtaFailure("vpn_required")
                if (proxyStatus !in 200..299) throw OtaFailure("proxy_error", proxyStatus.toString())

                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                (factory.createSocket(socket, url.host, port, true) as SSLSocket).use { tls ->
                    tls.soTimeout = 12_000
                    tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                    tls.startHandshake()
                    request.ensureActive()
                    val path = url.rawPath.ifEmpty { "/" } + (url.rawQuery?.let { "?$it" } ?: "")
                    tls.outputStream.write(
                        ("GET $path HTTP/1.1\r\nHost: $authority\r\nAccept-Encoding: identity\r\n" +
                            "Connection: close\r\n\r\n").toByteArray(Charsets.US_ASCII),
                    )
                    return readResponse(BufferedInputStream(tls.inputStream), maxBytes, request)
                }
            } finally {
                deadline.cancel(false)
                unregister()
            }
        }
    }

    internal fun readResponse(input: InputStream, maxBytes: Int, request: RulesetOtaRequest): RulesetOtaResponse {
        val response = readHeaders(input)
        request.ensureActive()
        val guardedBody = object : FilterInputStream(input) {
            override fun read(): Int {
                request.ensureActive()
                val byte = super.read()
                request.ensureActive()
                return byte
            }

            override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                request.ensureActive()
                val size = super.read(buffer, offset, length)
                request.ensureActive()
                return size
            }
        }
        return RulesetOtaResponse(
            status = response.status,
            location = response.headers["location"],
            body = if (response.status == 200) readBody(guardedBody, response.headers, maxBytes) else byteArrayOf(),
        )
    }

    private data class HttpHead(val status: Int, val headers: Map<String, String>)

    private fun readHeaders(input: InputStream): HttpHead {
        var remaining = HEADER_LIMIT
        val line = readLine(input, remaining)
        val status = statusLine.matchEntire(line)?.groupValues?.get(1)?.toInt()
            ?: throw IOException("Invalid HTTP status")
        remaining -= line.length + 2
        val headers = mutableMapOf<String, String>()
        while (true) {
            val header = readLine(input, remaining)
            if (header.isEmpty()) return HttpHead(status, headers)
            remaining -= header.length + 2
            val colon = header.indexOf(':')
            if (colon < 1) throw IOException("Invalid HTTP header")
            val name = header.substring(0, colon).lowercase()
            val value = header.substring(colon + 1).trim()
            val previous = headers.put(name, value)
            if (previous != null && name in setOf("location", "content-length", "transfer-encoding")) {
                throw IOException("Duplicate HTTP framing header")
            }
        }
    }

    private fun readLine(input: InputStream, limit: Int): String {
        val out = ByteArrayOutputStream()
        repeat(limit.coerceAtLeast(0)) {
            val byte = input.read()
            if (byte < 0) throw IOException("Truncated HTTP line")
            if (byte == '\n'.code) throw IOException("Invalid HTTP line")
            if (byte == '\r'.code) {
                if (input.read() != '\n'.code) throw IOException("Invalid HTTP line")
                return out.toString(Charsets.ISO_8859_1.name())
            }
            out.write(byte)
        }
        throw IOException("HTTP line exceeds limit")
    }

    private fun readBody(input: InputStream, headers: Map<String, String>, maxBytes: Int): ByteArray {
        val transfer = headers["transfer-encoding"]
        val length = headers["content-length"]
        if (transfer == null && length == null) {
            return RulesetStore.readBoundedStream(input, maxBytes) ?: throw OtaFailure("size_limit")
        }
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        if (transfer != null) {
            if (!transfer.equals("chunked", ignoreCase = true) || length != null) {
                throw IOException("Unsupported HTTP framing")
            }
            while (true) {
                val chunk = readLine(input, 8192).substringBefore(';').toLongOrNull(16)
                    ?: throw IOException("Invalid chunk size")
                if (chunk == 0L) break
                copyBody(input, out, buffer, chunk, maxBytes)
                if (input.read() != '\r'.code || input.read() != '\n'.code) throw IOException("Invalid chunk ending")
            }
        } else {
            copyBody(input, out, buffer, length?.toLongOrNull() ?: throw IOException("Invalid length"), maxBytes)
        }
        return out.toByteArray()
    }

    private fun copyBody(
        input: InputStream, out: ByteArrayOutputStream, buffer: ByteArray, length: Long, maxBytes: Int,
    ) {
        if (length < 0) throw IOException("Invalid body length")
        if (length > maxBytes - out.size()) throw OtaFailure("size_limit")
        var remaining = length.toInt()
        while (remaining > 0) {
            val size = input.read(buffer, 0, minOf(remaining, buffer.size))
            if (size < 0) throw IOException("Truncated response")
            out.write(buffer, 0, size)
            remaining -= size
        }
    }
}
