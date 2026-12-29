package com.umiray.client

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Сессионные учётные данные авторизованных HTTP-входов на loopback.
 * Генерируются заново на каждый запуск, живут строго в памяти и не пишутся на диск.
 */
data class SessionCredentials(
    val generation: Long,
    val proxyUser: String,
    val proxyPass: String,
    val probePort: Int = 17899,
    val verifyPort: Int = 17897,
    val dnsInPort: Int = 17898,
    val fullProfile: Boolean = false,
) {
    internal val revoked = DnsCancelToken()

    override fun toString(): String = "SessionCredentials(generation=$generation)"
}

data class AuthProxyHttpResponse(
    val statusCode: Int,
    val body: ByteArray,
    val firstByteNs: Long,
    val endNs: Long,
)

enum class ProbeFailureStage(val wireName: String) {
    SELECT_OUTBOUND("select_outbound"),
    LOCAL_PROXY_CONNECT("local_proxy_connect"),
    PROXY_CONNECT_RESPONSE("proxy_connect_response"),
    TARGET_TLS("target_tls"),
    RESPONSE_READ("response_read"),
    UNKNOWN("unknown"),
}

/**
 * Подробная монотонная телеметрия одной контрольной HTTPS-пробы для модуля Smart (T-027 / S-010).
 * Отметки в мс от начала попытки. Интервал чтения тела в мкс.
 */
data class DetailedProbeMetrics(
    val verified: Boolean,
    val httpStatus: Int?,
    val bytesRead: Int,
    val targetBytes: Int,
    val tlsMs: Int?,
    val firstByteMs: Int?,
    val bytes16kMs: Int?,
    val bytes32kMs: Int?,
    val elapsedMs: Int,
    val maxIdleMs: Int,
    val failureReason: String? = null,
    val bodyWindowBytes: Int? = null,
    val bodyWindowUs: Long? = null,
    val repeatFirstByteMs: Int? = null,
    val failureStage: ProbeFailureStage? = if (failureReason == null) null else ProbeFailureStage.UNKNOWN,
)

internal class BodyWindowAccumulator {
    private var startNs: Long? = null
    private var lastNs = 0L
    var bytes = 0
        private set

    fun onChunk(size: Int, nowNs: Long) {
        if (size <= 0) return
        if (startNs == null) startNs = nowNs else bytes += size
        lastNs = nowNs
    }

    val elapsedUs: Long?
        get() = startNs?.let { ((lastNs - it) / 1_000L).takeIf { us -> us > 0 } }
}

object UmiraySessionAuth {
    private val rng = SecureRandom()
    private val active = AtomicReference<SessionCredentials?>(null)
    private val probeDeadlineExecutor = ScheduledThreadPoolExecutor(1) { runnable ->
        Thread(runnable, "umiray-probe-deadline").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }

    fun generate(
        generation: Long,
        probePort: Int = 17899,
        verifyPort: Int = 17897,
        dnsInPort: Int = 17898,
        fullProfile: Boolean = false,
    ): SessionCredentials {
        return SessionCredentials(
            generation = generation,
            proxyUser = "u" + randomHex(8),
            proxyPass = randomHex(20),
            probePort = probePort,
            verifyPort = verifyPort,
            dnsInPort = dnsInPort,
            fullProfile = fullProfile,
        )
    }

    fun setActive(creds: SessionCredentials?) {
        check(creds?.revoked?.isCancelled() != true)
        val previous = active.getAndSet(creds)
        if (previous !== creds) previous?.revoked?.cancel()
    }

    fun current(): SessionCredentials? = active.get()

    internal fun isCurrent(creds: SessionCredentials): Boolean =
        active.get() === creds && !creds.revoked.isCancelled()

    private fun randomHex(numBytes: Int): String {
        val buf = ByteArray(numBytes)
        rng.nextBytes(buf)
        val sb = StringBuilder(numBytes * 2)
        for (b in buf) {
            sb.append(String.format("%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }

    /**
     * Выполняет HTTPS GET/POST запрос через авторизованный локальный HTTP-прокси `probe-in`
     * с явным `CONNECT host:port HTTP/1.1` и `Proxy-Authorization: Basic ...`,
     * без глобального `Authenticator` и без зависимости от политики cleartext WebView.
     */
    fun httpsViaProbeProxy(
        urlStr: String,
        method: String = "GET",
        headers: Map<String, String> = emptyMap(),
        requestBody: ByteArray? = null,
        connectTimeoutMs: Int = 4000,
        readTimeoutMs: Int = 5500,
        maxResponseBytes: Int = 512 * 1024,
        credsOverride: SessionCredentials? = null,
        proxyPortOverride: Int? = null,
        cancelToken: DnsCancelToken? = null,
        totalBudgetMs: Int? = null,
    ): AuthProxyHttpResponse? {
        val creds = credsOverride ?: active.get() ?: return null
        fun stopped() = cancelToken?.isCancelled() == true || creds.revoked.isCancelled()
        if (stopped()) return null
        val url = URL(urlStr)
        if (!url.protocol.equals("https", ignoreCase = true)) return null
        val host = url.host
        val port = if (url.port > 0) url.port else 443
        val path = buildString {
            append(if (url.path.isNullOrEmpty()) "/" else url.path)
            if (!url.query.isNullOrEmpty()) {
                append('?')
                append(url.query)
            }
        }
        val targetProxyPort = proxyPortOverride ?: creds.probePort
        val deadlineNs = totalBudgetMs?.let { System.nanoTime() + it.coerceAtLeast(1) * 1_000_000L }
        fun remainingMs(fallback: Int): Int {
            val deadline = deadlineNs ?: return fallback
            return remainingMs(deadline).coerceAtLeast(1)
        }

        val rawSock = Socket()
        var sslSock: SSLSocket? = null
        // SO_TIMEOUT ограничивает паузу между байтами. Общий таймер прерывает
        // и медленные заголовки CONNECT, и handshake, и чтение chunked-тела.
        val unregisterCancel = cancelToken?.register { rawSock.close() }
        val unregisterRevocation = creds.revoked.register { rawSock.close() }
        val deadlineTask = deadlineNs?.let { deadline ->
            probeDeadlineExecutor.schedule({
                runCatching { rawSock.close() }
            }, (deadline - System.nanoTime()).coerceAtLeast(1L), TimeUnit.NANOSECONDS)
        }
        UmiraySmartEngine.beginProbeTraffic()
        return try {
            if (stopped()) return null
            val cTimeout = minOf(connectTimeoutMs, remainingMs(connectTimeoutMs))
            if (deadlineNs != null && System.nanoTime() >= deadlineNs) return null
            rawSock.connect(InetSocketAddress("127.0.0.1", targetProxyPort), cTimeout)
            rawSock.soTimeout = minOf(readTimeoutMs, remainingMs(readTimeoutMs))

            val authToken = Base64.getEncoder()
                .encodeToString("${creds.proxyUser}:${creds.proxyPass}".toByteArray(Charsets.UTF_8))
            val connectReq = buildString {
                append("CONNECT $host:$port HTTP/1.1\r\n")
                append("Host: $host:$port\r\n")
                append("Proxy-Authorization: Basic $authToken\r\n")
                append("Connection: keep-alive\r\n\r\n")
            }
            rawSock.getOutputStream().write(connectReq.toByteArray(Charsets.US_ASCII))
            rawSock.getOutputStream().flush()

            val connectLine = readHeaderBlock(rawSock.getInputStream()) ?: return null
            val firstLine = connectLine.lineSequence().firstOrNull() ?: return null
            val connectCode = firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: return null
            if (connectCode !in 200..299) return null
            if (stopped()) return null
            if (deadlineNs != null && System.nanoTime() >= deadlineNs) return null

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = (factory.createSocket(rawSock, host, port, true) as SSLSocket).apply {
                soTimeout = minOf(readTimeoutMs, remainingMs(readTimeoutMs))
                val params = sslParameters
                if (!isIpLiteral(host)) {
                    params.serverNames = listOf(SNIHostName(host))
                }
                params.endpointIdentificationAlgorithm = "HTTPS"
                sslParameters = params
                startHandshake()
            }
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, sslSock.session)) {
                return null
            }
            if (stopped()) return null
            if (deadlineNs != null && System.nanoTime() >= deadlineNs) return null
            sslSock.soTimeout = minOf(readTimeoutMs, remainingMs(readTimeoutMs))

            val reqOut = sslSock.outputStream
            val reqBuilder = StringBuilder()
            reqBuilder.append("$method $path HTTP/1.1\r\n")
            reqBuilder.append("Host: $host\r\n")
            reqBuilder.append("Connection: close\r\n")
            for ((k, v) in headers) {
                reqBuilder.append("$k: $v\r\n")
            }
            if (requestBody != null) {
                reqBuilder.append("Content-Length: ${requestBody.size}\r\n")
            }
            reqBuilder.append("\r\n")
            reqOut.write(reqBuilder.toString().toByteArray(Charsets.US_ASCII))
            if (requestBody != null && requestBody.isNotEmpty()) {
                reqOut.write(requestBody)
            }
            reqOut.flush()

            val input = BufferedInputStream(sslSock.inputStream)
            val respHeaders = readHeaderBlock(input) ?: return null
            val statusLine = respHeaders.lineSequence().firstOrNull() ?: return null
            val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: return null
            val isChunked = respHeaders.lineSequence().any {
                it.startsWith("transfer-encoding:", ignoreCase = true) &&
                    it.contains("chunked", ignoreCase = true)
            }

            val bodyOut = ByteArrayOutputStream()
            var firstByteNs = 0L
            if (isChunked) {
                readChunkedBody(input, bodyOut, maxResponseBytes) {
                    if (firstByteNs == 0L) firstByteNs = System.nanoTime()
                }
            } else {
                val buf = ByteArray(16384)
                var total = 0
                while (total < maxResponseBytes) {
                    if (stopped()) return null
                    if (deadlineNs != null) {
                        val rem = remainingMs(deadlineNs)
                        if (rem <= 0) return null
                        sslSock.soTimeout = minOf(readTimeoutMs, rem).coerceAtLeast(50)
                    }
                    val toRead = minOf(buf.size, maxResponseBytes - total)
                    val n = input.read(buf, 0, toRead)
                    if (n <= 0) break
                    if (firstByteNs == 0L) firstByteNs = System.nanoTime()
                    bodyOut.write(buf, 0, n)
                    total += n
                }
            }
            val endNs = System.nanoTime()
            if (stopped() || (deadlineNs != null && endNs >= deadlineNs)) return null
            if (firstByteNs == 0L) firstByteNs = endNs
            AuthProxyHttpResponse(statusCode, bodyOut.toByteArray(), firstByteNs, endNs)
        } catch (_: Exception) {
            null
        } finally {
            deadlineTask?.cancel(false)
            unregisterCancel?.invoke()
            unregisterRevocation()
            try {
                sslSock?.close()
            } catch (_: Exception) {
            }
            try {
                rawSock.close()
            } catch (_: Exception) {
            }
            UmiraySmartEngine.endProbeTraffic()
        }
    }

    /**
     * Выполняет точную контрольную HTTPS-пробу через локальный прокси (`probe-in` или `verify-in`)
     * на свежем TLS-соединении без сжатия и без следования редиректам (T-027 / S-010).
     *
     * Измеряет монотонное время от старта до TLS, первого байта, 16 КиБ, 32 КиБ и завершения,
     * а также максимальную паузу без прогресса (`maxIdleMs`), различая остановку передачи (`Stalled`)
     * и медленную непрерывную передачу (`Slow`).
     */
    fun httpsDetailedProbeViaProxy(
        urlStr: String,
        targetBytes: Int,
        expectedStatuses: IntRange = 200..200,
        extraAllowedStatuses: Set<Int> = emptySet(),
        totalTimeoutMs: Int = 22_000,
        maxIdleTimeoutMs: Int = 5_000,
        connectTimeoutMs: Int = 6_000,
        proxyPortOverride: Int? = null,
        credsOverride: SessionCredentials? = null,
        isCancelled: () -> Boolean = { false },
        checkpointBytes: Int? = null,
        onCheckpoint: (DetailedProbeMetrics) -> Unit = {},
        cancelToken: DnsCancelToken? = null,
        canRepeat204: () -> Boolean = { false },
    ): DetailedProbeMetrics {
        val startNs = System.nanoTime()
        if (BuildConfig.DEBUG) UmiraySmartEngine.baselineHttpPhase("https_start")
        fun sinceStartMs(): Int = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)

        val creds = credsOverride ?: active.get()
            ?: return DetailedProbeMetrics(false, null, 0, targetBytes, null, null, null, null, sinceStartMs(), 0, "no_session_creds")
        val worker = Thread.currentThread()
        fun stopped() = worker.isInterrupted || cancelToken?.isCancelled() == true ||
            creds.revoked.isCancelled() || isCancelled()
        val url = try {
            URL(urlStr)
        } catch (_: Exception) {
            return DetailedProbeMetrics(false, null, 0, targetBytes, null, null, null, null, sinceStartMs(), 0, "bad_url")
        }
        if (!url.protocol.equals("https", ignoreCase = true)) {
            return DetailedProbeMetrics(false, null, 0, targetBytes, null, null, null, null, sinceStartMs(), 0, "not_https")
        }
        val host = url.host
        val port = if (url.port > 0) url.port else 443
        val path = buildString {
            append(if (url.path.isNullOrEmpty()) "/" else url.path)
            if (!url.query.isNullOrEmpty()) {
                append('?')
                append(url.query)
            }
        }
        val proxyPort = proxyPortOverride ?: creds.probePort

        val rawSock = Socket()
        val unregister = cancelToken?.register { rawSock.close() }
        val unregisterRevocation = creds.revoked.register { rawSock.close() }
        var sslSock: SSLSocket? = null
        var deadlineTask: ScheduledFuture<*>? = null
        var cancelTask: ScheduledFuture<*>? = null
        var tlsMs: Int? = null
        var firstByteMs: Int? = null
        var bytes16kMs: Int? = null
        var bytes32kMs: Int? = null
        var httpStatus: Int? = null
        var bytesRead = 0
        val bodyPrefix = ByteArrayOutputStream(256)
        var maxIdleMs = 0
        var lastProgressNs = startNs
        val deadlineNs = startNs + totalTimeoutMs.coerceAtLeast(1).toLong() * 1_000_000L
        val responsePolicy = responsePolicy(url, targetBytes)

        var stage = ProbeFailureStage.UNKNOWN
        UmiraySmartEngine.beginProbeTraffic()
        return try {
            // Во время блокирующего CONNECT/TLS/read смена сессии тоже должна прервать сокет.
            cancelTask = probeDeadlineExecutor.scheduleWithFixedDelay({
                if (stopped()) try { rawSock.close() } catch (_: Exception) { }
            }, 250L, 250L, TimeUnit.MILLISECONDS)
            deadlineTask = probeDeadlineExecutor.schedule({
                try { rawSock.close() } catch (_: Exception) { }
            }, (deadlineNs - System.nanoTime()).coerceAtLeast(1L), TimeUnit.NANOSECONDS)
            if (stopped()) {
                return DetailedProbeMetrics(false, null, 0, targetBytes, null, null, null, null, sinceStartMs(), 0, "cancelled", failureStage = stage)
            }
            stage = ProbeFailureStage.LOCAL_PROXY_CONNECT
            val connectBudgetMs = remainingMs(deadlineNs)
            if (connectBudgetMs <= 0) return DetailedProbeMetrics(false, null, 0, targetBytes, null, null, null, null, sinceStartMs(), 0, "budget_exceeded", failureStage = stage)
            rawSock.connect(InetSocketAddress("127.0.0.1", proxyPort), minOf(connectTimeoutMs, connectBudgetMs))
            rawSock.soTimeout = socketTimeout(deadlineNs, maxIdleTimeoutMs)

            stage = ProbeFailureStage.PROXY_CONNECT_RESPONSE
            val authToken = Base64.getEncoder()
                .encodeToString("${creds.proxyUser}:${creds.proxyPass}".toByteArray(Charsets.UTF_8))
            val connectReq = buildString {
                append("CONNECT $host:$port HTTP/1.1\r\n")
                append("Host: $host:$port\r\n")
                append("Proxy-Authorization: Basic $authToken\r\n")
                append("Connection: keep-alive\r\n\r\n")
            }
            rawSock.getOutputStream().write(connectReq.toByteArray(Charsets.US_ASCII))
            rawSock.getOutputStream().flush()

            val connectLine = readHeaderBlock(rawSock.getInputStream())
                ?: return DetailedProbeMetrics(false, null, 0, targetBytes, null, null, null, null, sinceStartMs(), 0, "connect_eof", failureStage = stage)
            val firstLine = connectLine.lineSequence().firstOrNull() ?: ""
            val connectCode = firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
            if (connectCode !in 200..299) {
                return DetailedProbeMetrics(false, null, 0, targetBytes, null, null, null, null, sinceStartMs(), 0, "connect_http_$connectCode", failureStage = stage)
            }

            if (stopped()) {
                return DetailedProbeMetrics(false, null, 0, targetBytes, null, null, null, null, sinceStartMs(), 0, "cancelled", failureStage = stage)
            }
            rawSock.soTimeout = socketTimeout(deadlineNs, maxIdleTimeoutMs)

            stage = ProbeFailureStage.TARGET_TLS
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSock = (factory.createSocket(rawSock, host, port, true) as SSLSocket).apply {
                soTimeout = socketTimeout(deadlineNs, maxIdleTimeoutMs)
                val params = sslParameters
                if (!isIpLiteral(host)) {
                    params.serverNames = listOf(SNIHostName(host))
                }
                params.endpointIdentificationAlgorithm = "HTTPS"
                sslParameters = params
                startHandshake()
            }
            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, sslSock.session)) {
                return DetailedProbeMetrics(false, null, 0, targetBytes, sinceStartMs(), null, null, null, sinceStartMs(), 0, "tls_hostname_mismatch", failureStage = stage)
            }
            tlsMs = sinceStartMs()
            if (BuildConfig.DEBUG) UmiraySmartEngine.baselineHttpPhase("tls_ready")
            lastProgressNs = System.nanoTime()

            stage = ProbeFailureStage.RESPONSE_READ
            val reqOut = sslSock.outputStream
            val repeat = targetBytes == 0 && expectedStatuses == (204..204) && canRepeat204()
            val req = buildString {
                append("GET $path HTTP/1.1\r\n")
                append("Host: $host\r\n")
                append("Accept-Encoding: identity\r\n")
                append("Cache-Control: no-cache\r\n")
                append(if (repeat) "Connection: keep-alive\r\n\r\n" else "Connection: close\r\n\r\n")
            }
            reqOut.write(req.toByteArray(Charsets.US_ASCII))
            reqOut.flush()
            if (BuildConfig.DEBUG) UmiraySmartEngine.baselineHttpPhase("get_flushed")

            val input = BufferedInputStream(sslSock.inputStream)
            var coldFirstByteMs: Int? = null
            val respHeaders = readHeaderBlock(input) { coldFirstByteMs = sinceStartMs() }
                ?: return DetailedProbeMetrics(false, null, 0, targetBytes, tlsMs, null, null, null, sinceStartMs(), 0, "headers_eof", failureStage = stage)
            val statusLine = respHeaders.lineSequence().firstOrNull() ?: ""
            val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull()
            httpStatus = statusCode
            if (BuildConfig.DEBUG) UmiraySmartEngine.baselineHttpPhase("headers_ready")

            val statusFailure = if ((targetBytes == 0 || host == "telegram.org") && hasChallenge(respHeaders)) "challenge"
                else statusFailure(statusCode, expectedStatuses, extraAllowedStatuses)
            if (statusFailure != null) {
                return DetailedProbeMetrics(false, statusCode, 0, targetBytes, tlsMs, null, null, null, sinceStartMs(), 0, statusFailure, failureStage = stage)
            }

            val headerProblem = validateResponseHeaders(respHeaders, responsePolicy)
                ?: serviceHeaderProblem(host, respHeaders)
            if (headerProblem != null) {
                return DetailedProbeMetrics(false, statusCode, 0, targetBytes, tlsMs, null, null, null, sinceStartMs(), 0, headerProblem, failureStage = stage)
            }

            if (targetBytes <= 0) {
                val reason = when {
                    stopped() -> "cancelled"
                    System.nanoTime() >= deadlineNs -> "budget_exceeded"
                    else -> null
                }
                val coldElapsedMs = sinceStartMs()
                // Повторяем только 204 без тела, через тот же TLS-поток и без переподключения.
                val repeatMs = if (reason == null && repeat) {
                    try {
                        if (isReusable204(respHeaders) && input.available() == 0 &&
                            !stopped() && System.nanoTime() < deadlineNs && canRepeat204()
                        ) {
                            sslSock.soTimeout = minOf(750, socketTimeout(deadlineNs, maxIdleTimeoutMs))
                            val repeatStartNs = System.nanoTime()
                            reqOut.write(req.toByteArray(Charsets.US_ASCII))
                            reqOut.flush()
                            var measuredMs: Int? = null
                            val headers = readHeaderBlock(input) {
                                measuredMs = ((System.nanoTime() - repeatStartNs) / 1_000_000L)
                                    .toInt().coerceAtLeast(1)
                            }
                            measuredMs.takeIf {
                                headers != null && isReusable204(headers) && !hasChallenge(headers) &&
                                    input.available() == 0 && !stopped() &&
                                    System.nanoTime() < deadlineNs && canRepeat204()
                            }
                        } else null
                    } catch (_: java.io.IOException) {
                        null
                    }
                } else null
                val finalReason = if (stopped()) "cancelled" else reason
                return DetailedProbeMetrics(
                    finalReason == null, statusCode, 0, 0, tlsMs, coldFirstByteMs,
                    null, null, coldElapsedMs, 0, finalReason, repeatFirstByteMs = repeatMs,
                    failureStage = stage.takeIf { finalReason != null },
                )
            }

            val isChunked = respHeaders.lineSequence().any {
                it.startsWith("transfer-encoding:", ignoreCase = true) &&
                    it.contains("chunked", ignoreCase = true)
            }
            lastProgressNs = System.nanoTime()

            val bodyWindow = BodyWindowAccumulator()
            val onChunk: (Int) -> Unit = { n ->
                val now = System.nanoTime()
                bodyWindow.onChunk(n, now)
                val gapMs = ((now - lastProgressNs) / 1_000_000L).toInt().coerceAtLeast(0)
                if (gapMs > maxIdleMs) maxIdleMs = gapMs
                lastProgressNs = now
                if (firstByteMs == null) {
                    firstByteMs = ((now - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                    if (BuildConfig.DEBUG) UmiraySmartEngine.baselineHttpPhase("first_body_read")
                }
                bytesRead += n
                val msNow = ((now - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                if (bytes16kMs == null && bytesRead >= 16_384) bytes16kMs = msNow
                if (bytes32kMs == null && bytesRead >= 32_768) bytes32kMs = msNow
                if (bytesRead == checkpointBytes) {
                    onCheckpoint(DetailedProbeMetrics(
                        true, httpStatus, bytesRead, bytesRead, tlsMs, firstByteMs,
                        bytes16kMs, bytes32kMs, msNow, maxIdleMs,
                        bodyWindowBytes = bodyWindow.bytes.takeIf { bodyWindow.elapsedUs != null },
                        bodyWindowUs = bodyWindow.elapsedUs,
                    ))
                }
            }

            val buf = ByteArray(8192)
            if (isChunked) {
                val chunkResult = consumeChunkedBody(input, targetBytes, responsePolicy.exactLength, checkpointBytes) { chunk, n ->
                    if (bodyPrefix.size() < 256) bodyPrefix.write(chunk, 0, minOf(n, 256 - bodyPrefix.size()))
                    onChunk(n)
                    if (stopped()) throw java.io.InterruptedIOException()
                    sslSock.soTimeout = socketTimeout(deadlineNs, maxIdleTimeoutMs)
                }
                if (!chunkResult.complete) {
                    val reason = chunkResult.failureReason ?: "chunked_incomplete"
                    return DetailedProbeMetrics(false, statusCode, bytesRead, targetBytes, tlsMs, firstByteMs, bytes16kMs, bytes32kMs, sinceStartMs(), maxIdleMs, reason, failureStage = stage)
                }
            } else {
                while (bytesRead < targetBytes) {
                    if (stopped()) break
                    val remMs = remainingMs(deadlineNs)
                    if (remMs <= 0) break
                    sslSock.soTimeout = minOf(maxIdleTimeoutMs.coerceAtLeast(1), remMs).coerceAtLeast(1)
                    val toRead = minOf(buf.size, targetBytes - bytesRead,
                        checkpointBytes?.minus(bytesRead)?.takeIf { it > 0 } ?: buf.size)
                    val n = input.read(buf, 0, toRead)
                    if (n <= 0) break
                    if (bodyPrefix.size() < 256) bodyPrefix.write(buf, 0, minOf(n, 256 - bodyPrefix.size()))
                    onChunk(n)
                }
            }

            val elapsed = sinceStartMs()
            val cancelledNow = stopped()
            val reason = when {
                cancelledNow -> "cancelled"
                System.nanoTime() >= deadlineNs -> "budget_exceeded"
                responsePolicy.exactLength && bytesRead != targetBytes -> "body_length_${bytesRead}_expected_$targetBytes"
                bytesRead < targetBytes -> "eof_short_${bytesRead}_of_$targetBytes"
                !isPlausibleBody(responsePolicy, bodyPrefix) -> "unexpected_body"
                else -> null
            }
            DetailedProbeMetrics(
                verified = !cancelledNow && reason == null,
                httpStatus = statusCode,
                bytesRead = bytesRead,
                targetBytes = targetBytes,
                tlsMs = tlsMs,
                firstByteMs = firstByteMs,
                bytes16kMs = bytes16kMs,
                bytes32kMs = bytes32kMs,
                elapsedMs = elapsed,
                maxIdleMs = maxIdleMs,
                failureReason = reason,
                failureStage = stage.takeIf { reason != null },
                bodyWindowBytes = bodyWindow.bytes.takeIf { reason == null && bodyWindow.elapsedUs != null },
                bodyWindowUs = bodyWindow.elapsedUs.takeIf { reason == null },
            )
        } catch (ste: java.net.SocketTimeoutException) {
            val now = System.nanoTime()
            val tailIdle = ((now - lastProgressNs) / 1_000_000L).toInt().coerceAtLeast(0)
            if (tailIdle > maxIdleMs) maxIdleMs = tailIdle
            // Если заголовки HTTP 200 уже проверены и произошёл таймаут чтения тела, verified=true
            // позволяет Smart классифицировать это именно как Stalled (зависание передачи).
            val headersVerified = httpStatus != null && (httpStatus!! in expectedStatuses || httpStatus!! in extraAllowedStatuses)
            val budgetExpired = now >= deadlineNs
            DetailedProbeMetrics(
                verified = headersVerified && bytesRead < targetBytes && !stopped() && !budgetExpired,
                httpStatus = httpStatus,
                bytesRead = bytesRead,
                targetBytes = targetBytes,
                tlsMs = tlsMs,
                firstByteMs = firstByteMs,
                bytes16kMs = bytes16kMs,
                bytes32kMs = bytes32kMs,
                elapsedMs = sinceStartMs(),
                maxIdleMs = maxIdleMs,
                failureReason = when {
                    stopped() -> "cancelled"
                    budgetExpired -> "budget_exceeded"
                    headersVerified -> "read_stall_timeout"
                    else -> "probe_timeout"
                },
                failureStage = stage,
            )
        } catch (e: Exception) {
            val expired = System.nanoTime() >= deadlineNs
            DetailedProbeMetrics(
                verified = false,
                httpStatus = httpStatus,
                bytesRead = bytesRead,
                targetBytes = targetBytes,
                tlsMs = tlsMs,
                firstByteMs = firstByteMs,
                bytes16kMs = bytes16kMs,
                bytes32kMs = bytes32kMs,
                elapsedMs = sinceStartMs(),
                maxIdleMs = maxIdleMs,
                failureReason = if (stopped()) "cancelled" else if (expired) "budget_exceeded" else e.javaClass.simpleName,
                failureStage = stage,
            )
        } finally {
            if (BuildConfig.DEBUG) UmiraySmartEngine.baselineHttpPhase(
                "https_end", " bytes=$bytesRead cancelled=${stopped() || Thread.currentThread().isInterrupted}",
            )
            cancelTask?.cancel(false)
            deadlineTask?.cancel(false)
            try {
                rawSock.close()
                sslSock?.close()
            } catch (_: Exception) {
            } finally {
                try { rawSock.close() } catch (_: Exception) { }
                unregister?.invoke()
                unregisterRevocation()
            }
            UmiraySmartEngine.endProbeTraffic()
        }
    }

    private fun isIpLiteral(host: String): Boolean {
        if (host.contains(':')) return true
        return host.split('.').let { parts ->
            parts.size == 4 && parts.all { p -> p.toIntOrNull() in 0..255 }
        }
    }

    internal data class ResponsePolicy(val exactLength: Boolean, val expectedLength: Long, val contentTypeHint: String)

    internal fun hasChallenge(headers: String) = headers.lineSequence().drop(1).any {
        it.startsWith("cf-mitigated:", true) || it.startsWith("x-captcha", true)
    }

    // Без чтения тела требуем явный JSON/OAuth-признак ответа API, одного статуса или HTML недостаточно.
    internal fun serviceHeaderProblem(host: String, headers: String): String? {
        if (host != "graph.instagram.com" && host != "api.openai.com") return null
        val fields = headers.lineSequence().drop(1).map { it.lowercase() }.toList()
        val mime = fields.singleOrNull { it.startsWith("content-type:") }
            ?.substringAfter(':')?.substringBefore(';')?.trim()
        return when (host) {
            "graph.instagram.com" -> {
                if (mime != "application/json") return "unexpected_content_type"
                val hasMetaOauth = fields.filter { it.startsWith("www-authenticate:") }.any { line ->
                    val value = line.substringAfter(':')
                    "oauth" in value && "facebook platform" in value
                }
                if (hasMetaOauth) null else "unverified_instagram_api"
            }
            "api.openai.com" -> if (mime == "application/json") null else "unexpected_content_type"
            else -> null
        }
    }

    internal fun statusFailure(statusCode: Int?, expected: IntRange, extra: Set<Int>): String? {
        if (statusCode == null) return "http_null"
        if (statusCode in 300..399) return "redirect_$statusCode"
        if (statusCode in expected || statusCode in extra) return null
        return "http_$statusCode"
    }

    internal fun responsePolicy(url: URL, targetBytes: Int): ResponsePolicy {
        val isCloudflareDownload = url.host.equals("speed.cloudflare.com", true) && url.path == "/__down"
        val isTelegramScript = url.host.equals("telegram.org", true) && url.path.endsWith(".js")
        return ResponsePolicy(exactLength = isCloudflareDownload, expectedLength = targetBytes.toLong(), contentTypeHint = if (isTelegramScript) "javascript" else "")
    }

    internal fun validateResponseHeaders(headers: String, policy: ResponsePolicy): String? {
        val lines = headers.lineSequence().drop(1).toList()
        val encodings = lines.filter { it.substringBefore(':').equals("content-encoding", true) }
            .map { it.substringAfter(':').trim() }
        if (encodings.any { it.isNotEmpty() && !it.equals("identity", true) }) return "unexpected_content_encoding"
        val contentTypes = lines.filter { it.substringBefore(':').equals("content-type", true) }
            .map { it.substringAfter(':').trim().substringBefore(';').lowercase() }
        if (policy.contentTypeHint.isNotEmpty() && contentTypes.none { it.contains(policy.contentTypeHint) }) return "unexpected_content_type"
        if (policy.expectedLength == 0L) return null
        if (contentTypes.any { it.contains("html") }) return "unexpected_content_type"
        val transfers = lines.filter { it.substringBefore(':').equals("transfer-encoding", true) }
            .map { it.substringAfter(':').trim().lowercase() }
        val lengths = lines.filter { it.substringBefore(':').equals("content-length", true) }
            .map { it.substringAfter(':').trim() }
        if (transfers.isNotEmpty() && (transfers != listOf("chunked") || lengths.isNotEmpty())) {
            return "unexpected_transfer_encoding"
        }
        if (policy.exactLength && transfers.isEmpty() && lengths.singleOrNull()?.toLongOrNull() != policy.expectedLength) {
            return "unexpected_content_length"
        }
        return null
    }

    internal fun isPlausibleBody(policy: ResponsePolicy, prefix: ByteArrayOutputStream): Boolean {
        val bytes = prefix.toByteArray()
        if (bytes.isEmpty()) return false
        val text = bytes.toString(Charsets.ISO_8859_1).trimStart().take(32).lowercase()
        if (text.startsWith("<!doctype html") || text.startsWith("<html") || text.startsWith("<head") || text.startsWith("<body")) return false
        if (policy.contentTypeHint == "javascript" && bytes.any { it == 0.toByte() }) return false
        return true
    }

    internal data class ChunkedReadResult(val complete: Boolean, val byteCount: Int, val failureReason: String? = null)

    /** Reads complete HTTP chunks. In exact mode it also consumes the terminal chunk and trailers. */
    internal fun consumeChunkedBody(
        input: InputStream,
        targetBytes: Int,
        exact: Boolean,
        checkpointBytes: Int? = null,
        onData: (ByteArray, Int) -> Unit,
    ): ChunkedReadResult {
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            if (!exact && total >= targetBytes) return ChunkedReadResult(true, total)
            val sizeLine = readLineAscii(input) ?: return ChunkedReadResult(false, total, "chunked_size_eof")
            val size = sizeLine.substringBefore(';').trim().toLongOrNull(16)
                ?: return ChunkedReadResult(false, total, "chunked_bad_size")
            if (size < 0 || size > Int.MAX_VALUE) return ChunkedReadResult(false, total, "chunked_bad_size")
            if (size == 0L) {
                while (true) {
                    val trailer = readLineAscii(input) ?: return ChunkedReadResult(false, total, "chunked_trailer_eof")
                    if (trailer.isEmpty()) break
                }
                return if (!exact || total == targetBytes) ChunkedReadResult(true, total)
                else ChunkedReadResult(false, total, "body_length_${total}_expected_$targetBytes")
            }
            if (exact && size > targetBytes.toLong() - total) {
                return ChunkedReadResult(false, total, "body_length_exceeds_$targetBytes")
            }
            var remaining = size.toInt()
            while (remaining > 0) {
                val limit = checkpointBytes?.minus(total)?.takeIf { it > 0 } ?: buf.size
                val count = input.read(buf, 0, minOf(buf.size, remaining, limit, targetBytes - total))
                if (count < 0) return ChunkedReadResult(false, total, "chunked_body_eof")
                if (count == 0) continue
                onData(buf, count)
                total += count
                remaining -= count
                if (!exact && total >= targetBytes) return ChunkedReadResult(true, total)
            }
            val terminator = readLineAscii(input)
            if (terminator == null || terminator.isNotEmpty()) return ChunkedReadResult(false, total, "chunked_bad_terminator")
        }
    }

    private fun remainingMs(deadlineNs: Long): Int = ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()

    private fun socketTimeout(deadlineNs: Long, idleMs: Int): Int =
        minOf(idleMs.coerceAtLeast(1), remainingMs(deadlineNs)).coerceAtLeast(1)

    internal fun isReusable204(headers: String): Boolean {
        val lines = headers.removeSuffix("\r\n\r\n").split("\r\n")
        if (!Regex("HTTP/1\\.1 204(?: [ -~]*)?").matches(lines.first())) return false
        return lines.drop(1).all { line ->
            val colon = line.indexOf(':')
            if (colon <= 0 || !Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+").matches(line.substring(0, colon))) {
                return@all false
            }
            when (line.substring(0, colon).lowercase(java.util.Locale.ROOT)) {
                "content-length", "transfer-encoding", "upgrade", "trailer" -> false
                "connection", "proxy-connection" -> line.substring(colon + 1).split(',')
                    .all { it.trim().equals("keep-alive", ignoreCase = true) }
                else -> line.substring(colon + 1).all { it == '\t' || it in ' '..'~' }
            }
        }
    }

    private fun readHeaderBlock(input: InputStream, onFirstByte: () -> Unit = {}): String? {
        val baos = ByteArrayOutputStream()
        var state = 0
        while (baos.size() < 16384) {
            val b = input.read()
            if (b == -1) return null
            if (baos.size() == 0) onFirstByte()
            baos.write(b)
            state = when {
                state == 0 && b == '\r'.code -> 1
                state == 1 && b == '\n'.code -> 2
                state == 2 && b == '\r'.code -> 3
                state == 3 && b == '\n'.code -> return baos.toString("US-ASCII")
                b == '\r'.code -> 1
                else -> 0
            }
        }
        return null
    }

    private fun readLineAscii(input: InputStream): String? {
        val baos = ByteArrayOutputStream()
        while (baos.size() < 256) {
            val b = input.read()
            if (b == -1) return null
            if (b == '\n'.code) {
                val s = baos.toString("US-ASCII")
                return s.trimEnd('\r')
            }
            baos.write(b)
        }
        return null
    }

    private fun readChunkedBody(
        input: InputStream,
        out: ByteArrayOutputStream,
        maxBytes: Int,
        onFirstByte: () -> Unit,
    ) {
        val buf = ByteArray(8192)
        var total = 0
        while (total < maxBytes) {
            val sizeLine = readLineAscii(input) ?: break
            val chunkSize = sizeLine.substringBefore(';').trim().toIntOrNull(16) ?: break
            if (chunkSize == 0) break
            var remaining = chunkSize
            while (remaining > 0) {
                val n = input.read(buf, 0, minOf(buf.size, remaining))
                if (n <= 0) return
                onFirstByte()
                val keep = minOf(n, maxBytes - total)
                if (keep > 0) {
                    out.write(buf, 0, keep)
                    total += keep
                }
                remaining -= n
            }
            // Пропускаем завершающий CRLF после чанка
            readLineAscii(input)
        }
    }
}
