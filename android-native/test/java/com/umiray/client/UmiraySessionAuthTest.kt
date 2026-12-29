package com.umiray.client

import java.io.ByteArrayOutputStream
import java.io.ByteArrayInputStream
import java.net.URL
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UmiraySessionAuthTest {
    @Test
    fun recordsStageOfLocalProxyAndTargetTlsFailures() {
        val creds = UmiraySessionAuth.generate(1)
        val loopback = java.net.InetAddress.getByName("127.0.0.1")
        fun probe(port: Int) = UmiraySessionAuth.httpsDetailedProbeViaProxy(
            urlStr = "https://example.test/",
            targetBytes = 0,
            totalTimeoutMs = 2_000,
            proxyPortOverride = port,
            credsOverride = creds,
        )
        val closedPort = java.net.ServerSocket(0, 1, loopback).use { it.localPort }
        assertEquals(ProbeFailureStage.LOCAL_PROXY_CONNECT, probe(closedPort).failureStage)
        val stages = mapOf(
            "HTTP/1.1 407 Proxy Authentication Required" to ProbeFailureStage.PROXY_CONNECT_RESPONSE,
            "HTTP/1.1 200 Connection Established" to ProbeFailureStage.TARGET_TLS,
        )
        for ((status, stage) in stages) {
            java.net.ServerSocket(0, 1, loopback).use { server ->
                val responder = Thread {
                    server.accept().use { socket ->
                        val request = socket.getInputStream().bufferedReader()
                        while (request.readLine()?.isNotEmpty() == true) { /* CONNECT headers */ }
                        socket.getOutputStream().write("$status\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    }
                }.apply { isDaemon = true }
                responder.start()
                val result = probe(server.localPort)
                responder.join(1_000)
                assertFalse(result.verified)
                assertEquals(stage, result.failureStage)
            }
        }
    }

    @Test
    fun onlyUnambiguousPersistent204AllowsRepeat() {
        val ok = "HTTP/1.1 204 No Content\r\n"
        assertTrue(UmiraySessionAuth.isReusable204(ok + "\r\n"))
        assertTrue(UmiraySessionAuth.isReusable204(ok + "Connection: Keep-Alive\r\n\r\n"))
        for (header in listOf(
            "Connection: Keep-Alive, CLOSE", "Proxy-Connection: close",
            "Content-Length: 0", "Transfer-Encoding: chunked", "Upgrade: h2c",
            " Connection: close", "Connection : close",
        )) {
            assertFalse(header, UmiraySessionAuth.isReusable204(ok + header + "\r\n\r\n"))
        }
        assertFalse(UmiraySessionAuth.isReusable204("HTTP/1.0 204 No Content\r\n\r\n"))
        assertFalse(UmiraySessionAuth.isReusable204("HTTP/1.1 200 OK\r\n\r\n"))
    }

    @Test
    fun chunkedReadSplitsAtExactCheckpoint() {
        val size = 192 * 1024
        val wire = ("1\r\na\r\n%x\r\n".format(size - 1) + "a".repeat(size - 1) + "\r\n0\r\n\r\n")
            .byteInputStream()
        var bytes = 0
        var sawCheckpoint = false
        val result = UmiraySessionAuth.consumeChunkedBody(wire, size, true, 65_536) { _, count ->
            bytes += count
            if (bytes == 65_536) sawCheckpoint = true
        }
        assertTrue(result.complete)
        assertTrue(sawCheckpoint)
        assertEquals(size, bytes)
    }

    @Test
    fun serviceResponsesNeedEndpointEvidence() {
        for (code in listOf(200, 302, 403, 429, 451)) {
            assertTrue(UmiraySessionAuth.statusFailure(code, 204..204, emptySet()) != null)
            assertTrue(UmiraySessionAuth.statusFailure(code, 400..400, emptySet()) != null)
        }
        assertNull(UmiraySessionAuth.statusFailure(204, 204..204, emptySet()))
        assertNull(UmiraySessionAuth.statusFailure(400, 400..400, emptySet()))
        val html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        val igHtml400 = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\n"
        val igJsonNoAuth = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json; charset=UTF-8\r\n"
        val igJsonOtherAuth = igJsonNoAuth + "WWW-Authenticate: Bearer realm=\"other\"\r\n"
        val igJsonValid = igJsonNoAuth + "WWW-Authenticate: OAuth \"Facebook Platform\" \"invalid_request\" \"Invalid OAuth 2.0 Access Token\"\r\n"
        assertEquals("unexpected_content_type", UmiraySessionAuth.serviceHeaderProblem("graph.instagram.com", html))
        assertEquals("unexpected_content_type", UmiraySessionAuth.serviceHeaderProblem("graph.instagram.com", igHtml400))
        assertEquals("unverified_instagram_api", UmiraySessionAuth.serviceHeaderProblem("graph.instagram.com", igJsonNoAuth))
        assertEquals("unverified_instagram_api", UmiraySessionAuth.serviceHeaderProblem("graph.instagram.com", igJsonOtherAuth))
        assertNull(UmiraySessionAuth.serviceHeaderProblem("graph.instagram.com", igJsonValid))
        assertTrue(UmiraySessionAuth.hasChallenge("HTTP/1.1 400 Bad Request\r\nCF-Mitigated: challenge"))
        assertTrue(UmiraySessionAuth.hasChallenge("HTTP/1.1 451\r\nCF-Mitigated: challenge"))
        assertEquals("unexpected_content_type", UmiraySessionAuth.serviceHeaderProblem("api.openai.com", html))
        assertNull(UmiraySessionAuth.serviceHeaderProblem("api.openai.com", "HTTP/1.1 401\r\nContent-Type: application/json; charset=utf-8"))
    }

    @Test
    fun bodyWindowExcludesFirstChunkAndFirstByteDelay() {
        val window = BodyWindowAccumulator()
        window.onChunk(0, 0)
        window.onChunk(8192, 746_500_000L)
        assertNull(window.elapsedUs)
        window.onChunk(8192, 749_000_000L)
        window.onChunk(49152, 750_000_000L)
        window.onChunk(0, 900_000_000L)
        assertEquals(57344, window.bytes)
        assertEquals(3500L, window.elapsedUs)
    }

    @Test
    fun generatedCredentialsReserveDistinctVerifyPort() {
        val credentials = UmiraySessionAuth.generate(1)
        assertTrue(credentials.verifyPort in 1..65535)
        assertTrue(setOf(credentials.probePort, credentials.dnsInPort).none { it == credentials.verifyPort })
        assertEquals(17897, credentials.verifyPort)
    }

    @Test
    fun cloudflareRequiresExactLengthAndRejectsHtmlOrEncodedBody() {
        val policy = UmiraySessionAuth.responsePolicy(URL("https://speed.cloudflare.com/__down?bytes=65536"), 65_536)
        assertEquals("unexpected_content_length", UmiraySessionAuth.validateResponseHeaders("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n", policy))
        assertEquals("unexpected_content_encoding", UmiraySessionAuth.validateResponseHeaders("HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nContent-Encoding: gzip\r\n\r\n", policy))
        assertTrue(UmiraySessionAuth.validateResponseHeaders("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", policy) == null)
        val html = ByteArrayOutputStream().apply { write(" <!doctype html><html>".toByteArray()) }
        assertFalse(UmiraySessionAuth.isPlausibleBody(policy, html))
    }

    @Test
    fun telegramRequiresJavascriptAndAllowsPrefixPolicy() {
        val policy = UmiraySessionAuth.responsePolicy(URL("https://telegram.org/js/telegram-web-app.js"), 65_536)
        assertNull(UmiraySessionAuth.validateResponseHeaders("HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8\r\n\r\n", policy))
        assertEquals("unexpected_content_type", UmiraySessionAuth.validateResponseHeaders("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", policy))
        assertFalse(policy.exactLength)
    }

    @Test
    fun exactChunkedCloudflareBodyRequiresTerminalChunkAndNoExtraBytes() {
        fun read(wire: String) = UmiraySessionAuth.consumeChunkedBody(
            ByteArrayInputStream(wire.toByteArray(Charsets.US_ASCII)), 4, true
        ) { _, _ -> }

        val valid = read("2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n")
        assertTrue(valid.complete)
        assertEquals(4, valid.byteCount)

        val extra = read("4\r\nabcd\r\n1\r\nx\r\n0\r\n\r\n")
        assertFalse(extra.complete)
        assertEquals("body_length_exceeds_4", extra.failureReason)

        val missingTerminal = read("4\r\nabcd\r\n")
        assertFalse(missingTerminal.complete)
    }

    @Test
    fun redirectIsRejectedEvenWhenCallerAllowsIt() {
        assertEquals("redirect_302", UmiraySessionAuth.statusFailure(302, 200..399, emptySet()))
    }

    @Test
    fun statusOnlyAllowsHtmlButDownloadsRejectAmbiguousFraming() {
        val status = UmiraySessionAuth.responsePolicy(URL("https://graph.instagram.com/me"), 0)
        assertNull(UmiraySessionAuth.validateResponseHeaders("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n", status))
        val exact = UmiraySessionAuth.responsePolicy(URL("https://speed.cloudflare.com/__down?bytes=65536"), 65_536)
        val head = "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n"
        assertEquals("unexpected_content_length", UmiraySessionAuth.validateResponseHeaders(head + "Content-Length: x\r\n\r\n", exact))
        assertEquals("unexpected_transfer_encoding", UmiraySessionAuth.validateResponseHeaders(head + "Transfer-Encoding: chunked\r\n\r\n", exact))
    }

    @Test(timeout = 3500)
    fun tricklingProxyHeadersCannotExtendDeadline() {
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { server ->
            kotlin.concurrent.thread(isDaemon = true) {
                try {
                    server.accept().use { socket ->
                        repeat(50) {
                            socket.getOutputStream().write(65)
                            Thread.sleep(40)
                        }
                    }
                } catch (_: java.io.IOException) { /* клиент закрыл соединение */ }
            }
            val result = UmiraySessionAuth.httpsDetailedProbeViaProxy(
                "https://example.invalid/", 65536, totalTimeoutMs = 220, maxIdleTimeoutMs = 500,
                proxyPortOverride = server.localPort, credsOverride = UmiraySessionAuth.generate(1)
            )
            assertFalse(result.verified)
            assertEquals("budget_exceeded", result.failureReason)
            assertTrue(result.elapsedMs in 200..1500)
        }
    }

    @Test(timeout = 3500)
    fun cancellationInterruptsBlockedConnectResponse() {
        val cancelled = java.util.concurrent.atomic.AtomicBoolean(false)
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { server ->
            kotlin.concurrent.thread(isDaemon = true) {
                server.accept().use { socket ->
                    socket.getInputStream().read()
                    cancelled.set(true)
                    try { socket.getInputStream().readBytes() } catch (_: java.io.IOException) { }
                }
            }
            val result = UmiraySessionAuth.httpsDetailedProbeViaProxy(
                "https://example.invalid/", 65536, totalTimeoutMs = 22000,
                proxyPortOverride = server.localPort, credsOverride = UmiraySessionAuth.generate(1),
                isCancelled = { cancelled.get() }
            )
            assertFalse(result.verified)
            assertEquals("cancelled", result.failureReason)
            assertTrue(result.elapsedMs < 2000)
        }
    }

    @Test(timeout = 3500)
    fun dohBudgetIncludesSlowConnectHeaders() {
        java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { server ->
            val accepted = java.util.concurrent.CountDownLatch(1)
            kotlin.concurrent.thread(isDaemon = true) {
                runCatching {
                    server.accept().use { socket ->
                        accepted.countDown()
                        repeat(40) {
                            socket.getOutputStream().write(65)
                            Thread.sleep(40)
                        }
                    }
                }
            }
            val started = System.nanoTime()
            assertNull(UmiraySessionAuth.httpsViaProbeProxy(
                "https://example.org/dns-query",
                credsOverride = UmiraySessionAuth.generate(1, probePort = server.localPort),
                totalBudgetMs = 250,
            ))
            assertEquals(0L, accepted.count)
            assertTrue("slow headers exceeded DoH budget", (System.nanoTime() - started) / 1_000_000 < 1000)
        }
    }
}
