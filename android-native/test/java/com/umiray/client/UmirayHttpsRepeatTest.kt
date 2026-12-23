package com.umiray.client

import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class UmirayHttpsRepeatTest {
    private enum class Scenario { REUSE, ADVERTISED_CLOSE, EOF_ON_REPEAT, CANCEL, DEADLINE }

    @Test
    fun repeatUsesTheSameTlsConnection() {
        val dir = Files.createTempDirectory("umiray-repeat-tls")
        val previousContext = SSLContext.getDefault()
        val previousVerifier = HttpsURLConnection.getDefaultHostnameVerifier()
        try {
            val context = localhostContext(dir.resolve("localhost.p12"))
            SSLContext.setDefault(context)
            // JSSE already checks the localhost SAN during the handshake. The additional
            // Android verifier in the probe has a different default implementation on the JVM.
            HttpsURLConnection.setDefaultHostnameVerifier { host, session ->
                host == "localhost" && session.peerCertificates.isNotEmpty()
            }
            for (scenario in Scenario.values()) runScenario(context, scenario)
        } finally {
            SSLContext.setDefault(previousContext)
            HttpsURLConnection.setDefaultHostnameVerifier(previousVerifier)
            dir.toFile().deleteRecursively()
        }
    }

    private fun runScenario(context: SSLContext, scenario: Scenario) {
        val cancel = DnsCancelToken()
        val response = "HTTP/1.1 204 No Content\r\n"
        ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { listener ->
            val server = FutureTask {
                listener.accept().use { raw ->
                    raw.soTimeout = 4000
                    assertTrue(readHeaders(raw.getInputStream()).startsWith("CONNECT localhost:443 HTTP/1.1\r\n"))
                    raw.getOutputStream().write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                    val tls = context.socketFactory.createSocket(raw, "localhost", 443, true) as SSLSocket
                    tls.use {
                        tls.useClientMode = false
                        val input = tls.inputStream
                        val output = tls.outputStream
                        val first = readHeaders(input)
                        assertTrue(first.startsWith("GET /generate_204 HTTP/1.1\r\n"))
                        assertTrue(first.contains("Connection: keep-alive\r\n"))
                        val close = if (scenario == Scenario.ADVERTISED_CLOSE) "Connection: close\r\n" else ""
                        output.write((response + close + "\r\n").toByteArray())
                        output.flush()
                        if (scenario == Scenario.ADVERTISED_CLOSE) {
                            assertEquals(-1, input.read())
                        } else {
                            assertEquals(first, readHeaders(input))
                            when (scenario) {
                                Scenario.REUSE -> {
                                    output.write((response + "\r\n").toByteArray())
                                    output.flush()
                                }
                                Scenario.CANCEL -> cancel.cancel()
                                Scenario.DEADLINE -> {
                                    // Keep each idle interval below the repeat timeout while
                                    // withholding the end of the headers until the overall deadline.
                                    for (byte in response.toByteArray()) {
                                        try {
                                            output.write(byte.toInt())
                                            output.flush()
                                        } catch (_: java.io.IOException) {
                                            break
                                        }
                                        Thread.sleep(150)
                                    }
                                }
                                else -> Unit
                            }
                        }
                    }
                }
            }
            Thread(server, "repeat-tls-$scenario").apply { isDaemon = true }.start()
            val timeoutMs = if (scenario == Scenario.DEADLINE) 2000 else 4000
            val start = System.nanoTime()
            val result = UmiraySessionAuth.httpsDetailedProbeViaProxy(
                "https://localhost/generate_204", 0, expectedStatuses = 204..204,
                totalTimeoutMs = timeoutMs,
                credsOverride = SessionCredentials(1, "", "test", "test", probePort = listener.localPort),
                isCancelled = cancel::isCancelled, cancelToken = cancel, canRepeat204 = { true },
            )
            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
            if (scenario == Scenario.DEADLINE) {
                assertTrue("Probe returned before its deadline: ${elapsedMs} ms", elapsedMs >= timeoutMs - 20)
                assertTrue("Probe exceeded its deadline: ${elapsedMs} ms", elapsedMs < timeoutMs + 1000)
            }
            server.get(5, TimeUnit.SECONDS)
            listener.soTimeout = 50
            try {
                listener.accept().use { fail("Unexpected reconnect in $scenario") }
            } catch (_: SocketTimeoutException) {
                // Both requests must go through the sole accepted connection.
            }
            assertEquals(scenario.name, 204, result.httpStatus)
            assertNotNull(scenario.name, result.firstByteMs)
            assertEquals(scenario.name, scenario != Scenario.CANCEL, result.verified)
            assertEquals(scenario.name, scenario == Scenario.REUSE, result.repeatFirstByteMs != null)
            assertEquals(scenario.name, if (scenario == Scenario.CANCEL) "cancelled" else null, result.failureReason)
        }
    }

    private fun readHeaders(input: InputStream): String {
        val text = StringBuilder()
        while (!text.endsWith("\r\n\r\n")) {
            val byte = input.read()
            check(byte >= 0 && text.length < 4096) { "Incomplete HTTP headers: $text" }
            text.append(byte.toChar())
        }
        return text.toString()
    }

    private fun localhostContext(path: Path): SSLContext {
        val password = "test-only"
        val keytool = Path.of(System.getProperty("java.home"), "bin", "keytool")
        val process = ProcessBuilder(
            keytool.toString(), "-genkeypair", "-alias", "localhost", "-keyalg", "RSA",
            "-dname", "CN=localhost", "-ext", "SAN=dns:localhost", "-validity", "1",
            "-storetype", "PKCS12", "-keystore", path.toString(), "-storepass", password, "-noprompt",
        ).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().use { it.readText() }
        check(process.waitFor() == 0) { output }
        val store = KeyStore.getInstance("PKCS12")
        Files.newInputStream(path).use { store.load(it, password.toCharArray()) }
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        keys.init(store, password.toCharArray())
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        trust.init(store)
        return SSLContext.getInstance("TLS").apply { init(keys.keyManagers, trust.trustManagers, null) }
    }
}
