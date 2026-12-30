package com.umiray.client

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URI
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPOutputStream

class RulesetOtaUpdaterTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val verifyIn = RulesetVerifyIn(17897, "test-user", "test-password")
    private val site = RulesetStore.GEOSITE_FILE
    private val ip = RulesetStore.GEOIP_FILE
    private val manifestName = RulesetStore.MANIFEST_NAME
    private val assetNames = mapOf(site to "geosite-test.dat.gz", ip to "geoip-test.dat.gz")

    @Test
    fun requiresVerifyInEvenWhenForced() = withFixture {
        assertEquals("vpn_required", updater.check(true, true, null).status)
        assertEquals("vpn_required", updater.check(true, true, RulesetVerifyIn(0, "", "")).status)
        assertTrue(requests.isEmpty())
        assertEquals(null, history.read())
    }

    @Test
    fun mapsUnavailableLoopbackProxyToVpnRequired() = withFixture {
        val port = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        assertEquals("vpn_required", newUpdater(transport = VerifyInHttpsTransport)
            .check(true, false, RulesetVerifyIn(port, "test-user", "test-password")).status)
    }

    @Test
    fun usesAnAuthenticatedConnectToVerifyIn() = withFixture {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { proxy ->
            proxy.soTimeout = 5_000
            val pool = Executors.newSingleThreadExecutor()
            try {
                val headers = pool.submit<List<String>> {
                    proxy.accept().use { socket ->
                        socket.soTimeout = 5_000
                        val reader = socket.getInputStream().bufferedReader(Charsets.US_ASCII)
                        val request = generateSequence { reader.readLine() }.takeWhile(String::isNotEmpty).toList()
                        socket.getOutputStream().write(
                            "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".toByteArray(),
                        )
                        request
                    }
                }
                val endpoint = RulesetVerifyIn(proxy.localPort, "test-user", "test-password")
                assertEquals("vpn_required", newUpdater(transport = VerifyInHttpsTransport).check(true, false, endpoint).status)
                val sent = headers.get(5, TimeUnit.SECONDS)
                assertEquals("CONNECT github.com:443 HTTP/1.1", sent.first())
                val expected = Base64.getEncoder().encodeToString("test-user:test-password".toByteArray())
                assertTrue("Proxy-Authorization: Basic $expected" in sent)
            } finally {
                pool.shutdownNow()
            }
        }
    }

    @Test
    fun unchangedOrOlderSerialStopsAfterManifest() = withFixture {
        for (serial in listOf(1L, 2L)) {
            publish(serial, bundle("new", "198.51.100.0"))
            assertEquals("up_to_date", check())
            assertEquals(listOf(manifestName), requests)
            requests.clear()
        }
        assertActive(2L, baseline)
    }

    @Test
    fun downloadsOnlyChangedGeoIpAndInstallsSignedGeneration() = withFixture {
        val incoming = bundle("baseline", "198.51.100.0")
        publish(3, incoming)
        assertEquals("updated", check())
        assertEquals(listOf(manifestName, assetNames.getValue(ip)), requests)
        assertActive(3L, incoming)
        assertTrue(updater.status().hasTrustedKeys)
        assertEquals("updated", updater.status().lastStatus)
    }

    @Test
    fun downloadsBothChangedAssetsAndInstallsSignedGeneration() = withFixture {
        val incoming = bundle("new", "198.51.100.0")
        publish(3, incoming)
        assertEquals("updated", check())
        assertEquals(listOf(manifestName, assetNames.getValue(site), assetNames.getValue(ip)), requests)
        assertActive(3L, incoming)
    }

    @Test
    fun rejectsUnsignedUnknownKeyAndTamperedSignatureBeforeDownloading() = withFixture {
        val incoming = bundle("new", "198.51.100.0")
        for (serial in listOf(1L, 2L, 3L)) {
            publish(serial, incoming, signed = false)
            assertEquals("signature_missing", updater.check(false, true, verifyIn).status)
            publish(serial, incoming)
            RulesetStore.setTrustedOtaKeysForTesting(null)
            assertEquals("signature_untrusted", updater.check(false, true, verifyIn).status)
            assertFalse(updater.status().hasTrustedKeys)
            trustKey()
            val signed = responses.getValue(manifestName).body.decodeToString()
            val tampered = signed.replace(
                Regex("\"signature_b64\":\"[^\"]+\""),
                "\"signature_b64\":\"${Base64.getEncoder().encodeToString(ByteArray(64))}\"",
            )
            responses[manifestName] = RulesetOtaResponse(200, tampered.toByteArray())
            assertEquals("signature_invalid", updater.check(false, true, verifyIn).status)
        }
        publish(2, baseline)
        assertEquals("up_to_date", updater.check(false, true, verifyIn).status)
        assertEquals(List(10) { manifestName }, requests)
        assertActive(2L, baseline)
    }

    @Test
    fun restoresTrustedBackupBeforeReportingEqualSerialUpToDate() = withFixture {
        val backup = File(dir.parentFile, "${dir.name}.previous")
        dir.copyRecursively(backup)
        File(dir, site).writeBytes(byteArrayOf(1, 2, 3))
        val fallback = checkNotNull(RulesetStore.otaLocalGeneration(dir))
        assertFalse(fallback.activeValid)
        assertEquals(2L, fallback.serial)

        publish(2, baseline)
        assertEquals("up_to_date", check())
        assertEquals(listOf(manifestName), requests)
        assertTrue(checkNotNull(RulesetStore.otaLocalGeneration(dir)).activeValid)
        assertActive(2L, baseline)
    }

    @Test
    fun rejectsUnsafeAssetEvenWhenItWouldBeReused() = withFixture {
        val incoming = bundle("baseline", "198.51.100.0")
        for (asset in listOf("../bad.gz", "other..gz", "/bad.gz", "sub/file.gz", "a%2fb.gz", ".")) {
            publish(3, incoming, names = assetNames + (site to asset))
            assertEquals(asset, "invalid_asset", check())
        }
        assertEquals(List(6) { manifestName }, requests)
        assertActive(2L, baseline)
    }

    @Test
    fun followsOnlyTrustedHttpsRedirectsOnPort443() = withFixture {
        val rejected = listOf(
            "http://github.com/manifest",
            "https://evil.example.test/manifest",
            "https://release-assets.githubusercontent.com:8443/manifest",
            "https://127.0.0.1/manifest",
            "https://[::1]/manifest",
            "https://10.0.0.1/manifest",
        )
        for (location in rejected) {
            responses[manifestName] = RulesetOtaResponse(302, location = location)
            assertEquals(location, "invalid_redirect", check())
        }
        assertEquals(List(rejected.size) { manifestName }, requests)
        requests.clear()
        publish(2, baseline)
        responses["redirected"] = responses.getValue(manifestName)
        responses[manifestName] = RulesetOtaResponse(
            302, location = "https://release-assets.githubusercontent.com:443/redirected",
        )
        assertEquals("up_to_date", check())
        assertEquals(listOf(manifestName, "redirected"), requests)
    }

    @Test
    fun validatesBaseAndRedirectAgainstInjectedAllowlist() = withFixture {
        val custom = newUpdater(allowedHosts = setOf("github.com", "assets.example.test"))
        publish(2, baseline)
        responses["redirected"] = responses.getValue(manifestName)
        responses[manifestName] = RulesetOtaResponse(302, location = "https://assets.example.test/redirected")
        assertEquals("up_to_date", custom.check(true, true, verifyIn).status)
        assertEquals(listOf(manifestName, "redirected"), requests)
        requests.clear()
        val withoutBase = newUpdater(allowedHosts = setOf("assets.example.test"))
        assertEquals("invalid_base_url", withoutBase.check(true, true, verifyIn).status)
        assertTrue(requests.isEmpty())
    }

    @Test
    fun automaticBodyReadStopsWhenWifiBecomesMeteredAndForceIgnoresWifi() = withFixture {
        publish(2, baseline)
        val manifest = responses.getValue(manifestName).body
        val payload = manifest + ByteArray(32 * 1024) { ' '.code.toByte() }
        val bodies = listOf(
            "Content-Length: ${payload.size}\r\n" to payload,
            "Transfer-Encoding: chunked\r\n" to
                (payload.size.toString(16).toByteArray() + "\r\n".toByteArray() + payload + "\r\n0\r\n\r\n".toByteArray()),
            "" to payload,
        )
        for ((headers, body) in bodies) {
            var unmetered = true
            var reads = 0
            val streaming = newUpdater { _, request, limit ->
                val response = "HTTP/1.1 200 OK\r\n$headers\r\n".toByteArray() + body
                val input = object : ByteArrayInputStream(response) {
                    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                        reads++
                        unmetered = false
                        return super.read(buffer, offset, length)
                    }
                }
                VerifyInHttpsTransport.readResponse(input, limit, request)
            }
            assertEquals("wifi_required", streaming.check(false, true, verifyIn) { unmetered }.status)
            assertEquals(1, reads)
            assertEquals("up_to_date", streaming.check(true, false, verifyIn) { error("Unexpected Wi-Fi check") }.status)
            assertTrue(reads > 2)
            clock += RulesetOtaUpdater.DEFAULT_INTERVAL_MS
        }
    }

    @Test
    fun automaticBodyReadChecksWifiAfterEof() = withFixture {
        publish(2, baseline)
        var unmetered = true
        val streaming = newUpdater { _, request, limit ->
            val bytes = "HTTP/1.0 200 OK\r\n\r\n".toByteArray() + responses.getValue(manifestName).body
            val input = object : ByteArrayInputStream(bytes) {
                override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                    return super.read(buffer, offset, length).also { if (it == -1) unmetered = false }
                }
            }
            VerifyInHttpsTransport.readResponse(input, limit, request)
        }
        assertEquals("wifi_required", streaming.check(false, true, verifyIn) { unmetered }.status)
    }

    @Test
    fun rejectsMalformedHttpStatusLines() {
        val request = RulesetOtaRequest(verifyIn, { true }, System::nanoTime)
        for (line in listOf(
            "HTTP/2 200 OK\r\n", "OTHER 200 OK\r\n", "HTTP/1.1 0200 OK\r\n",
            "HTTP/1.1 +200 OK\r\n", "HTTP/1.1 20 OK\r\n", "HTTP/1.1 200 OK\n\r\n",
        )) {
            assertThrows(IOException::class.java) {
                VerifyInHttpsTransport.readResponse((line + "\r\n").byteInputStream(), 1024, request)
            }
        }
    }

    @Test
    fun sharesOneMonotonicDeadlineAcrossRedirectsAndAssets() = withFixture {
        publish(3, bundle("new", "198.51.100.0"))
        responses["redirected"] = responses.getValue(manifestName)
        responses[manifestName] = RulesetOtaResponse(302, location = "redirected")
        var elapsed = 0L
        val slow = newUpdater(nanoTime = { elapsed }) { uri, request, limit ->
            elapsed += TimeUnit.SECONDS.toNanos(60)
            transport.get(uri, request, limit)
        }
        assertEquals("deadline_exceeded", slow.check(true, true, verifyIn).status)
        assertEquals(listOf(manifestName, "redirected", assetNames.getValue(site)), requests)
        assertActive(2L, baseline)
    }

    @Test
    fun boundsManifestAndCompressedDownload() = withFixture {
        responses[manifestName] = RulesetOtaResponse(200, ByteArray(RulesetStore.MAX_MANIFEST_BYTES + 1))
        assertEquals("size_limit", check())
        publish(3, bundle("new", "198.51.100.0"))
        responses[assetNames.getValue(site)] = RulesetOtaResponse(200, ByteArray(RulesetOtaUpdater.MAX_COMPRESSED_BYTES + 1))
        assertEquals("size_limit", check())
        assertActive(2L, baseline)
    }

    @Test
    fun rejectsGzipBombAndHashMismatchBeforeInstalling() = withFixture {
        val incoming = bundle("new", "198.51.100.0")
        val bomb = ByteArrayOutputStream().apply {
            GZIPOutputStream(this).use { gzip ->
                val zeros = ByteArray(1024 * 1024)
                repeat(32) { gzip.write(zeros) }
                gzip.write(0)
            }
        }.toByteArray()
        publish(3, incoming, compressed = mapOf(site to bomb))
        assertEquals("size_limit", check())
        publish(3, incoming, compressed = mapOf(site to gzip(baseline.getValue(site))))
        assertEquals("hash_mismatch", check())
        assertActive(2L, baseline)
    }

    @Test
    fun rechecksTheBytesReusedFromActiveGeneration() = withFixture {
        // Сначала загружается новый geosite. Пока он в пути, сменившийся geoip нельзя переиспользовать.
        publish(3, bundle("new", "192.0.2.0"))
        val corrupt = byteArrayOf(1, 2, 3)
        val changed = newUpdater { uri, endpoint, limit ->
            if (uri.path.endsWith(assetNames.getValue(site))) File(dir, ip).writeBytes(corrupt)
            transport.get(uri, endpoint, limit)
        }
        assertEquals("hash_mismatch", changed.check(true, true, verifyIn).status)
        assertEquals(listOf(manifestName, assetNames.getValue(site)), requests)
        assertArrayEquals(baseline.getValue(site), File(dir, site).readBytes())
    }

    @Test
    fun throttlesAutomaticAttemptsAcrossInstancesAndForceBypassesWifiAndInterval() = withFixture {
        // Ошибка скачивания также учитывается в 72-часовом интервале.
        responses[manifestName] = RulesetOtaResponse(503)
        assertEquals("wifi_required", updater.check(false, false, verifyIn).status)
        assertEquals("http_error", updater.check(false, true, verifyIn).status)
        clock += RulesetOtaUpdater.DEFAULT_INTERVAL_MS - 1
        val recreated = newUpdater()
        assertEquals("throttled", recreated.check(false, true, verifyIn).status)
        clock++
        publish(2, baseline)
        assertEquals("up_to_date", recreated.check(false, true, verifyIn).status)
        assertEquals("up_to_date", recreated.check(true, false, verifyIn).status)
        assertEquals(3, requests.size)
        assertEquals(clock, recreated.status().lastCheckAtMs)
    }

    @Test
    fun rejectsParallelChecksAndReleasesGuardAfterCompletion() = withFixture {
        publish(2, baseline)
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val concurrent = newUpdater { uri, endpoint, limit ->
            started.countDown()
            check(release.await(5, TimeUnit.SECONDS))
            transport.get(uri, endpoint, limit)
        }
        val pool = Executors.newSingleThreadExecutor()
        try {
            val first = pool.submit<String> { concurrent.check(true, true, verifyIn).status }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            assertEquals("in_progress", concurrent.check(true, true, verifyIn).status)
            release.countDown()
            assertEquals("up_to_date", first.get(5, TimeUnit.SECONDS))
            assertEquals("up_to_date", concurrent.check(true, true, verifyIn).status)
            assertEquals(2, requests.size)
        } finally {
            release.countDown()
            pool.shutdownNow()
        }
    }

    @Test
    fun revokedSessionCannotInstallOrFollowRedirect() = withFixture {
        val session = RulesetVerifyIn(17897, "test-user", "test-password")
        publish(3, bundle("new", "198.51.100.0"))
        val cancel = newUpdater { uri, _, _ ->
            session.revoked.cancel()
            responses.getValue(uri.path.substringAfterLast('/'))
        }
        assertEquals("vpn_required", cancel.check(true, true, session).status)
        assertActive(2L, baseline)
    }

    private fun withFixture(block: Fixture.() -> Unit) {
        try {
            Fixture(tmp.newFolder()).block()
        } finally {
            RulesetStore.setTrustedOtaKeysForTesting(null)
        }
    }

    private inner class Fixture(val dir: File) {
        val baseline = bundle("baseline", "192.0.2.0")
        private val key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        private val spki = key.public.encoded
        private val keyId = RulesetStore.sha256Hex(spki)
        var clock = 123_000L
        val history = object : RulesetOtaHistory {
            @Volatile private var last: RulesetOtaAttempt? = null
            override fun read(): RulesetOtaAttempt? = last
            override fun write(attempt: RulesetOtaAttempt) { last = attempt }
        }
        val responses = mutableMapOf<String, RulesetOtaResponse>()
        val requests = mutableListOf<String>()
        val transport = RulesetOtaTransport { uri: URI, endpoint, _ ->
            assertTrue(endpoint.verifyIn === verifyIn)
            assertEquals("https", uri.scheme)
            val name = uri.path.substringAfterLast('/')
            requests += name
            responses.getValue(name)
        }
        val updater = newUpdater()

        init {
            trustKey()
            val report = RulesetStore.syncRulesets(baseline, manifest(2, baseline), dir)
            assertTrue(report.errors.toString(), report.errors.isEmpty())
        }

        fun trustKey() = RulesetStore.setTrustedOtaKeysForTesting(mapOf(keyId to spki))

        fun newUpdater(
            allowedHosts: Set<String> = RulesetOtaUpdater.DEFAULT_ALLOWED_HOSTS,
            nanoTime: () -> Long = System::nanoTime,
            transport: RulesetOtaTransport = this.transport,
        ) = RulesetOtaUpdater(dir, history, transport, nowMs = { clock }, allowedHosts = allowedHosts, nanoTime = nanoTime)

        fun check() = updater.check(true, true, verifyIn).status

        fun publish(
            serial: Long,
            files: Map<String, ByteArray>,
            signed: Boolean = true,
            names: Map<String, String> = assetNames,
            compressed: Map<String, ByteArray> = emptyMap(),
        ) {
            val assets = files.mapValues { (name, raw) ->
                val payload = compressed[name] ?: gzip(raw)
                val asset = names.getValue(name)
                responses[asset] = RulesetOtaResponse(200, payload)
                mapOf("asset" to asset, "sha256" to RulesetStore.sha256Hex(payload))
            }
            val extra = mutableMapOf<String, Any>("gz_files" to assets)
            if (signed) {
                extra["signature_alg"] = "Ed25519"
                extra["key_id"] = keyId
                val signature = Signature.getInstance("Ed25519").run {
                    initSign(key.private)
                    update(RulesetStore.canonicalManifestPayload(manifest(serial, files, extra)))
                    sign()
                }
                extra["signature_b64"] = Base64.getEncoder().encodeToString(signature)
            }
            responses[manifestName] = RulesetOtaResponse(200, manifest(serial, files, extra).toByteArray())
        }

        fun assertActive(serial: Long, files: Map<String, ByteArray>) {
            assertEquals(serial, updater.status().serial)
            for ((name, data) in files) assertArrayEquals(data, File(dir, name).readBytes())
        }
    }

    private fun bundle(label: String, prefix: String): Map<String, ByteArray> {
        val sites = RulesetStore.CATALOG_IDS.filter { it != "geoip:ru" }.associate {
            code(it).uppercase() to listOf("domain:$label-${code(it)}.example")
        }
        val ips = mapOf("RU" to listOf(GeoSiteReaderTest.ipv4(prefix) to 24))
        return mapOf(site to GeoSiteReaderTest.encodeGeoSiteList(sites), ip to GeoSiteReaderTest.encodeGeoIpList(ips))
    }

    private fun manifest(
        serial: Long,
        files: Map<String, ByteArray>,
        extra: Map<String, Any> = emptyMap(),
    ): String {
        val tags = RulesetStore.CATALOG_IDS.associateWith { id ->
            if (id == "geoip:ru") mapOf("domains" to 0L, "ips" to 1L, "geoip" to "ru")
            else mapOf("domains" to 1L, "ips" to 0L, "geosite" to code(id))
        }
        return StrictJson.stringifyCanonical(
            mapOf(
                "version" to RulesetStore.MANIFEST_VERSION.toLong(),
                "serial" to serial,
                "files" to files.mapValues { RulesetStore.sha256Hex(it.value) },
                "tags" to tags,
            ) + extra,
        )
    }

    private fun code(id: String): String =
        if (id.startsWith("qd:")) "qd-${id.substringAfter(':')}" else id.substringAfter(':')

    private fun gzip(bytes: ByteArray): ByteArray = ByteArrayOutputStream().apply {
        GZIPOutputStream(this).use { it.write(bytes) }
    }.toByteArray()
}
