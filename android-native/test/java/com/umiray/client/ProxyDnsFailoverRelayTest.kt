package com.umiray.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

class ProxyDnsFailoverRelayTest {

    private val adguard1 = DnsCandidate("adguard-doh", "AdGuard 94.140.14.14", "https", "94.140.14.14", 443, "/dns-query", isAdblock = true)
    private val adguard2 = DnsCandidate("adguard-doh-2", "AdGuard 94.140.15.15", "https", "94.140.15.15", 443, "/dns-query", isAdblock = true)
    private val cf1 = DnsCandidate("cf-doh", "Cloudflare 1.1.1.1", "https", "1.1.1.1", 443, "/dns-query", isAdblock = false)
    private val google = DnsCandidate("google-doh", "Google 8.8.8.8", "https", "8.8.8.8", 443, "/dns-query", isAdblock = false)

    private fun buildReply(query: ByteArray, ip: ByteArray = byteArrayOf(1, 2, 3, 4), flags: Int = 0x8180): ByteArray {
        val baos = ByteArrayOutputStream()
        val dos = DataOutputStream(baos)
        dos.write(query[0].toInt() and 0xFF)
        dos.write(query[1].toInt() and 0xFF)
        dos.writeShort(flags)
        dos.writeShort(1)
        val hasAns = (flags and 0x000F) == 0
        dos.writeShort(if (hasAns) 1 else 0)
        dos.writeShort(0)
        dos.writeShort(0)
        dos.write(query, 12, query.size - 12)
        if (hasAns) {
            dos.writeShort(0xC00C)
            dos.writeShort(1)
            dos.writeShort(1)
            dos.writeInt(60)
            dos.writeShort(4)
            dos.write(ip)
        }
        return baos.toByteArray()
    }

    @Test
    fun runtimeFilterFailureTransitionsToBackupFilterThenDegradedGeneralThenRecovers() {
        val fakeClock = AtomicLong(1_000L)
        val up = mutableMapOf(
            "adguard-doh" to true,
            "adguard-doh-2" to true,
            "cf-doh" to true,
            "google-doh" to true,
        )
        val queried = mutableListOf<String>()
        val events = mutableListOf<ProxyDnsRelayStatus>()

        val relay = ProxyDnsFailoverRelay(
            initialChain = ProxyDnsRelayChain(
                adblockEnabled = true,
                filteringCandidates = listOf(adguard1, adguard2),
                generalCandidates = listOf(cf1, google),
            ),
            transport = { cand, q, _, _ ->
                queried.add(cand.id)
                if (up[cand.id] == true) buildReply(q) else null
            },
            filterRecoveryCooldownMs = 10_000L,
            clockMs = { fakeClock.get() },
            onStatusChanged = { events.add(it) },
        )

        val q = DnsPacketCodec.buildQuery("example.org", 0x1122, 1)

        // 1. Нормальная работа: основной фильтрующий AdGuard #1
        assertNotNull(relay.resolveQuery(q))
        assertEquals("adguard-doh", relay.currentStatus().activeServerId)
        assertFalse(relay.currentStatus().adblockDegraded)

        // 2. Отказ уже работающего фильтра #1 -> переключение на резервный фильтр #2 без деградации!
        up["adguard-doh"] = false
        assertNotNull(relay.resolveQuery(q))
        assertEquals("adguard-doh-2", relay.currentStatus().activeServerId)
        assertFalse(relay.currentStatus().adblockDegraded)

        // 3. Отрицательный ответ NXDOMAIN от фильтра #2 НЕ считается отказом фильтра (D-020)!
        val nxRelay = ProxyDnsFailoverRelay(
            initialChain = ProxyDnsRelayChain(true, listOf(adguard1, adguard2), listOf(cf1)),
            transport = { cand, qq, _, _ ->
                if (cand.id == "adguard-doh") buildReply(qq, flags = 0x8183) else buildReply(qq)
            },
        )
        val nxResp = nxRelay.resolveQuery(q)
        assertNotNull(nxResp)
        assertEquals(3, DnsPacketCodec.validateResponse(q, nxResp!!).rcode)
        assertEquals("adguard-doh", nxRelay.currentStatus().activeServerId)
        assertFalse(nxRelay.currentStatus().adblockDegraded)
        nxRelay.close()

        // 4. Отказ обоих фильтров -> переход на обычный Proxy DNS (1.1.1.1) с отметкой частичной защиты (D-020)
        up["adguard-doh-2"] = false
        assertNotNull(relay.resolveQuery(q))
        assertEquals("cf-doh", relay.currentStatus().activeServerId)
        assertTrue(relay.currentStatus().adblockDegraded)

        // 5. Восстановление фильтра #1 после cooldown -> возврат к полной защите AdBlock
        up["adguard-doh"] = true
        fakeClock.addAndGet(15_000L)
        assertNotNull(relay.resolveQuery(q))
        assertEquals("adguard-doh", relay.currentStatus().activeServerId)
        assertFalse(relay.currentStatus().adblockDegraded)

        // 6. Отказ всех Proxy DNS -> возвращает null (UDP-релей отдаст SERVFAIL без утечки в Direct/bootstrap)
        up.keys.forEach { up[it] = false }
        assertNull(relay.resolveQuery(q))
        relay.close()
    }

    @Test
    fun disabledAdblockNeverQueriesFilteringCandidatesAndUdpRelayReturnsServfailOnTotalOutage() {
        val called = mutableListOf<String>()
        val relay = ProxyDnsFailoverRelay(
            initialChain = ProxyDnsRelayChain(
                adblockEnabled = false,
                filteringCandidates = listOf(adguard1, adguard2),
                generalCandidates = listOf(cf1, google),
            ),
            transport = { cand, _, _, _ ->
                called.add(cand.id)
                null // все Proxy DNS недоступны
            },
        )
        val port = relay.start()
        try {
            val q = DnsPacketCodec.buildQuery("blocked-check.example.org", 0x5566, 1)
            DatagramSocket().use { cli ->
                cli.soTimeout = 3000
                val addr = InetAddress.getByName("127.0.0.1")
                cli.send(DatagramPacket(q, q.size, addr, port))
                val buf = ByteArray(1024)
                val pkt = DatagramPacket(buf, buf.size)
                cli.receive(pkt)
                val resp = buf.copyOf(pkt.length)
                val parsed = DnsPacketCodec.validateResponse(q, resp)
                assertTrue(parsed.validPacket)
                assertEquals(2, parsed.rcode) // SERVFAIL
            }
            assertTrue("AdBlock OFF must NEVER query filtering servers: $called", called.none { it.startsWith("adguard") })
            assertEquals(listOf("cf-doh", "google-doh"), called)
        } finally {
            relay.close()
        }
    }

    @Test
    fun cancelTokenImmediatelyUnblocksBlockedUdpSocket() {
        val token = DnsCancelToken()
        val sock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        sock.soTimeout = 5000
        val unregister = token.register { sock.close() }
        val finished = CountDownLatch(1)
        val t0 = System.nanoTime()

        val reader = Thread {
            try {
                val buf = ByteArray(512)
                sock.receive(DatagramPacket(buf, buf.size))
            } catch (_: Exception) {
            } finally {
                unregister()
                finished.countDown()
            }
        }
        reader.start()
        Thread.sleep(60)
        token.cancel()
        assertTrue("socket receive must unblock immediately on cancel", finished.await(500, TimeUnit.MILLISECONDS))
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
        assertTrue("expected fast cancel (< 500ms), got ${elapsedMs}ms", elapsedMs < 500L)
    }

    @Test
    fun obsoleteReplyCannotReplaceNewChainOrReachClient() {
        val query = DnsPacketCodec.buildQuery("example.org", 0x1234, 1)
        lateinit var relay: ProxyDnsFailoverRelay
        relay = ProxyDnsFailoverRelay(
            initialChain = ProxyDnsRelayChain(true, listOf(adguard1), listOf(cf1), "wifi", "a"),
            transport = { _, q, _, _ ->
                relay.updateChain(ProxyDnsRelayChain(false, emptyList(), listOf(google), "lte", "b"))
                buildReply(q)
            },
        )
        try {
            assertNull(relay.resolveQuery(query))
            assertEquals(google.id, relay.currentStatus().activeServerId)
            assertFalse(relay.currentStatus().adblockEnabled)
        } finally {
            relay.close()
        }
    }

    @Test
    fun unknownNetworkOrNodeAndFutureTimestampDoNotMatchProxyCache() {
        val now = System.currentTimeMillis()
        val state = DnsState(
            proxyBest = DnsProbeResult(google, 20, 2, 2),
            proxyNodeId = "a", proxyNetworkKey = "wifi", proxyTestedAtMs = now,
        )
        assertTrue(UmirayDnsEngine.isProxyFresh(state, "wifi", "a"))
        assertFalse(UmirayDnsEngine.isProxyFresh(state, "", "a"))
        assertFalse(UmirayDnsEngine.isProxyFresh(state, "wifi", ""))
        assertFalse(UmirayDnsEngine.isProxyFresh(state.copy(proxyTestedAtMs = now + 60000), "wifi", "a"))
        assertEquals(cf1.id, UmirayDnsEngine.buildProxyRelayChain(state, "lte", "a", false).generalCandidates.first().id)
    }

    @Test
    fun lateAnswerAfterTotalBudgetDoesNotCommit() {
        val now = AtomicLong(100)
        val attempts = mutableListOf<Int>()
        val relay = ProxyDnsFailoverRelay(
            initialChain = ProxyDnsRelayChain(true, listOf(adguard1, adguard2), listOf(cf1, google)),
            transport = { candidate, q, timeout, _ ->
                attempts.add(timeout)
                now.addAndGet(timeout.toLong())
                if (candidate == cf1) buildReply(q) else null
            },
            clockMs = now::get,
        )
        try {
            assertNull(relay.resolveQuery(DnsPacketCodec.buildQuery("example.org", 0x1234, 1)))
            assertEquals(listOf(1500, 1500, 1500), attempts)
            assertEquals(adguard1.id, relay.currentStatus().activeServerId)
        } finally {
            relay.close()
        }
    }

    @Test(timeout = 3500)
    fun changingNetworkCancelsInFlightDohConnect() {
        val finished = CountDownLatch(1)
        java.net.ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val relay = ProxyDnsFailoverRelay(
                initialChain = ProxyDnsRelayChain(false, emptyList(), listOf(cf1), "wifi", "a"),
                transport = { candidate, q, timeout, token ->
                    UmirayDnsEngine.exchangeDoHViaProxyPort(
                        candidate, q, timeout, server.localPort, UmiraySessionAuth.generate(1), token
                    )
                },
            )
            val reply = java.util.concurrent.atomic.AtomicReference<ByteArray?>()
            val worker = kotlin.concurrent.thread(isDaemon = true) {
                reply.set(relay.resolveQuery(DnsPacketCodec.buildQuery("example.org", 0x1234, 1)))
                finished.countDown()
            }
            try {
                server.soTimeout = 1500
                server.accept().use { socket ->
                    socket.soTimeout = 1500
                    assertTrue(socket.getInputStream().bufferedReader().readLine().startsWith("CONNECT "))
                    relay.updateChain(ProxyDnsRelayChain(false, emptyList(), listOf(google), "lte", "a"))
                    assertTrue(finished.await(700, TimeUnit.MILLISECONDS))
                }
                assertNull(reply.get())
                assertEquals(google.id, relay.currentStatus().activeServerId)
            } finally {
                relay.close()
                worker.join(1000)
            }
        }
    }
}
