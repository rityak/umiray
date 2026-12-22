package com.umiray.client

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsProfilesTest {
    private val yandex = DnsCandidate("yandex-udp", "Yandex", "udp", "77.88.8.8", 53, isAdblock = false)
    private val nsdi = DnsCandidate("nsdi-udp", "НСДИ", "udp", "195.208.4.1", 53, isAdblock = false)
    private val cf = DnsCandidate("cf-doh", "Cloudflare", "https", "1.1.1.1", 443, "/dns-query", isAdblock = false)
    private val adg = DnsCandidate("adguard-doh", "AdGuard", "https", "94.140.14.14", 443, "/dns-query", isAdblock = true)

    private fun res(cand: DnsCandidate, ms: Int, ok: Int = 2, total: Int = 2) =
        DnsProbeResult(cand, ms, ok, total)

    @Test
    fun cleanInstallExposesEmptyWifiAndCellularProfiles() {
        val state = DnsState()
        val json = state.toJson()
        val profiles = json.getJSONObject("direct_profiles")
        assertTrue(profiles.has("wifi"))
        assertTrue(profiles.has("cellular"))
        assertEquals(0, profiles.getJSONObject("wifi").getJSONArray("ranked").length())
        assertEquals(0, profiles.getJSONObject("cellular").getJSONArray("ranked").length())
        assertFalse(UmirayDnsEngine.isDirectFresh(state, "wifi:wlan0:home", "wifi", 1_000_000L))
        assertFalse(UmirayDnsEngine.isDirectFresh(state, "cell:rmnet0:lte", "cellular", 1_000_000L))
        assertNull(UmirayDnsEngine.validDirectWinner(state, "wifi:wlan0:home", "wifi", 1_000_000L))
    }

    @Test
    fun wifiAndCellularProfilesAreIndependentAndSurviveTransitionsAndPersistence() {
        val t0 = 1_700_000_000_000L
        var st = DnsState()
        st = UmirayDnsEngine.applyDirectProbeSuccess(
            st, "wifi:wlan0:home", "wifi", listOf(res(yandex, 12)), t0
        )
        st = UmirayDnsEngine.applyDirectProbeSuccess(
            st, "cell:rmnet0:lte", "cellular", listOf(res(nsdi, 28)), t0 + 5_000L
        )
        val roundTripped = DnsState.fromJson(JSONObject(st.toJson().toString()), t0 + 10_000L)
        assertEquals("yandex-udp", UmirayDnsEngine.validDirectWinner(roundTripped, "wifi:wlan0:home", "wifi", t0 + 10_000L)?.id)
        assertEquals("nsdi-udp", UmirayDnsEngine.validDirectWinner(roundTripped, "cell:rmnet0:lte", "cellular", t0 + 10_000L)?.id)
        // Wi-Fi -> LTE -> Wi-Fi: возврат к сохранённому Wi-Fi профилю не требует повторного замера
        assertFalse(UmirayDnsEngine.needsDirectRefresh(roundTripped, "wifi:wlan0:home", "wifi", t0 + 60_000L))
        assertFalse(UmirayDnsEngine.needsDirectRefresh(roundTripped, "cell:rmnet0:lte", "cellular", t0 + 60_000L))
    }

    @Test
    fun controlledClockEnforces12h24h7dPoliciesEmptyProbeAndBackoff() {
        val t0 = 1_700_000_000_000L
        var st = UmirayDnsEngine.applyDirectProbeSuccess(
            DnsState(), "wifi:wlan0:home", "wifi", listOf(res(yandex, 10)), t0
        )
        val h12 = UmirayDnsEngine.DIRECT_REFRESH_INTERVAL_MS
        val h24 = UmirayDnsEngine.DIRECT_MAX_AGE_MS
        val d7 = UmirayDnsEngine.PROXY_MAX_AGE_MS

        assertFalse(UmirayDnsEngine.needsDirectRefresh(st, "wifi:wlan0:home", "wifi", t0 + h12 - 1))
        assertTrue(UmirayDnsEngine.isDirectFresh(st, "wifi:wlan0:home", "wifi", t0 + h12))
        assertTrue(UmirayDnsEngine.needsDirectRefresh(st, "wifi:wlan0:home", "wifi", t0 + h12))
        assertTrue(UmirayDnsEngine.isDirectFresh(st, "wifi:wlan0:home", "wifi", t0 + h24 - 1))
        assertFalse(UmirayDnsEngine.isDirectFresh(st, "wifi:wlan0:home", "wifi", t0 + h24))

        // Пустой провал НЕ продлевает testedAtMs и включает экспоненциальный backoff 5м -> 10м -> 20м -> 40м -> 60м
        st = UmirayDnsEngine.applyDirectProbeFailure(st, "wifi:wlan0:home", "wifi", t0 + h12)
        assertEquals(t0, st.directProfiles["wifi"]!!.testedAtMs)
        assertEquals(1, st.directProfiles["wifi"]!!.consecutiveFailures)
        assertFalse(UmirayDnsEngine.needsDirectRefresh(st, "wifi:wlan0:home", "wifi", t0 + h12 + 4 * 60_000L))
        assertTrue(UmirayDnsEngine.needsDirectRefresh(st, "wifi:wlan0:home", "wifi", t0 + h12 + 5 * 60_000L))
        assertEquals(5 * 60_000L, UmirayDnsEngine.failureBackoffMs(1))
        assertEquals(10 * 60_000L, UmirayDnsEngine.failureBackoffMs(2))
        assertEquals(20 * 60_000L, UmirayDnsEngine.failureBackoffMs(3))
        assertEquals(40 * 60_000L, UmirayDnsEngine.failureBackoffMs(4))
        assertEquals(60 * 60_000L, UmirayDnsEngine.failureBackoffMs(5))
        assertEquals(60 * 60_000L, UmirayDnsEngine.failureBackoffMs(9))

        // Proxy DNS: 24h refresh, 7d max age, backoff on empty probe
        var pst = UmirayDnsEngine.applyProxyProbeSuccess(
            st, "wifi:wlan0:home", "node-a", listOf(res(cf, 45), res(adg, 52)), t0
        )
        assertFalse(UmirayDnsEngine.needsProxyRefresh(pst, "wifi:wlan0:home", "node-a", t0 + h24 - 1))
        assertTrue(UmirayDnsEngine.needsProxyRefresh(pst, "wifi:wlan0:home", "node-a", t0 + h24))
        assertTrue(UmirayDnsEngine.isProxyFresh(pst, "wifi:wlan0:home", "node-a", t0 + d7 - 1))
        assertFalse(UmirayDnsEngine.isProxyFresh(pst, "wifi:wlan0:home", "node-a", t0 + d7))

        pst = UmirayDnsEngine.applyProxyProbeFailure(pst, "wifi:wlan0:home", "node-a", t0 + h24)
        assertEquals(t0, pst.proxyTestedAtMs)
        assertFalse(UmirayDnsEngine.needsProxyRefresh(pst, "wifi:wlan0:home", "node-a", t0 + h24 + 4 * 60_000L))
        assertTrue(UmirayDnsEngine.needsProxyRefresh(pst, "wifi:wlan0:home", "node-a", t0 + h24 + 5 * 60_000L))
    }

    @Test
    fun midProbeProxyNodeSwitchDiscardsLateResult() {
        val t0 = 1_700_000_000_000L
        val base = UmirayDnsEngine.applyProxyProbeSuccess(
            DnsState(), "wifi:wlan0:home", "node-b", listOf(res(cf, 30)), t0
        )
        val afterDiscarded = UmirayDnsEngine.applyProxyProbeSuccess(
            prev = base,
            networkKey = "wifi:wlan0:home",
            activeNodeId = "node-a",
            results = listOf(res(adg, 99)),
            nowMs = t0 + 1_000L,
            isStillValid = false,
        )
        assertEquals("node-b", afterDiscarded.proxyNodeId)
        assertEquals(t0, afterDiscarded.proxyTestedAtMs)
        assertNull(afterDiscarded.proxyAdblockBest)
        assertNotNull(afterDiscarded.proxyBest)
    }

    @Test
    fun legacyMigrationAcceptsFreshKnownPrefixAndRejectsStaleOrUnknown() {
        val now = 1_700_000_000_000L
        val legacyArr = JSONArray().put(res(yandex, 15).toJson())

        val freshWifi = JSONObject()
            .put("direct_ranked", legacyArr)
            .put("direct_tested_at_ms", now - 3600_000L)
            .put("direct_network_key", "wifi:wlan0:abc")
        val migratedWifi = DnsState.fromJson(freshWifi, now)
        assertEquals(1, migratedWifi.directProfiles["wifi"]!!.ranked.size)
        assertEquals(0, migratedWifi.directProfiles["cellular"]!!.ranked.size)

        val staleCell = JSONObject()
            .put("direct_ranked", legacyArr)
            .put("direct_tested_at_ms", now - UmirayDnsEngine.DIRECT_MAX_AGE_MS - 1000L)
            .put("direct_network_key", "cell:rmnet0:abc")
        val migratedStale = DnsState.fromJson(staleCell, now)
        assertEquals(0, migratedStale.directProfiles["cellular"]!!.ranked.size)

        val unknownPrefix = JSONObject()
            .put("direct_ranked", legacyArr)
            .put("direct_tested_at_ms", now - 1000L)
            .put("direct_network_key", "net:tun0:xyz")
        val migratedUnknown = DnsState.fromJson(unknownPrefix, now)
        assertEquals(0, migratedUnknown.directProfiles["wifi"]!!.ranked.size)
        assertEquals(0, migratedUnknown.directProfiles["cellular"]!!.ranked.size)
    }
}
