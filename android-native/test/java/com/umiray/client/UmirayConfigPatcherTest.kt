package com.umiray.client

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UmirayConfigPatcherTest {

    private fun sampleBaseConfig(defaultDirect: Boolean, adblock: Boolean): String {
        val dnsRules = JSONArray()
        val routeRules = JSONArray()
            .put(JSONObject().put("action", "sniff"))
            .put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
            .put(JSONObject().put("inbound", JSONArray().put("probe-in")).put("action", "route").put("outbound", "probe_sel"))
        val ruleSets = JSONArray()

        if (adblock) {
            dnsRules.put(
                JSONObject()
                    .put("rule_set", JSONArray().put("rs_geosite_category_ads_all"))
                    .put("action", "reject")
            )
            routeRules.put(
                JSONObject()
                    .put("rule_set", JSONArray().put("rs_geosite_category_ads_all"))
                    .put("action", "reject")
            )
            ruleSets.put(
                JSONObject()
                    .put("type", "local")
                    .put("tag", "rs_geosite_category_ads_all")
                    .put("format", "binary")
                    .put("path", "/tmp/rs_geosite_category_ads_all.srs")
            )
        }
        dnsRules.put(
            JSONObject()
                .put("rule_set", JSONArray().put("rs_qd_ai"))
                .put("server", "proxy-dns")
        )
        routeRules.put(
            JSONObject()
                .put("rule_set", JSONArray().put("rs_qd_ai"))
                .put("action", "route")
                .put("outbound", "smart_auto")
        )

        return JSONObject()
            .put("log", JSONObject().put("level", "info"))
            .put(
                "dns",
                JSONObject()
                    .put(
                        "servers",
                        JSONArray()
                            .put(JSONObject().put("tag", "bootstrap").put("type", "local"))
                            .put(JSONObject().put("tag", "direct-dns").put("type", "local"))
                            .put(
                                JSONObject()
                                    .put("tag", "proxy-dns")
                                    .put("type", "https")
                                    .put("server", "1.1.1.1")
                                    .put("path", "/dns-query")
                                    .put("detour", "smart_auto")
                            )
                    )
                    .put("rules", dnsRules)
                    .put("final", if (defaultDirect) "direct-dns" else "proxy-dns")
            )
            .put(
                "inbounds",
                JSONArray()
                    .put(JSONObject().put("type", "mixed").put("tag", "mixed-in").put("listen", "0.0.0.0").put("listen_port", 2080))
                    .put(JSONObject().put("type", "http").put("tag", "probe-in").put("listen", "127.0.0.1").put("listen_port", 17899))
            )
            .put("outbounds", JSONArray().put(JSONObject().put("type", "direct").put("tag", "direct")))
            .put(
                "route",
                JSONObject()
                    .put("rules", routeRules)
                    .put("rule_set", ruleSets)
                    .put("final", if (defaultDirect) "direct" else "smart_auto")
            )
            .put("experimental", JSONObject().put("clash_api", JSONObject().put("external_controller", "127.0.0.1:9097")))
            .toString()
    }

    private val yandex = DnsCandidate("yandex-udp", "Yandex 77.88.8.8", "udp", "77.88.8.8", 53, isAdblock = false)
    private val cf = DnsCandidate("cf-doh", "Cloudflare 1.1.1.1", "https", "1.1.1.1", 443, "/dns-query", isAdblock = false)
    private val google = DnsCandidate("google-doh", "Google 8.8.8.8", "https", "8.8.8.8", 443, "/dns-query", isAdblock = false)
    private val adguard = DnsCandidate("adguard-doh", "AdGuard 94.140.14.14", "https", "94.140.14.14", 443, "/dns-query", isAdblock = true)

    @Test
    fun exposesEffectiveDirectDnsEndpointForReloadComparison() {
        val input = AndroidConfigPatchInput(
            sampleBaseConfig(false, false), false, false, emptyList(), "self",
            yandex, cf, null, null, "session", "probe", "password",
        )
        val original = UmirayConfigPatcher.patchConfig(input)
        val renamed = yandex.copy(id = "wifi-dns", label = "Wi-Fi DNS", path = "/ignored-for-udp")
        val changed = yandex.copy(port = 5353)

        assertEquals(DirectDnsEndpoint("udp", yandex.host, 53, null), original.directDnsEndpoint)
        assertEquals(original.directDnsEndpoint, DirectDnsEndpoint.from(renamed))
        assertFalse(original.directDnsEndpoint == DirectDnsEndpoint.from(changed))

        val alternateDoh = cf.copy(path = "/alternate")
        val patchedDoh = UmirayConfigPatcher.patchConfig(input.copy(directWinner = alternateDoh))
        val servers = JSONObject(patchedDoh.configJson).getJSONObject("dns").getJSONArray("servers")
        assertEquals(DirectDnsEndpoint("https", cf.host, 443, "/alternate"), patchedDoh.directDnsEndpoint)
        assertEquals("/alternate", servers.getJSONObject(1).getString("path"))
        assertFalse(DirectDnsEndpoint.from(cf) == patchedDoh.directDnsEndpoint)
        assertEquals(null, UmirayConfigPatcher.patchConfig(input.copy(directWinner = adguard)).directDnsEndpoint)
    }

    @Test
    fun verifiesLiveSelectorEvenWhenDomainOrDefaultWouldGoDirect() {
        for (direct in listOf(false, true)) {
            val base = JSONObject(sampleBaseConfig(direct, true))
            base.getJSONObject("route").getJSONArray("rules").put(
                JSONObject().put("domain", "speed.cloudflare.com").put("outbound", "direct"))
            val input = AndroidConfigPatchInput(
                base.toString(), true, direct, listOf("app.vpn"), "self",
                yandex, cf, adguard, null, "session", "probe", "password",
                proxyDnsRelayPort = 18888, verifyPort = 17896,
            )
            val cfg = JSONObject(UmirayConfigPatcher.patchConfig(input).configJson)
            val ins = cfg.getJSONArray("inbounds")
            val verify = (0 until ins.length()).map { ins.getJSONObject(it) }
                .single { it.getString("tag") == "verify-in" }
            assertEquals("127.0.0.1", verify.getString("listen"))
            assertEquals(17896, verify.getInt("listen_port"))
            assertEquals("password", verify.getJSONArray("users").getJSONObject(0).getString("password"))
            val first = cfg.getJSONObject("route").getJSONArray("rules").getJSONObject(0)
            assertEquals("verify-in", first.getJSONArray("inbound").getString(0))
            assertEquals("smart_auto", first.getString("outbound"))
            assertTrue(runCatching { UmirayConfigPatcher.patchConfig(input.copy(verifyPort = 2080)) }.isFailure)
        }
    }

    @Test
    fun selectsAdguardWhenAdblockExplicitlyEnabledAndNeverWhenDisabled() {
        // AdBlock ON -> picks AdGuard even though tag has underscores (rs_geosite_category_ads_all)
        val outOn = UmirayConfigPatcher.patchConfig(
            AndroidConfigPatchInput(
                baseConfigJson = sampleBaseConfig(defaultDirect = false, adblock = true),
                adblockEnabled = true,
                defaultDirect = false,
                vpnPackages = emptyList(),
                selfPackageName = "com.umiray.client",
                directWinner = yandex,
                proxyWinnerGeneral = google,
                proxyWinnerAdblock = adguard,
                boxLogPath = "/tmp/box.log",
                clashSecret = "secret123",
                proxyUser = "u1",
                proxyPass = "p1",
            )
        )
        assertFalse(outOn.adblockDnsDegraded)
        val cfgOn = JSONObject(outOn.configJson)
        val serversOn = cfgOn.getJSONObject("dns").getJSONArray("servers")
        assertEquals("local", serversOn.getJSONObject(0).getString("type")) // bootstrap stays local
        assertEquals("77.88.8.8", serversOn.getJSONObject(1).getString("server")) // direct-dns separated
        assertEquals("94.140.14.14", serversOn.getJSONObject(2).getString("server")) // AdGuard active!

        // AdBlock OFF -> MUST NEVER pick AdGuard, even if proxyWinnerAdblock is passed
        val outOff = UmirayConfigPatcher.patchConfig(
            AndroidConfigPatchInput(
                baseConfigJson = sampleBaseConfig(defaultDirect = false, adblock = false),
                adblockEnabled = false,
                defaultDirect = false,
                vpnPackages = emptyList(),
                selfPackageName = "com.umiray.client",
                directWinner = adguard, // filtering candidate must be ignored for Direct!
                proxyWinnerGeneral = google,
                proxyWinnerAdblock = adguard,
                boxLogPath = "/tmp/box.log",
                clashSecret = "secret123",
                proxyUser = "u1",
                proxyPass = "p1",
            )
        )
        val cfgOff = JSONObject(outOff.configJson)
        val serversOff = cfgOff.getJSONObject("dns").getJSONArray("servers")
        assertEquals("local", serversOff.getJSONObject(1).getString("type")) // AdGuard rejected for Direct
        assertEquals("8.8.8.8", serversOff.getJSONObject(2).getString("server")) // Non-filtering Google

        // AdBlock ON with no filtering DNS -> degraded flag set, keeps non-filtering Proxy DNS (not Direct)
        val outDeg = UmirayConfigPatcher.patchConfig(
            AndroidConfigPatchInput(
                baseConfigJson = sampleBaseConfig(defaultDirect = false, adblock = true),
                adblockEnabled = true,
                defaultDirect = false,
                vpnPackages = emptyList(),
                selfPackageName = "com.umiray.client",
                directWinner = yandex,
                proxyWinnerGeneral = cf,
                proxyWinnerAdblock = null,
                boxLogPath = "/tmp/box.log",
                clashSecret = "secret123",
                proxyUser = "u1",
                proxyPass = "p1",
            )
        )
        assertTrue(outDeg.adblockDnsDegraded)
        assertEquals("1.1.1.1", JSONObject(outDeg.configJson).getJSONObject("dns").getJSONArray("servers").getJSONObject(2).getString("server"))
    }

    @Test
    fun invertedDirectPlacesAdblockBeforePackageRulesAndProtectsLocalEndpoints() {
        val out = UmirayConfigPatcher.patchConfig(
            AndroidConfigPatchInput(
                baseConfigJson = sampleBaseConfig(defaultDirect = true, adblock = true),
                adblockEnabled = true,
                defaultDirect = true,
                vpnPackages = listOf("org.telegram.messenger", "com.umiray.client", "com.google.android.youtube"),
                selfPackageName = "com.umiray.client",
                directWinner = yandex,
                proxyWinnerGeneral = cf,
                proxyWinnerAdblock = adguard,
                boxLogPath = "/tmp/box.log",
                clashSecret = "tok-abc",
                proxyUser = "usr-x",
                proxyPass = "pwd-y",
            )
        )
        assertTrue(out.useConnectionOwnerLookup)
        val cfg = JSONObject(out.configJson)

        // Log level downgraded from info to warn to avoid domain logging
        assertEquals("warn", cfg.getJSONObject("log").getString("level"))

        // Clash API has secret; mixed-in forced to 127.0.0.1 and both inbounds require Basic auth
        assertEquals("tok-abc", cfg.getJSONObject("experimental").getJSONObject("clash_api").getString("secret"))
        val inbounds = cfg.getJSONArray("inbounds")
        for (i in 0 until inbounds.length()) {
            val inb = inbounds.getJSONObject(i)
            assertEquals("127.0.0.1", inb.getString("listen"))
            assertEquals("usr-x", inb.getJSONArray("users").getJSONObject(0).getString("username"))
            assertEquals("pwd-y", inb.getJSONArray("users").getJSONObject(0).getString("password"))
        }

        // DNS rules: AdBlock reject MUST be index 0, package_name MUST be AFTER reject (index 1)
        val dnsRules = cfg.getJSONObject("dns").getJSONArray("rules")
        assertEquals("reject", dnsRules.getJSONObject(0).getString("action"))
        assertTrue(dnsRules.getJSONObject(1).has("package_name"))
        assertEquals("proxy-dns", dnsRules.getJSONObject(1).getString("server"))
        // Self package excluded
        assertEquals(2, dnsRules.getJSONObject(1).getJSONArray("package_name").length())

        // Route rules: reject MUST precede package_name
        val routeRules = cfg.getJSONObject("route").getJSONArray("rules")
        val rejectIdx = (0 until routeRules.length()).first { routeRules.getJSONObject(it).optString("action") == "reject" }
        val pkgIdx = (0 until routeRules.length()).first { routeRules.getJSONObject(it).has("package_name") }
        assertTrue("reject ($rejectIdx) must come before package_name ($pkgIdx)", rejectIdx < pkgIdx)
        assertEquals("smart_auto", routeRules.getJSONObject(pkgIdx).getString("outbound"))
        assertEquals(64, out.patchedConfigSha256.length)
    }

    @Test
    fun wiresProxyDnsRelayWithDedicatedAuthenticatedDnsInOutboundAndComputesPostPatchHash() {
        val base = sampleBaseConfig(defaultDirect = true, adblock = true)
        val out = UmirayConfigPatcher.patchConfig(
            AndroidConfigPatchInput(
                baseConfigJson = base,
                adblockEnabled = true,
                defaultDirect = true,
                vpnPackages = listOf("org.telegram.messenger"),
                selfPackageName = "com.umiray.client",
                directWinner = yandex,
                proxyWinnerGeneral = cf,
                proxyWinnerAdblock = adguard,
                boxLogPath = "/tmp/box.log",
                clashSecret = "tok-relay",
                proxyUser = "usr-r",
                proxyPass = "pwd-r",
                proxyDnsRelayPort = 41234,
                dnsInPort = 17898,
            )
        )
        val cfg = JSONObject(out.configJson)
        val servers = cfg.getJSONObject("dns").getJSONArray("servers")
        val proxyDns = (0 until servers.length())
            .map { servers.getJSONObject(it) }
            .first { it.getString("tag") == "proxy-dns" }
        assertEquals("udp", proxyDns.getString("type"))
        assertEquals("127.0.0.1", proxyDns.getString("server"))
        assertEquals(41234, proxyDns.getInt("server_port"))
        assertFalse(proxyDns.has("detour"))

        val inbounds = cfg.getJSONArray("inbounds")
        val dnsIn = (0 until inbounds.length())
            .map { inbounds.getJSONObject(it) }
            .first { it.getString("tag") == "dns-in" }
        assertEquals("127.0.0.1", dnsIn.getString("listen"))
        assertEquals(17898, dnsIn.getInt("listen_port"))
        assertEquals("usr-r", dnsIn.getJSONArray("users").getJSONObject(0).getString("username"))

        val routeRules = cfg.getJSONObject("route").getJSONArray("rules")
        val dnsInIdx = (0 until routeRules.length()).first {
            routeRules.getJSONObject(it).optJSONArray("inbound")?.optString(0) == "dns-in"
        }
        val rejectIdx = (0 until routeRules.length()).first {
            routeRules.getJSONObject(it).optString("action") == "reject"
        }
        val pkgIdx = (0 until routeRules.length()).first {
            routeRules.getJSONObject(it).has("package_name")
        }
        assertEquals("smart_auto", routeRules.getJSONObject(dnsInIdx).getString("outbound"))
        assertTrue(rejectIdx < pkgIdx)
        assertEquals(RulesetStore.sha256Hex(out.configJson.toByteArray()), out.patchedConfigSha256)
    }
}
