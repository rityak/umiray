package com.umiray.client

import org.json.JSONObject
import org.json.JSONArray
import org.junit.Assert.*
import org.junit.Test

class UmirayConfigPatcherTest {
    private val base = """{
        "outbounds":[{"tag":"umiray.direct","protocol":"freedom"},{"tag":"umiray.block","protocol":"blackhole"},
            {"tag":"umiray.SESSION.node.a","protocol":"vless"}],
        "umiray_local_rule_count":2,
        "routing":{"balancers":[{"tag":"umiray.SESSION.live","selector":["umiray.SESSION.node."],
            "fallbackTag":"umiray.SESSION.node.a"},
            {"tag":"umiray.SESSION.probe","selector":["umiray.SESSION.node."],
            "fallbackTag":"umiray.SESSION.node.a"}],
            "rules":[{"domain":["domain:ads.invalid"],"outboundTag":"umiray.block","ruleTag":"umiray.adblock"},
                {"domain":["domain:local.invalid"],"outboundTag":"umiray.direct"}]}
    }"""
    private val input = AndroidConfigPatchInput(base, 42, "node_a", false, null, true, true,
        setOf(12001), 2080, "test", "token", 18080)
    private fun patch(value: AndroidConfigPatchInput = input) = UmirayConfigPatcher.patchConfig(value)

    @Test fun protectsListenersAndIsolatesProbes() {
        val result = patch()
        val cfg = JSONObject(result.configJson)
        assertFalse(result.configJson.contains("SESSION"))
        assertFalse(cfg.has("umiray_local_rule_count"))
        assertEquals(64, result.patchedConfigSha256.length)
        val listeners = cfg.getJSONArray("inbounds").objects()
        assertEquals(1, listeners.count { it.getString("protocol") == "tun" })
        assertEquals(5, listeners.size)
        listeners.filter { it.getString("protocol") != "tun" }.forEach {
            assertEquals("127.0.0.1", it.getString("listen"))
            val account = it.getJSONObject("settings").getJSONArray("accounts").getJSONObject(0)
            assertEquals("token", account.getString("pass"))
        }
        val rules = cfg.getJSONObject("routing").getJSONArray("rules").objects()
        assertEquals("umiray.42.probe", rules[0].getString("balancerTag"))
        assertEquals("umiray.42.live", rules[1].getString("balancerTag"))
        assertEquals("umiray.direct", rules.last().getString("outboundTag"))
        val block = rules.indexOfFirst { it.optString("outboundTag") == "umiray.block" }
        val app = rules.indexOfFirst { it.has("process") && !it.has("port") }
        val domain = rules.indexOfFirst { it.optJSONArray("domain")?.optString(0) == "domain:local.invalid" }
        assertTrue(block >= 0 && app > block && domain > app)
        assertEquals(XrayDnsPath.BLOCK, result.dnsPolicy.path("ads.invalid"))
    }

    @Test fun reusedTemplateUsesConfirmedNodeFromTheFirstPacket() {
        val template = JSONObject(base)
        template.getJSONArray("outbounds").put(JSONObject()
            .put("tag", "umiray.SESSION.node.b").put("protocol", "vless"))
        val result = patch(input.copy(baseConfigJson = template.toString(), activeNodeTag = "node_b"))
        val rules = JSONObject(result.configJson).getJSONObject("routing")
        val groups = rules.getJSONArray("balancers").objects()
        assertEquals(listOf("umiray.42.live", "umiray.42.probe"), groups.map { it.getString("tag") })
        assertTrue(groups.all { it.getString("fallbackTag") == "umiray.42.node.b" })
    }

    @Test fun siteBlockStaysAfterVpnAppsAndOutOfMandatoryDnsBlocklist() {
        val cfg = JSONObject(base)
        val routing = cfg.getJSONObject("routing")
        val adblock = routing.getJSONArray("rules").getJSONObject(0)
        routing.put("rules", JSONArray().put(adblock).put(JSONObject()
            .put("domain", JSONArray().put("full:ads-custom.example"))
            .put("outboundTag", "umiray.block")))

        val result = patch(input.copy(baseConfigJson = cfg.toString()))
        val patched = JSONObject(result.configJson)
        val rules = patched.getJSONObject("routing").getJSONArray("rules").objects()
        val mandatory = rules.indexOfFirst { it.optString("ruleTag") == "umiray.adblock" }
        val app = rules.indexOfFirst { it.optJSONArray("process")?.strings() == listOf("12001") && !it.has("port") }
        val custom = rules.indexOfFirst { it.optJSONArray("domain")?.strings() == listOf("full:ads-custom.example") }
        assertTrue(mandatory >= 0 && app > mandatory && custom > app)
        assertEquals("umiray.block", rules[custom].getString("outboundTag"))
        val dnsOutbounds = patched.getJSONArray("outbounds").objects().filter { it.optString("protocol") == "dns" }
        assertEquals(2, dnsOutbounds.size)
        dnsOutbounds.forEach {
            val blocked = it.getJSONObject("settings").getJSONArray("rules").getJSONObject(0)
            assertEquals(listOf("domain:ads.invalid"), blocked.getJSONArray("domain").strings())
        }
        assertEquals(XrayDnsPath.BLOCK, result.dnsPolicy.path("ads-custom.example"))
    }

    @Test fun rejectsPortCollisionsAndUntrustedFields() {
        for (invalid in listOf(input.copy(mixedPort = 17899), input.copy(proxyPass = ""),
            input.copy(baseConfigJson = JSONObject(base).put("env", JSONObject()).toString()),
            input.copy(activeNodeTag = "node_missing"))) {
            assertThrows(IllegalArgumentException::class.java) { patch(invalid) }
        }
    }

    @Test fun rejectsDirectProfileVerification() {
        assertThrows(IllegalArgumentException::class.java) {
            patch(input.copy(fullProfile = true, profileTarget = JSONObject().put("outboundTag", "umiray.direct")))
        }
    }

    private fun fullProfile(strategy: String, defaultDirect: Boolean = false): AndroidConfigPatchInput {
        val cfg = JSONObject(base)
        val outbounds = cfg.getJSONArray("outbounds")
        val edge = outbounds.remove(2) as JSONObject
        edge.put("tag", "edge").put("settings", JSONObject().put("address", "192.0.2.1"))
        cfg.put("outbounds", JSONArray().put(edge).put(outbounds[0]).put(outbounds[1]))
        val routing = cfg.getJSONObject("routing")
        routing.remove("balancers")
        routing.put("domainStrategy", strategy)
        routing.getJSONArray("rules").put(JSONObject()
            .put("ip", JSONArray().put("203.0.113.0/24")).put("outboundTag", "umiray.direct"))
        cfg.put("bootstrapDomains", JSONArray())
        return input.copy(baseConfigJson = cfg.toString(), fullProfile = true, defaultDirect = defaultDirect,
            profileTarget = JSONObject().put("outboundTag", "edge"))
    }

    @Test fun resolvingStrategiesIsolateBootstrapFromUserDomains() {
        for (strategy in listOf("IPOnDemand", "IPIfNonMatch")) {
            val cfg = JSONObject(patch(fullProfile(strategy)).configJson)
            assertFalse(cfg.has("bootstrapDomains"))
            val dns = cfg.getJSONObject("dns")
            val servers = dns.getJSONArray("servers")
            assertEquals(listOf("tcp://${XrayDnsRelay.PROXY_TARGET}"), servers.strings())

            val rules = cfg.getJSONObject("routing").getJSONArray("rules").objects()
            val route = rules.single { it.optJSONArray("inboundTag")?.strings() == listOf(dns.getString("tag")) }
            assertEquals("umiray.android.dns-relay", route.getString("outboundTag"))
            assertTrue(rules.none { "umiray.android.bootstrap" in it.optJSONArray("inboundTag")?.strings().orEmpty() })
        }
    }

    @Test fun rejectsResolvingStrategiesWithoutAnIsolatedDnsConfiguration() {
        val value = fullProfile("ipondemand")
        val cfg = JSONObject(value.baseConfigJson)
        cfg.remove("bootstrapDomains")
        assertThrows(IllegalArgumentException::class.java) {
            patch(value.copy(baseConfigJson = cfg.toString()))
        }
        cfg.put("bootstrapDomains", JSONArray().put("edge.example.invalid"))
        assertThrows(IllegalArgumentException::class.java) {
            patch(value.copy(baseConfigJson = cfg.toString()))
        }
        cfg.put("bootstrapDomains", JSONArray())
        val dns = JSONObject(patch(value.copy(baseConfigJson = cfg.toString())).configJson)
            .getJSONObject("dns")
        assertEquals(listOf("tcp://${XrayDnsRelay.PROXY_TARGET}"), dns.getJSONArray("servers").strings())
        cfg.put("dns", JSONObject().put("servers", JSONArray().put("localhost")))
        assertThrows(IllegalArgumentException::class.java) {
            patch(value.copy(baseConfigJson = cfg.toString()))
        }
    }

    @Test fun rejectsImplicitDirectFallbackForLiveProbeAndUserBalancers() {
        for (poolIndex in 0..2) {
            val cfg = JSONObject(base)
            val routing = cfg.getJSONObject("routing")
            val pools = routing.getJSONArray("balancers")
            pools.put(JSONObject().put("tag", "conditional").put("fallbackTag", "umiray.block")
                .put("selector", JSONArray().put("umiray.SESSION.node.")))
            routing.getJSONArray("rules").put(JSONObject()
                .put("domain", JSONArray().put("full:a.invalid")).put("balancerTag", "conditional"))
            pools.getJSONObject(poolIndex).remove("fallbackTag")
            val error = assertThrows(IllegalArgumentException::class.java) {
                patch(input.copy(baseConfigJson = cfg.toString()))
            }
            assertTrue(error.message.orEmpty().contains("fallbackTag"))
        }
        val value = fullProfile("AsIs")
        val cfg = JSONObject(value.baseConfigJson)
        val outbounds = cfg.getJSONArray("outbounds")
        val edge = outbounds.remove(0) as JSONObject
        outbounds.put(edge)
        cfg.getJSONObject("routing").put("balancers", JSONArray()
            .put(JSONObject().put("tag", "pool").put("selector", JSONArray().put("edge"))))
        val error = assertThrows(IllegalArgumentException::class.java) {
            patch(value.copy(baseConfigJson = cfg.toString(), profileTarget = JSONObject().put("balancerTag", "pool")))
        }
        assertTrue(error.message.orEmpty().contains("fallbackTag"))
    }

    @Test fun forcesIpOnBothXhttpConnections() {
        val value = fullProfile("AsIs")
        val cfg = JSONObject(value.baseConfigJson)
        val out = cfg.getJSONArray("outbounds").getJSONObject(0)
        out.put("streamSettings", JSONObject("""{
            "network":"xhttp","sockopt":{"domainStrategy":"UseIP"},
            "xhttpSettings":{"extra":{"downloadSettings":{
                "address":"192.0.2.2","port":443,"network":"xhttp","sockopt":{"tcpNoDelay":true}
            }}}
        }"""))
        val result = patch(value.copy(baseConfigJson = cfg.toString()))
        val stream = JSONObject(result.configJson).getJSONArray("outbounds").getJSONObject(0)
            .getJSONObject("streamSettings")
        assertEquals("ForceIP", stream.getJSONObject("sockopt").getString("domainStrategy"))
        val socket = stream.getJSONObject("xhttpSettings").getJSONObject("extra")
            .getJSONObject("downloadSettings").getJSONObject("sockopt")
        assertEquals("ForceIP", socket.getString("domainStrategy"))
        assertTrue(socket.getBoolean("tcpNoDelay"))
    }

    @Test fun onlyMarksTheRustLocalRulePrefixAsTrusted() {
        val cfg = JSONObject(base)
        val rules = cfg.getJSONObject("routing").getJSONArray("rules")
        rules.getJSONObject(1).put("domain", JSONArray().put("""regexp:^local\.invalid$"""))
        rules.put(JSONObject().put("outboundTag", "umiray.SESSION.node.a")
            .put("domain", JSONArray().put("""regexp:^vendor\.invalid$""")))
        val result = patch(input.copy(baseConfigJson = cfg.toString()))
        assertEquals(XrayDnsPath.DIRECT, result.dnsPolicy.path("local.invalid"))
        assertEquals(XrayDnsPath.PROXY, result.dnsPolicy.path("other.invalid"))
        assertFalse(JSONObject(result.configJson).has("umiray_local_rule_count"))
    }

    @Test fun verifiedFirstLeavesTheSecondRoutingPassReachable() {
        fun rules(strategy: String, defaultDirect: Boolean) = JSONObject(patch(fullProfile(strategy, defaultDirect))
            .configJson).getJSONObject("routing").getJSONArray("rules").objects()
        fun catchesAllTunAndMixed(rule: JSONObject) =
            rule.optJSONArray("inboundTag")?.strings() ==
                listOf(UmirayConfigPatcher.TUN_IN, UmirayConfigPatcher.MIXED_IN)

        val secondPass = rules("IPIfNonMatch", false)
        assertTrue(secondPass.none(::catchesAllTunAndMixed))
        assertEquals(listOf("probe-in"), secondPass[0].getJSONArray("inboundTag").strings())
        assertEquals(listOf("verify-in", "dns-in"), secondPass[1].getJSONArray("inboundTag").strings())
        assertTrue(secondPass.any { it.optJSONArray("process")?.strings() == listOf("12001") && !it.has("port") })
        assertTrue(secondPass.any { it.optString("outboundTag") == "umiray.block" && it.has("domain") })
        assertTrue(secondPass.any { it.optString("outboundTag") == "umiray.direct" && it.has("domain") })
        assertEquals(listOf("203.0.113.0/24"), secondPass.last().getJSONArray("ip").strings())
        val directFallback = rules("IPIfNonMatch", true).last()
        assertTrue(catchesAllTunAndMixed(directFallback))
        assertEquals("umiray.direct", directFallback.getString("outboundTag"))
        val ordinaryFallback = rules("AsIs", false).last()
        assertTrue(catchesAllTunAndMixed(ordinaryFallback))
        assertEquals("edge", ordinaryFallback.getString("outboundTag"))
    }
}
