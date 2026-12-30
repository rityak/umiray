package com.umiray.client

import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

internal data class AndroidConfigPatchInput(
    val baseConfigJson: String,
    val generation: Long,
    val activeNodeTag: String,
    val fullProfile: Boolean,
    val profileTarget: JSONObject?,
    val adblockEnabled: Boolean,
    val defaultDirect: Boolean,
    val vpnUids: Set<Int>,
    val mixedPort: Int,
    val proxyUser: String,
    val proxyPass: String,
    val dnsRelayPort: Int,
    val probePort: Int = 17899,
    val dnsInPort: Int = 17898,
    val verifyPort: Int = 17897,
    val mtu: Int = 1500,
    val geoSiteResolver: (String) -> List<String>? = { null },
)

internal data class AndroidConfigPatchOutput(
    val configJson: String,
    val patchedConfigSha256: String,
    val dnsPolicy: XrayDnsPolicy,
)

internal object UmirayConfigPatcher {
    const val MTU = 1500
    const val TUN_V4 = "172.19.0.1"
    const val TUN_V6 = "fdfe:dcba:9876::1"
    const val DNS_V4 = "172.19.0.2"
    const val DNS_V6 = "fdfe:dcba:9876::2"
    const val UNKNOWN_UID = -1
    const val TUN_IN = "tun-in"
    const val MIXED_IN = "mixed-in"
    private const val BOOTSTRAP_IN = "umiray.android.bootstrap"
    private const val ROUTER_DNS_IN = "umiray.android.router-dns"
    private const val BOOTSTRAP_DOMAINS = "bootstrapDomains"
    private const val LOCAL_RULE_COUNT = "umiray_local_rule_count"
    private const val ADBLOCK_RULE_TAG = "umiray.adblock"
    private const val DNS_LOCAL_OUT = "umiray.android.dns-relay"
    private const val DNS_POLICY_OUT = "umiray.android.dns-policy"
    private const val DNS_PROXY_OUT = "umiray.android.dns-proxy"
    private const val DIRECT = "umiray.direct"
    private const val BLOCK = "umiray.block"
    private const val TEMPLATE_PREFIX = "umiray.SESSION."

    fun patchConfig(input: AndroidConfigPatchInput): AndroidConfigPatchOutput {
        require(input.generation > 0)
        require(input.proxyUser.isNotBlank() && input.proxyPass.isNotBlank())
        val ports = listOf(input.mixedPort, input.probePort, input.verifyPort, input.dnsInPort, input.dnsRelayPort)
        require(ports.all { it in 1..65535 } && ports.distinct().size == ports.size) {
            "Конфликт локальных портов Xray"
        }
        val root = JSONObject(input.baseConfigJson)
        require(root.keys().asSequence().all {
            it in setOf("outbounds", "routing", "dns", "fakedns", "observatory", "burstObservatory",
                BOOTSTRAP_DOMAINS, LOCAL_RULE_COUNT)
        }) {
            "Xray: профиль содержит защищённое поле конфигурации"
        }

        val routing = root.getJSONObject("routing")
        val outbounds = root.getJSONArray("outbounds")
        val baseRules = routing.optJSONArray("rules") ?: JSONArray()
        val localRuleCount = root.remove(LOCAL_RULE_COUNT)?.let {
            require(it is Int && it in 0..baseRules.length()) { "Xray: некорректное число локальных правил" }
            it
        } ?: 0
        val pools = routing.optJSONArray("balancers") ?: JSONArray()
        val prefix = "umiray.${input.generation}."
        fun sessionTag(tag: String) = if (tag.startsWith(TEMPLATE_PREFIX)) {
            prefix + tag.removePrefix(TEMPLATE_PREFIX)
        } else tag
        fun replaceField(obj: JSONObject, field: String) {
            obj.optString(field).takeIf { it.startsWith(TEMPLATE_PREFIX) }?.let {
                obj.put(field, sessionTag(it))
            }
        }
        fun replaceArray(obj: JSONObject, field: String) {
            obj.optJSONArray(field)?.let { arr ->
                if ((0 until arr.length()).any { arr.optString(it).startsWith(TEMPLATE_PREFIX) }) {
                    obj.put(field, JSONArray((0 until arr.length()).map { sessionTag(arr.getString(it)) }))
                }
            }
        }

        if (!input.fullProfile) {
            for (out in outbounds.objects()) {
                replaceField(out, "tag")
                out.optJSONObject("proxySettings")?.let { replaceField(it, "tag") }
                out.optJSONObject("streamSettings")?.optJSONObject("sockopt")?.let { replaceField(it, "dialerProxy") }
            }
            for (pool in pools.objects()) {
                replaceField(pool, "tag")
                replaceField(pool, "fallbackTag")
                replaceArray(pool, "selector")
            }
            for (rule in baseRules.objects()) {
                replaceField(rule, "outboundTag")
                replaceField(rule, "balancerTag")
            }
            for (section in listOf("observatory", "burstObservatory")) {
                root.optJSONObject(section)?.let { replaceArray(it, "subjectSelector") }
            }
        }
        val outs = outbounds.objects().associateBy { it.getString("tag") }
        val balancers = pools.objects().associateBy { it.getString("tag") }
        require(outs.size == outbounds.length() && balancers.size == pools.length())
        require(outs.keys.none { it.startsWith("umiray.android.") } && balancers.keys.none { it.startsWith("umiray.android.") })
        require(outs[DIRECT]?.optString("protocol") == "freedom" && outs[BLOCK]?.optString("protocol") == "blackhole") {
            "Xray: отсутствуют служебные выходы"
        }

        val live = if (input.fullProfile) {
            require(input.profileTarget != null) { "Xray: не задан проверяемый маршрут профиля" }
            verifyProfileTarget(input.profileTarget, outs, balancers)
            JSONObject(input.profileTarget.toString())
        } else {
            val node = input.activeNodeTag.takeIf { it.startsWith("node_") && it.length > 5 }?.removePrefix("node_")
            require(node != null && outs.containsKey("${prefix}node.$node") &&
                balancers.containsKey("${prefix}live") && balancers.containsKey("${prefix}probe")) {
                "Xray: отсутствует выбранный узел или группа"
            }
            // lastGood может переиспользовать шаблон, собранный до живой смены узла.
            // С первого пакета live и probe должны указывать на уже проверенную цель.
            for (group in listOf("live", "probe")) {
                val pool = balancers.getValue("$prefix$group")
                require((pool.opt("fallbackTag") as? String)?.isNotBlank() == true) {
                    "Xray: балансировщику требуется fallbackTag"
                }
                pool.put("fallbackTag", "${prefix}node.$node")
            }
            target("balancerTag", "${prefix}live")
        }
        val probe = if (input.fullProfile) live else target("balancerTag", "${prefix}probe")
        val usedPools = (baseRules.objects() + live + probe).mapNotNull { it.opt("balancerTag") as? String }.toSet()
        for (tag in usedPools) {
            val pool = requireNotNull(balancers[tag]) { "Xray: отсутствует используемый балансировщик" }
            val fallback = pool.opt("fallbackTag") as? String
            require(!fallback.isNullOrBlank() || isProxy(outbounds.getJSONObject(0))) {
                "Xray: балансировщику требуется fallbackTag, поскольку первый выход не является прокси"
            }
        }

        val routingRules = JSONArray()
        routingRules.put(route(listOf("probe-in"), probe))
        routingRules.put(route(listOf("verify-in", "dns-in"), live))
        val strategy = routing.optString("domainStrategy")
        val secondPass = strategy.equals("IPIfNonMatch", ignoreCase = true)
        val resolvesRouteDomains = secondPass || strategy.equals("IPOnDemand", ignoreCase = true)
        val bootstrapDomains = root.remove(BOOTSTRAP_DOMAINS) as? JSONArray
        val providerDns = root.has("dns")
        if (resolvesRouteDomains) {
            require(input.fullProfile && !providerDns && bootstrapDomains != null) {
                "Xray: $strategy требует изоляции bootstrap DNS"
            }
            require(bootstrapDomains.length() == 0) {
                "Xray: $strategy требует IP-адреса всех используемых прокси-выходов"
            }
            val servers = JSONArray().put("tcp://${XrayDnsRelay.PROXY_TARGET}")
            routingRules.put(route(listOf(ROUTER_DNS_IN), target("outboundTag", DNS_LOCAL_OUT)))
            root.put("dns", JSONObject().put("tag", ROUTER_DNS_IN).put("servers", servers))
        } else if (!providerDns) {
            root.put("dns", JSONObject().put("tag", BOOTSTRAP_IN)
                .put("servers", JSONArray().put("tcp://${XrayDnsRelay.BOOTSTRAP_TARGET}")))
            routingRules.put(route(listOf(BOOTSTRAP_IN), target("outboundTag", DNS_LOCAL_OUT)))
        }
        root.put("log", JSONObject().put("loglevel", "none"))

        val compiledRules = baseRules.objects()
        val (adblockRules, localRules) = compiledRules.take(localRuleCount).partition {
            input.adblockEnabled && it.optString("ruleTag") == ADBLOCK_RULE_TAG
        }
        require(!input.adblockEnabled || adblockRules.isNotEmpty()) { "Xray: отсутствуют проверенные домены AdBlock" }
        val blockedDomains = adblockRules.flatMap { it.getJSONArray("domain").strings() }
        val fallback = if (input.defaultDirect) target("outboundTag", DIRECT) else live

        fun dnsRoute(tag: String) = route(listOf(TUN_IN), target("outboundTag", tag))
            .put("network", "tcp,udp").put("port", 53)
        if (input.vpnUids.isNotEmpty()) {
            routingRules.put(dnsRoute(DNS_PROXY_OUT).put("process", JSONArray(input.vpnUids.sorted().map(Int::toString))))
        }
        // Системный резолвер и потоки без UID не могут доказать, что приложению разрешён Direct.
        routingRules.put(dnsRoute(DNS_PROXY_OUT).put("process", JSONArray(listOf(
            UNKNOWN_UID.toString(), "0", "1000", "1051", "1073",
        ))))
        routingRules.put(dnsRoute(DNS_POLICY_OUT))

        adblockRules.forEach { routingRules.put(it) }
        if (input.vpnUids.isNotEmpty()) {
            routingRules.put(
                route(listOf(TUN_IN), live).put("process", JSONArray(input.vpnUids.sorted().map(Int::toString)))
            )
            if (input.defaultDirect) {
                routingRules.put(route(listOf(TUN_IN), live).put("process", JSONArray().put(UNKNOWN_UID.toString())))
            }
        }
        val userRules = localRules + compiledRules.drop(localRuleCount)
        userRules.forEach { routingRules.put(it) }
        val verifiedFirst = input.fullProfile && live.optString("outboundTag") ==
            outbounds.getJSONObject(0).getString("tag")
        // Xray повторяет поиск с IP только если ни одно правило не подошло.
        if (!secondPass || input.defaultDirect || !verifiedFirst) {
            routingRules.put(route(listOf(TUN_IN, MIXED_IN), fallback))
        }
        routing.put("rules", routingRules)

        outbounds.put(dnsOutbound(DNS_POLICY_OUT, XrayDnsRelay.POLICY_HOST, blockedDomains))
        outbounds.put(dnsOutbound(DNS_PROXY_OUT, XrayDnsRelay.PROXY_HOST, blockedDomains))
        outbounds.put(JSONObject().put("tag", DNS_LOCAL_OUT).put("protocol", "http")
            .put("settings", JSONObject().put("address", XrayDnsRelay.LOOPBACK).put("port", input.dnsRelayPort)
                .put("user", input.proxyUser).put("pass", input.proxyPass)))

        // Отдельный DNS resolver платформы используется только для адресов, которые Xray сам набирает.
        if (!input.fullProfile || !providerDns) {
            for (out in outs.values) {
                if (out.optString("protocol") == "blackhole") continue
                val stream = out.optJSONObject("streamSettings") ?: JSONObject().also { out.put("streamSettings", it) }
                forceIp(stream)
            }
        }

        val inbounds = JSONArray().put(
            JSONObject().put("tag", TUN_IN).put("protocol", "tun")
                .put("settings", JSONObject().put("name", "tun0").put("mtu", input.mtu))
                .put("sniffing", sniff())
        )
        inbounds.put(listener(MIXED_IN, "mixed", input.mixedPort, input).put("sniffing", sniff()))
        inbounds.put(listener("probe-in", "http", input.probePort, input))
        inbounds.put(listener("verify-in", "http", input.verifyPort, input))
        inbounds.put(listener("dns-in", "http", input.dnsInPort, input))
        root.put("inbounds", inbounds)

        val json = root.toString()
        return AndroidConfigPatchOutput(
            configJson = json,
            patchedConfigSha256 = MessageDigest.getInstance("SHA-256")
                .digest(json.toByteArray()).joinToString("") { "%02x".format(it.toInt() and 0xff) },
            dnsPolicy = XrayDnsPolicy(
                rules = userRules,
                directTags = outs.filterValues { it.optString("protocol") == "freedom" }.keys,
                blockTags = outs.filterValues { it.optString("protocol") == "blackhole" }.keys,
                defaultDirect = fallback.optString("outboundTag") == DIRECT,
                adblockRules = adblockRules,
                localRuleCount = localRules.size,
                geoSiteResolver = input.geoSiteResolver,
            ),
        )
    }

    private fun forceIp(stream: JSONObject) {
        val sockopt = stream.optJSONObject("sockopt") ?: JSONObject().also { stream.put("sockopt", it) }
        sockopt.put("domainStrategy", "ForceIP")
        val xhttp = stream.optJSONObject("xhttpSettings") ?: stream.optJSONObject("splithttpSettings")
        val parameters = xhttp?.optJSONObject("extra") ?: xhttp
        parameters?.optJSONObject("downloadSettings")?.let(::forceIp)
    }

    private fun listener(tag: String, protocol: String, port: Int, input: AndroidConfigPatchInput): JSONObject =
        JSONObject().put("tag", tag).put("protocol", protocol).put("listen", XrayDnsRelay.LOOPBACK)
            .put("port", port).put("settings", JSONObject()
                .put("auth", "password")
                .put("accounts", JSONArray().put(JSONObject().put("user", input.proxyUser).put("pass", input.proxyPass))))

    private fun sniff() = JSONObject().put("enabled", true).put("routeOnly", true)
        .put("destOverride", JSONArray(listOf("http", "tls", "quic", "fakedns")))

    private fun target(key: String, value: String) = JSONObject().put(key, value)

    private fun route(inbounds: List<String>, target: JSONObject) = JSONObject(target.toString())
        .put("type", "field").put("inboundTag", JSONArray(inbounds))

    private fun dnsOutbound(tag: String, host: String, blockedDomains: List<String>): JSONObject {
        val rules = JSONArray()
        if (blockedDomains.isNotEmpty()) {
            rules.put(JSONObject().put("action", "return").put("domain", JSONArray(blockedDomains)).put("rCode", 3))
        }
        rules.put(JSONObject().put("action", "direct"))
        return JSONObject().put("tag", tag).put("protocol", "dns")
            .put("settings", JSONObject().put("rewriteNetwork", "tcp").put("rewriteAddress", host)
                .put("rewritePort", 53).put("rules", rules))
            .put("streamSettings", JSONObject().put("sockopt", JSONObject().put("dialerProxy", DNS_LOCAL_OUT)))
    }

    private fun isProxy(outbound: JSONObject?): Boolean =
        outbound?.optString("protocol") in setOf("vless", "vmess", "trojan", "shadowsocks", "wireguard",
            "hysteria", "socks", "http")

    private fun verifyProfileTarget(target: JSONObject, outbounds: Map<String, JSONObject>, pools: Map<String, JSONObject>) {
        require(target.length() == 1) { "Xray: неоднозначная проверяемая цель" }
        val outbound = target.optString("outboundTag")
        val pool = pools[target.optString("balancerTag")]
        require(if (outbound.isNotBlank()) isProxy(outbounds[outbound]) else {
            val selectors = pool?.optJSONArray("selector")?.strings().orEmpty()
            val fallback = pool?.optString("fallbackTag").orEmpty()
            val selected = outbounds.keys.filter { tag -> selectors.any { tag.startsWith(it) } }
            selectors.none { "umiray.android.".startsWith(it) } &&
                selected.isNotEmpty() && selected.all { isProxy(outbounds[it]) } &&
                (fallback.isEmpty() || isProxy(outbounds[fallback]) || outbounds[fallback]?.optString("protocol") == "blackhole")
        }) { "Xray: проверяемая цель может выйти напрямую или недоступна" }
    }
}

internal fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }
internal fun JSONArray.strings() = (0 until length()).map { getString(it) }
