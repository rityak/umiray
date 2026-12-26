package com.umiray.client

import org.json.JSONArray
import org.json.JSONObject

/**
 * Параметры финальной сборки конфигурации `sing-box` для Android `libbox`.
 * Чистый Kotlin-модуль без Android SDK, покрывается модульными тестами JUnit
 * и проверяется реальным `sing-box check`.
 */
data class AndroidConfigPatchInput(
    val baseConfigJson: String,
    val adblockEnabled: Boolean,
    val defaultDirect: Boolean,
    val vpnPackages: List<String>,
    val selfPackageName: String,
    val directWinner: DnsCandidate?,
    val proxyWinnerGeneral: DnsCandidate?,
    val proxyWinnerAdblock: DnsCandidate?,
    val boxLogPath: String?,
    val clashSecret: String,
    val proxyUser: String,
    val proxyPass: String,
    val proxyDnsRelayPort: Int? = null,
    val dnsInPort: Int = 17898,
    val verifyPort: Int = 17897,
)

data class AndroidConfigPatchOutput(
    val configJson: String,
    val patchedConfigSha256: String,
    val useConnectionOwnerLookup: Boolean,
    val appliedProxyDnsLabel: String,
    val appliedDirectDnsLabel: String,
    val adblockDnsDegraded: Boolean,
    val directDnsEndpoint: DirectDnsEndpoint?,
)

data class DirectDnsEndpoint(val type: String, val host: String, val port: Int, val path: String?) {
    companion object {
        fun from(candidate: DnsCandidate?): DirectDnsEndpoint? {
            if (candidate == null || candidate.isAdblock || candidate.host.isBlank()) return null
            return when (candidate.type) {
                "udp" -> DirectDnsEndpoint(candidate.type, candidate.host, candidate.port, null)
                "https" -> DirectDnsEndpoint(candidate.type, candidate.host, candidate.port, candidate.path)
                else -> null
            }
        }
    }
}

object UmirayConfigPatcher {

    fun patchConfig(input: AndroidConfigPatchInput): AndroidConfigPatchOutput {
        val rootObj = JSONObject(input.baseConfigJson)

        // 1. Логирование: пишем в boxLogPath, без info-дампов доменов
        if (!input.boxLogPath.isNullOrBlank()) {
            val logObj = rootObj.optJSONObject("log") ?: JSONObject()
            logObj.put("output", input.boxLogPath)
            logObj.put("timestamp", true)
            if (logObj.optString("level", "") == "info") {
                logObj.put("level", "warn")
            }
            rootObj.put("log", logObj)
        }

        // 2. Авторизация локальных слушателей (clash_api, probe-in, mixed-in) и запрет 0.0.0.0 на Android
        require(input.clashSecret.isNotBlank()) { "clashSecret must not be blank" }
        require(input.proxyUser.isNotBlank() && input.proxyPass.isNotBlank()) {
            "proxy credentials must not be blank"
        }

        val expObj = rootObj.optJSONObject("experimental") ?: JSONObject()
        val clashObj = expObj.optJSONObject("clash_api") ?: JSONObject()
        clashObj.put("external_controller", "127.0.0.1:9097")
        clashObj.put("secret", input.clashSecret)
        expObj.put("clash_api", clashObj)
        rootObj.put("experimental", expObj)

        val authUsers = JSONArray().put(
            JSONObject()
                .put("username", input.proxyUser)
                .put("password", input.proxyPass)
        )
        val inbounds = rootObj.optJSONArray("inbounds")
            ?: throw IllegalStateException("sing-box config missing inbounds")
        for (i in 0 until inbounds.length()) {
            val inb = inbounds.optJSONObject(i) ?: continue
            val tag = inb.optString("tag", "")
            val type = inb.optString("type", "")
            if (tag == "mixed-in" || tag == "probe-in" || tag == "dns-in" || type == "mixed" || type == "http") {
                inb.put("listen", "127.0.0.1")
                inb.put("users", JSONArray(authUsers.toString()))
            }
        }
        // Контроль рабочего выхода не зависит от тестового селектора и правил Direct.
        require(input.verifyPort in 1..65535 && (0 until inbounds.length()).none {
            val inbound = inbounds.getJSONObject(it)
            inbound.optString("tag") == "verify-in" || inbound.optInt("listen_port") == input.verifyPort
        }) { "Конфликт порта контрольного входа Smart" }
        inbounds.put(JSONObject().put("type", "http").put("tag", "verify-in")
            .put("listen", "127.0.0.1").put("listen_port", input.verifyPort)
            .put("users", JSONArray(authUsers.toString())))
        val useRelay = input.proxyDnsRelayPort != null && input.proxyDnsRelayPort in 1..65535
        if (useRelay) {
            var hasDnsIn = false
            for (i in 0 until inbounds.length()) {
                if (inbounds.optJSONObject(i)?.optString("tag", "") == "dns-in") {
                    hasDnsIn = true
                    break
                }
            }
            if (!hasDnsIn) {
                inbounds.put(
                    JSONObject()
                        .put("type", "http")
                        .put("tag", "dns-in")
                        .put("listen", "127.0.0.1")
                        .put("listen_port", input.dnsInPort)
                        .put("users", JSONArray(authUsers.toString()))
                )
            }
        }

        // 3. Разделённые DNS-серверы:
        //    - bootstrap: всегда нефильтрующий `local` (физическая сеть)
        //    - direct-dns: нефильтрующий Direct-победитель (udp/https) либо `local`
        //    - proxy-dns: при AdBlock ON -> фильтрующий AdGuard (или деградация на обычный с флагом),
        //                 при AdBlock OFF -> СТРОГО нефильтрующий кандидат (никогда AdGuard!)
        val dnsObj = rootObj.optJSONObject("dns")
            ?: throw IllegalStateException("sing-box config missing dns")
        val dnsServers = dnsObj.optJSONArray("servers")
            ?: throw IllegalStateException("sing-box config missing dns.servers")

        var adblockDnsDegraded = false
        val chosenProxyDns: DnsCandidate? = if (input.adblockEnabled) {
            val adCand = input.proxyWinnerAdblock?.takeIf { it.isAdblock && it.type == "https" && it.host.isNotBlank() }
            if (adCand != null) {
                adCand
            } else {
                // Фильтрующий DNS недоступен: сохраняем локальный .srs reject и не уводим Proxy в Direct
                adblockDnsDegraded = true
                input.proxyWinnerGeneral?.takeIf { !it.isAdblock && it.type == "https" && it.host.isNotBlank() }
            }
        } else {
            // При выключенном AdBlock запрещено подставлять фильтрующий DNS
            input.proxyWinnerGeneral?.takeIf { !it.isAdblock && it.type == "https" && it.host.isNotBlank() }
        }

        val chosenDirectDns = DirectDnsEndpoint.from(input.directWinner)

        var appliedProxyLabel = "1.1.1.1"
        var appliedDirectLabel = "local"
        var hasFakeIp = false

        for (i in 0 until dnsServers.length()) {
            val srv = dnsServers.optJSONObject(i) ?: continue
            val tag = srv.optString("tag", "")
            when (tag) {
                "bootstrap" -> {
                    srv.put("type", "local")
                    srv.remove("server")
                    srv.remove("server_port")
                    srv.remove("path")
                    srv.remove("detour")
                }
                "direct-dns" -> {
                    if (chosenDirectDns != null) {
                        srv.put("type", chosenDirectDns.type)
                        srv.put("server", chosenDirectDns.host)
                        if (chosenDirectDns.type == "udp" || chosenDirectDns.port != 443) {
                            srv.put("server_port", chosenDirectDns.port)
                        } else {
                            srv.remove("server_port")
                        }
                        srv.put("path", chosenDirectDns.path)
                        srv.remove("detour")
                        appliedDirectLabel = input.directWinner?.label.orEmpty().ifBlank { chosenDirectDns.host }
                    } else {
                        srv.put("type", "local")
                        appliedDirectLabel = "local"
                    }
                }
                "proxy-dns" -> {
                    if (useRelay) {
                        srv.put("type", "udp")
                        srv.put("server", "127.0.0.1")
                        srv.put("server_port", input.proxyDnsRelayPort!!)
                        srv.remove("path")
                        srv.remove("detour")
                        appliedProxyLabel = chosenProxyDns?.label?.ifBlank { chosenProxyDns.host }
                            ?: if (input.adblockEnabled) "AdGuard 94.140.14.14" else "Cloudflare 1.1.1.1"
                    } else if (chosenProxyDns != null) {
                        srv.put("type", "https")
                        srv.put("server", chosenProxyDns.host)
                        if (chosenProxyDns.port != 443) {
                            srv.put("server_port", chosenProxyDns.port)
                        } else {
                            srv.remove("server_port")
                        }
                        srv.put("path", chosenProxyDns.path)
                        appliedProxyLabel = chosenProxyDns.label.ifBlank { chosenProxyDns.host }
                    } else {
                        appliedProxyLabel = srv.optString("server", "1.1.1.1")
                    }
                }
                "fakeip" -> {
                    hasFakeIp = true
                }
            }
        }

        // 4. Инвертированный режим («По умолчанию Direct»): правила выбранных VPN-приложений.
        //    AdBlock (action == "reject") ВСЕГДА остаётся РАНЬШЕ правил пакетов и в DNS, и в route!
        val routeObj = rootObj.optJSONObject("route")
            ?: throw IllegalStateException("sing-box config missing route")

        // Выделенный маршрут для релея Proxy DNS (`dns-in -> smart_auto`) работает и в Direct, и в Proxy,
        // и полностью изолирован от `probe-in`/`probe_sel` (Smart/спидтест).
        if (useRelay) {
            val rules = routeObj.optJSONArray("rules") ?: JSONArray()
            val hasDnsInRule = (0 until rules.length()).any { idx ->
                rules.optJSONObject(idx)?.optJSONArray("inbound")?.optString(0) == "dns-in"
            }
            if (!hasDnsInRule) {
                val rebuilt = JSONArray()
                var inserted = false
                for (i in 0 until rules.length()) {
                    val r = rules.optJSONObject(i)
                    val action = r?.optString("action", "") ?: ""
                    val isPrelude = action == "sniff" ||
                        action == "hijack-dns" ||
                        action == "route-options" ||
                        r?.optJSONArray("inbound")?.optString(0) == "probe-in"
                    if (!inserted && !isPrelude) {
                        rebuilt.put(
                            JSONObject()
                                .put("inbound", JSONArray().put("dns-in"))
                                .put("action", "route")
                                .put("outbound", "smart_auto")
                        )
                        inserted = true
                    }
                    rebuilt.put(rules.get(i))
                }
                if (!inserted) {
                    rebuilt.put(
                        JSONObject()
                            .put("inbound", JSONArray().put("dns-in"))
                            .put("action", "route")
                            .put("outbound", "smart_auto")
                    )
                }
                routeObj.put("rules", rebuilt)
            }
        }

        val isDirectDefault = input.defaultDirect || routeObj.optString("final", "") == "direct"
        val cleanVpnPkgs = input.vpnPackages
            .map { it.trim() }
            .filter { it.isNotEmpty() && it != input.selfPackageName }
            .distinct()
            .sorted()

        var useOwnerLookup = false
        if (isDirectDefault && cleanVpnPkgs.isNotEmpty()) {
            useOwnerLookup = true

            // 4a. DNS-правила: сохраняем все reject-правила (AdBlock) ДО package_name
            val oldDnsRules = dnsObj.optJSONArray("rules") ?: JSONArray()
            val newDnsRules = JSONArray()
            var dnsInserted = false
            val addPkgDnsRules = {
                if (hasFakeIp) {
                    val hasV6 = dnsServers.let { arr ->
                        (0 until arr.length()).any { idx ->
                            val s = arr.optJSONObject(idx)
                            s?.optString("tag") == "fakeip" && s.has("inet6_range")
                        }
                    }
                    val qtypes = JSONArray().put("A").apply { if (hasV6) put("AAAA") }
                    newDnsRules.put(
                        JSONObject()
                            .put("package_name", JSONArray(cleanVpnPkgs))
                            .put("query_type", qtypes)
                            .put("server", "fakeip")
                            .put("rewrite_ttl", 1)
                    )
                }
                newDnsRules.put(
                    JSONObject()
                        .put("package_name", JSONArray(cleanVpnPkgs))
                        .put("server", "proxy-dns")
                )
            }
            for (i in 0 until oldDnsRules.length()) {
                val r = oldDnsRules.optJSONObject(i)
                val isReject = r?.optString("action", "") == "reject"
                if (!dnsInserted && !isReject) {
                    addPkgDnsRules()
                    dnsInserted = true
                }
                newDnsRules.put(oldDnsRules.get(i))
            }
            if (!dnsInserted) {
                addPkgDnsRules()
            }
            dnsObj.put("rules", newDnsRules)

            // 4b. Route-правила: сохраняем sniff / hijack-dns / route-options / probe-in / reject ДО package_name
            val oldRouteRules = routeObj.optJSONArray("rules") ?: JSONArray()
            val newRouteRules = JSONArray()
            var routeInserted = false
            for (i in 0 until oldRouteRules.length()) {
                val r = oldRouteRules.optJSONObject(i)
                val action = r?.optString("action", "") ?: ""
                val isPreludeOrBlock = action == "sniff" ||
                    action == "hijack-dns" ||
                    action == "route-options" ||
                    action == "reject" ||
                    r?.optJSONArray("inbound")?.optString(0) == "probe-in" ||
                    r?.optJSONArray("inbound")?.optString(0) == "dns-in"
                if (!routeInserted && !isPreludeOrBlock) {
                    newRouteRules.put(
                        JSONObject()
                            .put("package_name", JSONArray(cleanVpnPkgs))
                            .put("action", "route")
                            .put("outbound", "smart_auto")
                    )
                    routeInserted = true
                }
                newRouteRules.put(oldRouteRules.get(i))
            }
            if (!routeInserted) {
                newRouteRules.put(
                    JSONObject()
                        .put("package_name", JSONArray(cleanVpnPkgs))
                        .put("action", "route")
                        .put("outbound", "smart_auto")
                )
            }
            routeObj.put("rules", newRouteRules)
        }

        val existing = routeObj.optJSONArray("rules") ?: JSONArray()
        val withVerify = JSONArray().put(JSONObject()
            .put("inbound", JSONArray().put("verify-in"))
            .put("action", "route").put("outbound", "smart_auto"))
        for (i in 0 until existing.length()) withVerify.put(existing.get(i))
        routeObj.put("rules", withVerify)

        val finalJson = rootObj.toString()
        val finalSha = sha256Hex(finalJson)
        return AndroidConfigPatchOutput(
            configJson = finalJson,
            patchedConfigSha256 = finalSha,
            useConnectionOwnerLookup = useOwnerLookup,
            appliedProxyDnsLabel = appliedProxyLabel,
            appliedDirectDnsLabel = appliedDirectLabel,
            adblockDnsDegraded = adblockDnsDegraded,
            directDnsEndpoint = chosenDirectDns,
        )
    }

    private fun sha256Hex(text: String): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) sb.append(String.format("%02x", b.toInt() and 0xFF))
        return sb.toString()
    }
}
