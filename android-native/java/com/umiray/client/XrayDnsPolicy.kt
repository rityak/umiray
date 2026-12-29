package com.umiray.client

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import java.util.regex.PatternSyntaxException

internal enum class XrayDnsPath { DIRECT, PROXY, BLOCK }

internal class XrayDnsPolicy(
    rules: List<JSONObject>,
    directTags: Set<String>,
    blockTags: Set<String>,
    defaultDirect: Boolean,
    adblockRules: List<JSONObject> = emptyList(),
    localRuleCount: Int = 0,
) {
    private val defaultPath = if (defaultDirect) XrayDnsPath.DIRECT else XrayDnsPath.PROXY
    private val routes = adblockRules.map { rule ->
        Route(XrayDnsPath.BLOCK, Domains(rule.domainNames(), trusted = true), false)
    } + rules.mapIndexedNotNull { index, rule ->
        val inbounds = rule.names("inboundTag")
        if (inbounds.isNotEmpty() && UmirayConfigPatcher.TUN_IN !in inbounds) return@mapIndexedNotNull null
        val outbound = rule.optString("outboundTag")
        val path = when (outbound) {
            in directTags -> XrayDnsPath.DIRECT
            in blockTags -> XrayDnsPath.BLOCK
            else -> XrayDnsPath.PROXY
        }
        // DNS knows the requested name. A rule requiring IP, UID, port or protocol is
        // evaluated by Xray on the actual connection. It cannot grant direct resolution.
        val trusted = index < localRuleCount
        val domains = rule.domainNames()
        // IP-часть доверенных локальных смешанных категорий (qd:messengers/games/work)
        // маршрутизируется по IP соединения и не должна перехватывать DNS-имена.
        if (trusted && domains.isEmpty() && rule.has("ip")) return@mapIndexedNotNull null
        val needsFlow = rule.keys().asSequence().any { it !in domainFields }
        Route(path, Domains(domains, trusted = trusted), needsFlow)
    }

    fun path(domain: String): XrayDnsPath {
        val name = domain.trimEnd('.').lowercase(Locale.ROOT)
        for (route in routes) {
            when (route.domains.matches(name)) {
                Match.NO -> continue
                Match.UNKNOWN -> if (route.path != XrayDnsPath.DIRECT) return XrayDnsPath.PROXY
                Match.YES -> {
                    if (!route.needsFlow) return route.path
                    if (route.path != XrayDnsPath.DIRECT) return XrayDnsPath.PROXY
                }
            }
        }
        return defaultPath
    }

    private data class Route(val path: XrayDnsPath, val domains: Domains, val needsFlow: Boolean)
    private enum class Match { YES, NO, UNKNOWN }

    private class Domains(patterns: List<String>, trusted: Boolean) {
        private val all = patterns.isEmpty()
        private val exact = HashSet<String>()
        private val suffix = HashSet<String>()
        private val keywords = ArrayList<String>()
        private val regexps = ArrayList<Regex>()
        private var unsupported = false

        init {
            for (pattern in patterns) {
                val value = pattern.substringAfter(':').lowercase(Locale.ROOT)
                when {
                    value.isEmpty() -> unsupported = true
                    pattern.startsWith("full:") -> exact.add(value)
                    pattern.startsWith("domain:") -> suffix.add(value)
                    pattern.startsWith("keyword:") || ':' !in pattern -> keywords.add(value)
                    trusted && pattern.startsWith("regexp:") -> {
                        try {
                            regexps.add(Regex(pattern.removePrefix("regexp:")))
                        } catch (_: PatternSyntaxException) {
                            unsupported = true
                        }
                    }
                    else -> unsupported = true
                }
            }
        }

        fun matches(name: String): Match {
            if (all || name in exact) return Match.YES
            var tail = name
            while (tail.isNotEmpty()) {
                if (tail in suffix) return Match.YES
                tail = tail.substringAfter('.', "")
            }
            if (keywords.any { it in name }) return Match.YES
            if (regexps.any { it.containsMatchIn(name) }) return Match.YES
            return if (unsupported) Match.UNKNOWN else Match.NO
        }
    }

    companion object {
        private val domainFields = setOf("type", "ruleTag", "inboundTag", "domain", "domains", "outboundTag", "balancerTag")

        private fun JSONObject.domainNames(): List<String> {
            require(!has("domain") || !has("domains")) { "Xray: одновременно указаны domain и domains" }
            val field = if (has("domains")) "domains" else "domain"
            return when (val value = opt(field)) {
                is String -> value.split(',').map(String::trim)
                is JSONArray -> value.strings()
                else -> emptyList()
            }
        }

        private fun JSONObject.names(field: String): List<String> = when (val value = opt(field)) {
            is String -> listOf(value)
            is JSONArray -> value.strings()
            else -> emptyList()
        }
    }
}
