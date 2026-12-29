package com.umiray.client

import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.net.InetAddress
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
    geoSiteResolver: (String) -> List<String>? = { null },
) {
    private val defaultPath = if (defaultDirect) XrayDnsPath.DIRECT else XrayDnsPath.PROXY
    private val routes = run {
        val ipv4Coverage = CidrFamilyCoverage(32)
        val ipv6Coverage = CidrFamilyCoverage(128)
        adblockRules.map { rule ->
            Route(XrayDnsPath.BLOCK, Domains(rule.domainNames(), trusted = true, geoSiteResolver = geoSiteResolver), false)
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
            if (trusted && domains.isEmpty() && rule.has("ip")) {
                // Узкие локальные сети сопоставляются с IP соединения. При полном
                // покрытии семейства адресов DNS тоже должен идти через прокси.
                if (path == XrayDnsPath.DIRECT || !completesIpFamily(rule.names("ip"), ipv4Coverage, ipv6Coverage)) {
                    return@mapIndexedNotNull null
                }
            }
            val needsFlow = rule.keys().asSequence().any { it !in domainFields }
            Route(path, Domains(domains, trusted = trusted, geoSiteResolver = geoSiteResolver), needsFlow)
        }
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

    private class Domains(
        patterns: List<String>,
        trusted: Boolean,
        geoSiteResolver: (String) -> List<String>?,
    ) {
        private val all = patterns.isEmpty()
        private val exact = HashSet<String>()
        private val suffix = HashSet<String>()
        private val keywords = ArrayList<String>()
        private val regexps = ArrayList<Regex>()
        private var unsupported = false

        init {
            for (pattern in patterns) {
                addPattern(pattern, trusted, geoSiteResolver, allowGeoSite = trusted)
            }
        }

        private fun addPattern(
            pattern: String,
            trusted: Boolean,
            geoSiteResolver: (String) -> List<String>?,
            allowGeoSite: Boolean,
        ) {
            when {
                pattern.startsWith("geosite:") -> {
                    val tag = pattern.substring(8).lowercase(Locale.ROOT)
                    if (!allowGeoSite || tag.isEmpty()) {
                        unsupported = true
                        return
                    }
                    val expanded = geoSiteResolver(tag)
                    if (expanded.isNullOrEmpty()) {
                        unsupported = true
                        return
                    }
                    for (entry in expanded) {
                        addPattern(entry, trusted = true, geoSiteResolver = geoSiteResolver, allowGeoSite = false)
                    }
                }
                pattern.startsWith("full:") -> {
                    val value = pattern.substring(5).lowercase(Locale.ROOT)
                    if (value.isEmpty()) unsupported = true else exact.add(value)
                }
                pattern.startsWith("domain:") -> {
                    val value = pattern.substring(7).lowercase(Locale.ROOT)
                    if (value.isEmpty()) unsupported = true else suffix.add(value)
                }
                pattern.startsWith("keyword:") -> {
                    val value = pattern.substring(8).lowercase(Locale.ROOT)
                    if (value.isEmpty()) unsupported = true else keywords.add(value)
                }
                ':' !in pattern -> {
                    val value = pattern.lowercase(Locale.ROOT)
                    if (value.isEmpty()) unsupported = true else keywords.add(value)
                }
                trusted && pattern.startsWith("regexp:") -> {
                    val raw = pattern.substring(7)
                    if (raw.isEmpty()) {
                        unsupported = true
                    } else {
                        try {
                            regexps.add(Regex(raw))
                        } catch (_: PatternSyntaxException) {
                            unsupported = true
                        }
                    }
                }
                else -> unsupported = true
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

    private class CidrFamilyCoverage(private val totalBits: Int) {
        private val maxAddress: BigInteger = BigInteger.ONE.shiftLeft(totalBits).subtract(BigInteger.ONE)
        private val intervals = ArrayList<Pair<BigInteger, BigInteger>>()
        var complete: Boolean = false
            private set

        fun add(start: BigInteger, end: BigInteger) {
            if (complete) return
            intervals.add(start to end)
            intervals.sortBy { it.first }
            val merged = ArrayList<Pair<BigInteger, BigInteger>>(intervals.size)
            for ((s, e) in intervals) {
                if (merged.isEmpty()) {
                    merged.add(s to e)
                } else {
                    val (ps, pe) = merged[merged.lastIndex]
                    if (s <= pe.add(BigInteger.ONE)) {
                        merged[merged.lastIndex] = ps to if (e > pe) e else pe
                    } else {
                        merged.add(s to e)
                    }
                }
            }
            intervals.clear()
            intervals.addAll(merged)
            complete = intervals.size == 1 &&
                intervals[0].first == BigInteger.ZERO &&
                intervals[0].second == maxAddress
        }
    }

    companion object {
        private val domainFields = setOf("type", "ruleTag", "inboundTag", "domain", "domains", "outboundTag", "balancerTag")

        private fun completesIpFamily(
            prefixes: List<String>,
            ipv4: CidrFamilyCoverage,
            ipv6: CidrFamilyCoverage,
        ): Boolean {
            var completed = false
            for (raw in prefixes) {
                val trimmed = raw.trim()
                val slash = trimmed.indexOf('/')
                val ipPart = if (slash >= 0) trimmed.substring(0, slash) else trimmed
                // Only numeric IP literals; skip geoip: or hostnames without network lookups.
                if (ipPart.isEmpty() || (!ipPart.contains('.') && !ipPart.contains(':'))) continue
                if (!ipPart.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == '.' || it == ':' }) continue
                val addr = runCatching { InetAddress.getByName(ipPart).address }.getOrNull() ?: continue
                val totalBits = addr.size * 8
                val prefixLen = if (slash >= 0) {
                    trimmed.substring(slash + 1).toIntOrNull() ?: continue
                } else {
                    totalBits
                }
                if (prefixLen < 0 || prefixLen > totalBits) continue
                val rawValue = BigInteger(1, addr)
                val hostBits = totalBits - prefixLen
                val start = if (hostBits == totalBits) {
                    BigInteger.ZERO
                } else {
                    rawValue.shiftRight(hostBits).shiftLeft(hostBits)
                }
                val end = start.add(BigInteger.ONE.shiftLeft(hostBits).subtract(BigInteger.ONE))
                val cov = if (totalBits == 32) ipv4 else ipv6
                cov.add(start, end)
                if (cov.complete) completed = true
            }
            return completed
        }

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
