package com.umiray.client

import android.content.Context
import android.net.DnsResolver
import android.net.Network
import android.os.CancellationSignal
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.Callable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

data class DnsCandidate(
    val id: String,
    val label: String,
    val type: String, // "local" | "udp" | "https"
    val host: String,
    val port: Int = 53,
    val path: String = "/dns-query",
    val isAdblock: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("label", label)
        .put("type", type)
        .put("host", host)
        .put("port", port)
        .put("path", path)
        .put("is_adblock", isAdblock)

    companion object {
        fun fromJson(obj: JSONObject): DnsCandidate = DnsCandidate(
            id = obj.optString("id", ""),
            label = obj.optString("label", ""),
            type = obj.optString("type", "udp"),
            host = obj.optString("host", ""),
            port = obj.optInt("port", 53),
            path = obj.optString("path", "/dns-query"),
            isAdblock = obj.optBoolean("is_adblock", false),
        )
    }
}

data class DnsProbeResult(
    val candidate: DnsCandidate,
    val latencyMs: Int,
    val resolvedCount: Int,
    val totalCount: Int,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("id", candidate.id)
        .put("label", candidate.label)
        .put("type", candidate.type)
        .put("host", candidate.host)
        .put("port", candidate.port)
        .put("path", candidate.path)
        .put("is_adblock", candidate.isAdblock)
        .put("latency_ms", latencyMs)
        .put("resolved", resolvedCount)
        .put("total", totalCount)

    companion object {
        fun fromJson(obj: JSONObject): DnsProbeResult = DnsProbeResult(
            candidate = DnsCandidate.fromJson(obj),
            latencyMs = obj.optInt("latency_ms", 999),
            resolvedCount = obj.optInt("resolved", 0),
            totalCount = obj.optInt("total", 0),
        )
    }
}

data class DirectDnsProfile(
    val ranked: List<DnsProbeResult> = emptyList(),
    val testedAtMs: Long = 0L,
    val networkKey: String = "",
    val lastAttemptAtMs: Long = 0L,
    val lastAttemptNetworkKey: String = "",
    val consecutiveFailures: Int = 0,
) {
    fun toJson(): JSONObject {
        val arr = JSONArray()
        for (d in ranked) arr.put(d.toJson())
        return JSONObject()
            .put("ranked", arr)
            .put("tested_at_ms", testedAtMs)
            .put("network_key", networkKey)
            .put("last_attempt_at_ms", lastAttemptAtMs)
            .put("last_attempt_network_key", lastAttemptNetworkKey)
            .put("consecutive_failures", consecutiveFailures)
    }

    companion object {
        fun fromJson(obj: JSONObject?): DirectDnsProfile {
            if (obj == null) return DirectDnsProfile()
            val list = mutableListOf<DnsProbeResult>()
            val arr = obj.optJSONArray("ranked")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let {
                        val r = DnsProbeResult.fromJson(it)
                        if (!r.candidate.isAdblock) list.add(r)
                    }
                }
            }
            return DirectDnsProfile(
                ranked = list,
                testedAtMs = obj.optLong("tested_at_ms", 0L),
                networkKey = obj.optString("network_key", ""),
                lastAttemptAtMs = obj.optLong("last_attempt_at_ms", 0L),
                lastAttemptNetworkKey = obj.optString("last_attempt_network_key", ""),
                consecutiveFailures = obj.optInt("consecutive_failures", 0).coerceAtLeast(0),
            )
        }
    }
}

data class DnsState(
    val directRanked: List<DnsProbeResult> = emptyList(),
    val directTestedAtMs: Long = 0L,
    val directNetworkKey: String = "",
    val directProfiles: Map<String, DirectDnsProfile> = mapOf(
        "wifi" to DirectDnsProfile(),
        "cellular" to DirectDnsProfile(),
    ),
    val proxyRanked: List<DnsProbeResult> = emptyList(),
    val proxyBest: DnsProbeResult? = null,
    val proxyFallback: DnsProbeResult? = null,
    val proxyAdblockBest: DnsProbeResult? = null,
    val proxyAdblockFallback: DnsProbeResult? = null,
    val proxyTestedAtMs: Long = 0L,
    val proxyNetworkKey: String = "",
    val proxyNodeId: String = "",
    val proxyLastAttemptAtMs: Long = 0L,
    val proxyConsecutiveFailures: Int = 0,
    val proxyLastAttemptKey: String = "",
) {
    fun normalizedProfiles(): Map<String, DirectDnsProfile> {
        val out = LinkedHashMap<String, DirectDnsProfile>()
        out["wifi"] = directProfiles["wifi"] ?: DirectDnsProfile()
        out["cellular"] = directProfiles["cellular"] ?: DirectDnsProfile()
        for ((k, v) in directProfiles) {
            if (k != "wifi" && k != "cellular") out[k] = v
        }
        return out
    }

    fun toJson(): JSONObject {
        val dirArr = JSONArray()
        for (d in directRanked) dirArr.put(d.toJson())
        val proxyArr = JSONArray()
        for (p in proxyRanked) proxyArr.put(p.toJson())
        val profObj = JSONObject()
        for ((k, v) in normalizedProfiles()) profObj.put(k, v.toJson())
        return JSONObject()
            .put("direct_ranked", dirArr)
            .put("direct_tested_at_ms", directTestedAtMs)
            .put("direct_network_key", directNetworkKey)
            .put("direct_profiles", profObj)
            .put("proxy_ranked", proxyArr)
            .put("proxy_best", proxyBest?.toJson() ?: JSONObject.NULL)
            .put("proxy_fallback", proxyFallback?.toJson() ?: JSONObject.NULL)
            .put("proxy_adblock_best", proxyAdblockBest?.toJson() ?: JSONObject.NULL)
            .put("proxy_adblock_fallback", proxyAdblockFallback?.toJson() ?: JSONObject.NULL)
            .put("proxy_tested_at_ms", proxyTestedAtMs)
            .put("proxy_network_key", proxyNetworkKey)
            .put("proxy_node_id", proxyNodeId)
            .put("proxy_last_attempt_at_ms", proxyLastAttemptAtMs)
            .put("proxy_consecutive_failures", proxyConsecutiveFailures)
            .put("proxy_last_attempt_key", proxyLastAttemptKey)
    }

    companion object {
        fun fromJson(obj: JSONObject?, nowMs: Long = UmirayDnsEngine.clockMs()): DnsState {
            if (obj == null) return DnsState()
            val dirList = mutableListOf<DnsProbeResult>()
            val arr = obj.optJSONArray("direct_ranked")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let {
                        val r = DnsProbeResult.fromJson(it)
                        // Отфильтровываем устаревшие записи AdBlock из Direct/bootstrap кэша
                        if (!r.candidate.isAdblock) dirList.add(r)
                    }
                }
            }
            val legacyTestedAt = obj.optLong("direct_tested_at_ms", 0L)
            val legacyNetKey = obj.optString("direct_network_key", "")

            val profiles = LinkedHashMap<String, DirectDnsProfile>()
            profiles["wifi"] = DirectDnsProfile()
            profiles["cellular"] = DirectDnsProfile()
            val profObj = obj.optJSONObject("direct_profiles")
            if (profObj != null) {
                val keys = profObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    profiles[k] = DirectDnsProfile.fromJson(profObj.optJSONObject(k))
                }
            } else if (dirList.isNotEmpty()) {
                // Строгая миграция legacy-кэша: только по распознанному префиксу и только если свежий (<24ч).
                val kind = UmirayDnsEngine.inferNetworkKind(legacyNetKey)
                val freshLegacy = (nowMs - legacyTestedAt) in 0 until UmirayDnsEngine.DIRECT_MAX_AGE_MS
                if (kind.isNotEmpty() && freshLegacy) {
                    profiles[kind] = DirectDnsProfile(
                        ranked = dirList,
                        testedAtMs = legacyTestedAt,
                        networkKey = legacyNetKey,
                    )
                }
            }

            val proxyList = mutableListOf<DnsProbeResult>()
            val pArr = obj.optJSONArray("proxy_ranked")
            if (pArr != null) {
                for (i in 0 until pArr.length()) {
                    pArr.optJSONObject(i)?.let { proxyList.add(DnsProbeResult.fromJson(it)) }
                }
            }
            val pBest = obj.optJSONObject("proxy_best")
                ?.let { DnsProbeResult.fromJson(it) }
                ?.takeIf { !it.candidate.isAdblock }
            val pFallback = obj.optJSONObject("proxy_fallback")
                ?.let { DnsProbeResult.fromJson(it) }
                ?.takeIf { !it.candidate.isAdblock }
            val pAd = obj.optJSONObject("proxy_adblock_best")
                ?.let { DnsProbeResult.fromJson(it) }
                ?.takeIf { it.candidate.isAdblock }
            val pAdFallback = obj.optJSONObject("proxy_adblock_fallback")
                ?.let { DnsProbeResult.fromJson(it) }
                ?.takeIf { it.candidate.isAdblock }
            return DnsState(
                directRanked = dirList,
                directTestedAtMs = legacyTestedAt,
                directNetworkKey = legacyNetKey,
                directProfiles = profiles,
                proxyRanked = proxyList,
                proxyBest = pBest,
                proxyFallback = pFallback,
                proxyAdblockBest = pAd,
                proxyAdblockFallback = pAdFallback,
                proxyTestedAtMs = obj.optLong("proxy_tested_at_ms", 0L),
                proxyNetworkKey = obj.optString("proxy_network_key", ""),
                proxyNodeId = obj.optString("proxy_node_id", ""),
                proxyLastAttemptAtMs = obj.optLong("proxy_last_attempt_at_ms", 0L),
                proxyConsecutiveFailures = obj.optInt("proxy_consecutive_failures", 0).coerceAtLeast(0),
                proxyLastAttemptKey = obj.optString("proxy_last_attempt_key", ""),
            )
        }
    }
}

/**
 * Двухконтурный DPI-устойчивый движок подбора DNS для Umiray Android (T-025):
 * 1) Bootstrap / Direct DNS (строго без фильтрующих AdBlock-серверов):
 *    - случайный TXID (SecureRandom) и строгая проверка RFC 5452 §9.1 (адрес/порт, TXID, Question, RR);
 *    - обязательная привязка сокета к физической сети (ошибка bindSocket не игнорируется);
 *    - сохранение NXDOMAIN (RCODE 3) в системном DnsResolver без лишних повторов;
 *    - отмена и общий бюджет времени (4500 мс) с первой попытки, ограниченный пул потоков;
 *    - объединение одновременных проб по ключу сети и отбрасывание устаревших результатов.
 * 2) Proxy DNS (внутри активного выхода через авторизованный `probe-in`):
 *    - синхронизирует `probe` на текущий активный узел перед замером;
 *    - привязывает кэш к паре `(networkKey, activeNodeId)` и не продлевает кэш при пустом результате;
 *    - строго разделяет обычные и фильтрующие (AdBlock) кандидаты + держит резервный сервер внутри выхода.
 */
object UmirayDnsEngine {
    private const val TAG = "UmirayDns"
    private const val STATE_FILE = "dns_state.json"
    const val DIRECT_REFRESH_INTERVAL_MS = 12L * 3600L * 1000L
    const val DIRECT_MAX_AGE_MS = 24L * 3600L * 1000L
    const val PROXY_REFRESH_INTERVAL_MS = 24L * 3600L * 1000L
    const val PROXY_MAX_AGE_MS = 7L * 24L * 3600L * 1000L
    private const val BASE_RETRY_BACKOFF_MS = 5L * 60L * 1000L
    private const val MAX_RETRY_BACKOFF_MS = 60L * 60L * 1000L
    private const val LIVE_TOTAL_BUDGET_MS = 4500L

    internal var clockMs: () -> Long = { System.currentTimeMillis() }

    @Volatile
    var onDirectFallbackOccurred: ((networkKey: String, networkKind: String) -> Unit)? = null

    private fun daemonFactory(prefix: String): ThreadFactory {
        var n = 0
        return ThreadFactory { r ->
            Thread(r, "$prefix-${++n}").apply { isDaemon = true }
        }
    }

    private val probePool = Executors.newFixedThreadPool(6, daemonFactory("umiray-dns-probe"))
    private val localDnsExec = Executors.newFixedThreadPool(8, daemonFactory("umiray-dns-local"))
    private val directDeadlines = java.util.concurrent.ScheduledThreadPoolExecutor(
        1, daemonFactory("umiray-dns-deadline")
    ).apply { removeOnCancelPolicy = true }
    private val secureRng = SecureRandom()
    private val stateLock = Any()
    private val inflightDirectProbes = ConcurrentHashMap<String, CompletableFuture<DnsState>>()
    private val inflightProxyProbes = ConcurrentHashMap<String, CompletableFuture<DnsState>>()

    @Volatile
    private var cachedState: DnsState? = null

    /**
     * Нефильтрующие кандидаты для bootstrap и Direct DNS (без AdGuard, чтобы отключение AdBlock
     * гарантировало отсутствие скрытой фильтрации, а bootstrap не зависел от фильтрующего DNS).
     */
    val DIRECT_CANDIDATES: List<DnsCandidate> = listOf(
        DnsCandidate("yandex-udp", "Yandex 77.88.8.8", "udp", "77.88.8.8", 53, isAdblock = false),
        DnsCandidate("yandex-udp-2", "Yandex 77.88.8.1", "udp", "77.88.8.1", 53, isAdblock = false),
        DnsCandidate("nsdi-udp", "НСДИ 195.208.4.1", "udp", "195.208.4.1", 53, isAdblock = false),
        DnsCandidate("google-doh", "Google DoH 8.8.8.8", "https", "8.8.8.8", 443, "/dns-query", isAdblock = false),
        DnsCandidate("cf-doh", "Cloudflare DoH 1.1.1.1", "https", "1.1.1.1", 443, "/dns-query", isAdblock = false),
        DnsCandidate("quad9-unsecured-doh", "Quad9 DoH 9.9.9.10", "https", "9.9.9.10", 443, "/dns-query", isAdblock = false),
        DnsCandidate("google-udp", "Google 8.8.8.8", "udp", "8.8.8.8", 53, isAdblock = false),
        DnsCandidate("cf-udp", "Cloudflare 1.1.1.1", "udp", "1.1.1.1", 53, isAdblock = false),
        DnsCandidate("system-local", "Системный DNS", "local", "system", 0, isAdblock = false),
    )

    val PROXY_CANDIDATES: List<DnsCandidate> = listOf(
        DnsCandidate("cf-doh", "Cloudflare 1.1.1.1", "https", "1.1.1.1", 443, "/dns-query", isAdblock = false),
        DnsCandidate("cf-doh-2", "Cloudflare 1.0.0.1", "https", "1.0.0.1", 443, "/dns-query", isAdblock = false),
        DnsCandidate("google-doh", "Google 8.8.8.8", "https", "8.8.8.8", 443, "/dns-query", isAdblock = false),
        DnsCandidate("quad9-unsecured-doh", "Quad9 9.9.9.10", "https", "9.9.9.10", 443, "/dns-query", isAdblock = false),
        DnsCandidate("dnssb-doh", "DNS.SB 185.222.222.222", "https", "185.222.222.222", 443, "/dns-query", isAdblock = false),
        DnsCandidate("adguard-doh", "AdGuard 94.140.14.14", "https", "94.140.14.14", 443, "/dns-query", isAdblock = true),
        DnsCandidate("adguard-doh-2", "AdGuard 94.140.15.15", "https", "94.140.15.15", 443, "/dns-query", isAdblock = true),
    )

    fun loadState(context: Context): DnsState {
        cachedState?.let { return it }
        synchronized(stateLock) {
            cachedState?.let { return it }
            val loaded = try {
                val f = File(context.applicationContext.filesDir, STATE_FILE)
                if (f.isFile) DnsState.fromJson(JSONObject(f.readText())) else DnsState()
            } catch (_: Exception) {
                DnsState()
            }
            cachedState = loaded
            return loaded
        }
    }

    private fun saveState(context: Context, state: DnsState) {
        synchronized(stateLock) {
            cachedState = state
            try {
                val f = File(context.applicationContext.filesDir, STATE_FILE)
                val tmp = File(context.applicationContext.filesDir, "$STATE_FILE.tmp")
                tmp.writeText(state.toJson().toString())
                if (!tmp.renameTo(f)) {
                    f.writeText(state.toJson().toString())
                    tmp.delete()
                }
                Unit
            } catch (e: Exception) {
                Log.w(TAG, "saveState failed: ${e.message}")
            }
        }
    }

    fun inferNetworkKind(networkKey: String): String = when {
        networkKey.startsWith("wifi:") -> "wifi"
        networkKey.startsWith("cell:") -> "cellular"
        networkKey.startsWith("eth:") -> "ethernet"
        else -> ""
    }

    internal fun profileKeyFor(networkKey: String, networkKind: String = ""): String {
        val explicit = when (networkKind.trim().lowercase()) {
            "wifi", "cellular", "ethernet" -> networkKind.trim().lowercase()
            else -> ""
        }
        return explicit.ifEmpty { inferNetworkKind(networkKey) }
    }

    internal fun failureBackoffMs(consecutiveFailures: Int): Long {
        if (consecutiveFailures <= 0) return 0L
        val shift = (consecutiveFailures - 1).coerceIn(0, 4)
        return (BASE_RETRY_BACKOFF_MS shl shift).coerceAtMost(MAX_RETRY_BACKOFF_MS)
    }

    fun directProfileFor(state: DnsState, networkKey: String, networkKind: String = ""): DirectDnsProfile {
        val key = profileKeyFor(networkKey, networkKind)
        if (key.isEmpty()) return DirectDnsProfile()
        return state.directProfiles[key] ?: DirectDnsProfile()
    }

    fun isDirectFresh(
        state: DnsState,
        networkKey: String,
        networkKind: String = "",
        nowMs: Long = clockMs(),
    ): Boolean {
        if (networkKey.isBlank()) return false
        val profile = directProfileFor(state, networkKey, networkKind)
        if (profile.ranked.isEmpty() || profile.networkKey != networkKey) return false
        return (nowMs - profile.testedAtMs) in 0 until DIRECT_MAX_AGE_MS
    }

    fun needsDirectRefresh(
        state: DnsState,
        networkKey: String,
        networkKind: String = "",
        nowMs: Long = clockMs(),
    ): Boolean {
        if (networkKey.isBlank()) return false
        val profile = directProfileFor(state, networkKey, networkKind)
        val age = nowMs - profile.testedAtMs
        val staleOrDifferent = profile.ranked.isEmpty() ||
            profile.networkKey != networkKey ||
            age < 0 ||
            age >= DIRECT_REFRESH_INTERVAL_MS
        if (!staleOrDifferent) return false
        if (profile.lastAttemptNetworkKey == networkKey && profile.consecutiveFailures > 0) {
            val backoff = failureBackoffMs(profile.consecutiveFailures)
            if ((nowMs - profile.lastAttemptAtMs) in 0 until backoff) return false
        }
        return true
    }

    fun isProxyFresh(
        state: DnsState,
        networkKey: String = "",
        activeNodeId: String = "",
        nowMs: Long = clockMs(),
    ): Boolean {
        if (state.proxyBest == null && state.proxyAdblockBest == null) return false
        if (networkKey.isBlank() || state.proxyNetworkKey != networkKey) return false
        if (activeNodeId.isBlank() || state.proxyNodeId != activeNodeId) return false
        return (nowMs - state.proxyTestedAtMs) in 0 until PROXY_MAX_AGE_MS
    }

    fun needsProxyRefresh(
        state: DnsState,
        networkKey: String,
        activeNodeId: String,
        nowMs: Long = clockMs(),
    ): Boolean {
        if (networkKey.isBlank() || activeNodeId.isBlank()) return false
        val age = nowMs - state.proxyTestedAtMs
        val staleOrDifferent = (state.proxyBest == null && state.proxyAdblockBest == null) ||
            state.proxyNetworkKey != networkKey ||
            state.proxyNodeId != activeNodeId ||
            age < 0 ||
            age >= PROXY_REFRESH_INTERVAL_MS
        if (!staleOrDifferent) return false
        val attemptKey = "$networkKey|$activeNodeId"
        if (state.proxyLastAttemptKey == attemptKey && state.proxyConsecutiveFailures > 0) {
            val backoff = failureBackoffMs(state.proxyConsecutiveFailures)
            if ((nowMs - state.proxyLastAttemptAtMs) in 0 until backoff) return false
        }
        return true
    }

    /** Возвращает проверенного победителя Direct DNS только если кэш актуален для текущей сети. */
    fun validDirectWinner(
        state: DnsState,
        networkKey: String,
        networkKind: String = "",
        nowMs: Long = clockMs(),
    ): DnsCandidate? {
        if (!isDirectFresh(state, networkKey, networkKind, nowMs)) return null
        return directProfileFor(state, networkKey, networkKind)
            .ranked.firstOrNull { !it.candidate.isAdblock }?.candidate
    }

    /** Чистое обновление состояния при успешном замере Direct DNS (удобно для JUnit). */
    internal fun applyDirectProbeSuccess(
        prev: DnsState,
        networkKey: String,
        networkKind: String,
        top: List<DnsProbeResult>,
        nowMs: Long,
    ): DnsState {
        if (top.isEmpty() || networkKey.isBlank()) return prev
        val filtered = top.filter { !it.candidate.isAdblock }
        if (filtered.isEmpty()) return prev
        val pKey = profileKeyFor(networkKey, networkKind)
        val profiles = prev.normalizedProfiles().toMutableMap()
        if (pKey.isNotEmpty()) {
            profiles[pKey] = DirectDnsProfile(
                ranked = filtered,
                testedAtMs = nowMs,
                networkKey = networkKey,
                lastAttemptAtMs = nowMs,
                lastAttemptNetworkKey = networkKey,
                consecutiveFailures = 0,
            )
        }
        return prev.copy(
            directRanked = filtered,
            directTestedAtMs = nowMs,
            directNetworkKey = networkKey,
            directProfiles = profiles,
        )
    }

    /** Чистое обновление счётчика отказа Direct DNS без продления testedAtMs. */
    internal fun applyDirectProbeFailure(
        prev: DnsState,
        networkKey: String,
        networkKind: String,
        nowMs: Long,
    ): DnsState {
        val pKey = profileKeyFor(networkKey, networkKind)
        if (pKey.isEmpty() || networkKey.isBlank()) return prev
        val profiles = prev.normalizedProfiles().toMutableMap()
        val old = profiles[pKey] ?: DirectDnsProfile()
        val nextFailures = if (old.lastAttemptNetworkKey == networkKey) old.consecutiveFailures + 1 else 1
        profiles[pKey] = old.copy(
            lastAttemptAtMs = nowMs,
            lastAttemptNetworkKey = networkKey,
            consecutiveFailures = nextFailures,
        )
        return prev.copy(directProfiles = profiles)
    }

    /** Чистое обновление состояния при успешном замере Proxy DNS (с проверкой актуальности). */
    internal fun applyProxyProbeSuccess(
        prev: DnsState,
        networkKey: String,
        activeNodeId: String,
        results: List<DnsProbeResult>,
        nowMs: Long,
        isStillValid: Boolean = true,
    ): DnsState {
        if (!isStillValid || results.isEmpty() || networkKey.isBlank() || activeNodeId.isBlank()) return prev
        val sorted = results.sortedWith(
            compareByDescending<DnsProbeResult> { it.resolvedCount }
                .thenBy { it.latencyMs }
        )
        val generalRanked = sorted.filter { !it.candidate.isAdblock }
        val adblockRanked = sorted.filter { it.candidate.isAdblock }
        return prev.copy(
            proxyRanked = sorted.take(7),
            proxyBest = generalRanked.getOrNull(0),
            proxyFallback = generalRanked.getOrNull(1),
            proxyAdblockBest = adblockRanked.getOrNull(0),
            proxyAdblockFallback = adblockRanked.getOrNull(1),
            proxyTestedAtMs = nowMs,
            proxyNetworkKey = networkKey,
            proxyNodeId = activeNodeId,
            proxyLastAttemptAtMs = nowMs,
            proxyConsecutiveFailures = 0,
            proxyLastAttemptKey = "$networkKey|$activeNodeId",
        )
    }

    /** Чистое обновление счётчика отказа Proxy DNS без продления proxyTestedAtMs. */
    internal fun applyProxyProbeFailure(
        prev: DnsState,
        networkKey: String,
        activeNodeId: String,
        nowMs: Long,
    ): DnsState {
        if (networkKey.isBlank() || activeNodeId.isBlank()) return prev
        val attemptKey = "$networkKey|$activeNodeId"
        val nextFailures = if (prev.proxyLastAttemptKey == attemptKey) prev.proxyConsecutiveFailures + 1 else 1
        return prev.copy(
            proxyLastAttemptAtMs = nowMs,
            proxyConsecutiveFailures = nextFailures,
            proxyLastAttemptKey = attemptKey,
        )
    }

    /**
     * Формирует актуальную цепочку Proxy DNS (основной + резервы) для [ProxyDnsFailoverRelay].
     * Кэшированные победители применяются ТОЛЬКО при совпадении `(networkKey, activeNodeId)` и срока;
     * устаревшие результаты другой сети/узла не подставляются.
     */
    fun buildProxyRelayChain(
        state: DnsState,
        networkKey: String,
        activeNodeId: String,
        adblockEnabled: Boolean,
    ): ProxyDnsRelayChain {
        val fresh = isProxyFresh(state, networkKey, activeNodeId)
        val filterOrder = LinkedHashMap<String, DnsCandidate>()
        val generalOrder = LinkedHashMap<String, DnsCandidate>()

        if (fresh) {
            state.proxyAdblockBest?.candidate?.takeIf { it.isAdblock }?.let { filterOrder[it.id] = it }
            state.proxyAdblockFallback?.candidate?.takeIf { it.isAdblock }?.let { filterOrder[it.id] = it }
            for (r in state.proxyRanked) {
                if (r.candidate.isAdblock) filterOrder.putIfAbsent(r.candidate.id, r.candidate)
                else generalOrder.putIfAbsent(r.candidate.id, r.candidate)
            }
            state.proxyBest?.candidate?.takeIf { !it.isAdblock }?.let {
                val ordered = LinkedHashMap<String, DnsCandidate>()
                ordered[it.id] = it
                state.proxyFallback?.candidate?.takeIf { fb -> !fb.isAdblock }?.let { fb -> ordered[fb.id] = fb }
                for ((k, v) in generalOrder) ordered.putIfAbsent(k, v)
                generalOrder.clear()
                generalOrder.putAll(ordered)
            }
        }

        // Если свежий замер подтвердил отсутствие фильтрующих серверов (proxyAdblockBest == null),
        // всё равно сохраняем резервные фильтрующие кандидаты в цепочке на случай восстановления по D-020,
        // а при их отказе релей немедленно перейдёт на generalOrder с флагом adblockDegraded=true.
        for (c in PROXY_CANDIDATES) {
            if (c.isAdblock) filterOrder.putIfAbsent(c.id, c)
            else generalOrder.putIfAbsent(c.id, c)
        }

        return ProxyDnsRelayChain(
            adblockEnabled = adblockEnabled,
            filteringCandidates = if (adblockEnabled) filterOrder.values.toList() else emptyList(),
            generalCandidates = generalOrder.values.toList(),
            networkKey = networkKey,
            nodeId = activeNodeId,
        )
    }

    /**
     * Запрашивает у доверенного Rust-слоя домен ТОЛЬКО активного выбранного узла (не рассылая
     * список всех узлов подписки и не раскрывая `server` в публичном `list_nodes`).
     */
    private fun fetchActiveBootstrapDomain(context: Context): String? {
        return try {
            UmirayNative.ensureInitialized(context)
            val raw = UmirayNative.invoke("internal_bootstrap_domain", "{}")
            val env = JSONObject(raw)
            if (!env.optBoolean("ok", false)) return null
            val domain = env.optJSONObject("data")?.optString("domain", "")?.trim()?.lowercase()
            if (domain.isNullOrEmpty() || domain == "null") null else domain
        } catch (_: Exception) {
            null
        }
    }

    fun buildDnsAQuery(domain: String): ByteArray {
        val id = secureRng.nextInt(0x10000)
        return DnsPacketCodec.buildQuery(domain, id, qtype = 1)
    }

    /** Выполняет один сырой DNS-запрос к конкретному кандидату, строго обходя TUN через [network]. */
    fun exchangeRaw(
        candidate: DnsCandidate,
        query: ByteArray,
        network: Network?,
        timeoutMs: Int = 1500,
        cancelToken: DnsCancelToken? = null,
    ): ByteArray? {
        if (cancelToken?.isCancelled() == true) return null
        return when (candidate.type) {
            "udp" -> exchangeUdp(candidate.host, candidate.port, query, network, timeoutMs, cancelToken)
            "https" -> exchangeDoHDirect(candidate.host, candidate.port, candidate.path, query, network, timeoutMs, cancelToken)
            "local" -> exchangeSystemLocal(query, network, timeoutMs, cancelToken)
            else -> null
        }
    }

    private fun exchangeUdp(
        host: String,
        port: Int,
        query: ByteArray,
        network: Network?,
        timeoutMs: Int,
        cancelToken: DnsCancelToken?,
    ): ByteArray? {
        if (cancelToken?.isCancelled() == true) return null
        var sock: DatagramSocket? = null
        var unregister: (() -> Unit)? = null
        return try {
            sock = DatagramSocket()
            sock.soTimeout = timeoutMs.coerceIn(200, 3000)
            // Регистрируем мгновенное закрытие сокета на cancelToken, чтобы прервать блокирующий receive()!
            val activeSock = sock
            unregister = cancelToken?.register {
                try {
                    activeSock.close()
                } catch (_: Exception) {
                }
            }
            if (cancelToken?.isCancelled() == true) return null
            // Привязка к физической сети ОБЯЗАТЕЛЬНА при наличии network — не игнорируем сбой,
            // чтобы пакет не ушёл в TUN и не вызвал петлю.
            if (network != null) {
                network.bindSocket(sock)
            }
            val addr = android.net.InetAddresses.parseNumericAddress(host)
            val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
            sock.connect(InetSocketAddress(addr, port))
            if (cancelToken?.isCancelled() == true) return null
            val sendPkt = DatagramPacket(query, query.size)
            sock.send(sendPkt)
            val buf = ByteArray(65_535)
            val recvPkt = DatagramPacket(buf, buf.size)
            sock.receive(recvPkt)
            if (cancelToken?.isCancelled() == true) return null
            val raw = buf.copyOf(recvPkt.length)
            val validation = DnsPacketCodec.validateResponse(
                query = query,
                response = raw,
                expectedSource = addr,
                expectedPort = port,
                actualSource = recvPkt.address,
                actualPort = recvPkt.port,
            )
            when {
                !validation.validPacket -> null
                !validation.truncated -> raw
                else -> exchangeTcp(addr, port, query, network, deadlineNs, cancelToken)
            }
        } catch (_: Exception) {
            null
        } finally {
            unregister?.invoke()
            try {
                sock?.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun exchangeTcp(
        addr: InetAddress, port: Int, query: ByteArray, network: Network?, deadlineNs: Long,
        cancelToken: DnsCancelToken?,
    ): ByteArray? {
        fun remaining() = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).toInt()
        return runCatching {
            java.net.Socket().use { socket ->
                val unregister = cancelToken?.register { runCatching { socket.close() } }
                try {
                    val available = remaining()
                    if (available <= 0 || cancelToken?.isCancelled() == true) return null
                    network?.bindSocket(socket)
                    socket.connect(InetSocketAddress(addr, port), available)
                    val output = java.io.DataOutputStream(socket.getOutputStream())
                    output.writeShort(query.size)
                    output.write(query)
                    val readBudget = remaining()
                    if (readBudget <= 0) return null
                    socket.soTimeout = readBudget
                    val input = java.io.DataInputStream(socket.getInputStream())
                    val answer = ByteArray(input.readUnsignedShort())
                    input.readFully(answer)
                    answer.takeIf {
                        cancelToken?.isCancelled() != true && remaining() >= 0 &&
                            DnsPacketCodec.validateResponse(query, it).validPacket
                    }
                } finally {
                    unregister?.invoke()
                }
            }
        }.getOrNull()
    }

    internal fun resolveBootstrap(query: ByteArray, network: Network, cancelToken: DnsCancelToken): ByteArray? =
        exchangeSystemLocal(query, network, 2000, cancelToken)

    private fun exchangeDoHDirect(
        host: String,
        port: Int,
        path: String,
        query: ByteArray,
        network: Network?,
        timeoutMs: Int,
        cancelToken: DnsCancelToken?,
    ): ByteArray? {
        if (cancelToken?.isCancelled() == true) return null
        val budget = timeoutMs.coerceIn(250, 3500)
        val deadlineMs = (System.nanoTime() / 1_000_000L) + budget
        var conn: HttpURLConnection? = null
        var timeoutTask: java.util.concurrent.ScheduledFuture<*>? = null
        var unregister: (() -> Unit)? = null
        return try {
            val urlStr = if (port == 443) "https://$host$path" else "https://$host:$port$path"
            val url = URL(urlStr)
            val c = (if (network != null) {
                network.openConnection(url)
            } else {
                url.openConnection()
            } as HttpURLConnection)
            conn = c
            timeoutTask = directDeadlines.schedule(
                { runCatching { c.disconnect() } },
                (deadlineMs - System.nanoTime() / 1_000_000L).coerceAtLeast(1L), TimeUnit.MILLISECONDS
            )
            c.instanceFollowRedirects = false
            // Единый общий дедлайн на connect + write + read (не удваивается!)
            val halfConnect = minOf(budget, maxOf(250, (budget * 6) / 10))
            c.connectTimeout = halfConnect
            c.readTimeout = budget
            c.requestMethod = "POST"
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/dns-message")
            c.setRequestProperty("Accept", "application/dns-message")

            unregister = cancelToken?.register {
                try {
                    c.disconnect()
                } catch (_: Exception) {
                }
            }
            if (cancelToken?.isCancelled() == true) return null
            c.outputStream.use { it.write(query) }
            val remAfterWrite = (deadlineMs - (System.nanoTime() / 1_000_000L)).toInt()
            if (remAfterWrite <= 0 || cancelToken?.isCancelled() == true) return null
            c.readTimeout = remAfterWrite.coerceAtLeast(100)
            val code = c.responseCode
            val remAfterHeaders = (deadlineMs - (System.nanoTime() / 1_000_000L)).toInt()
            if (remAfterHeaders <= 0 || cancelToken?.isCancelled() == true) return null
            val out = if (code in 200..299) {
                val buf = ByteArray(4096)
                val baos = java.io.ByteArrayOutputStream()
                c.inputStream.use { inp ->
                    while (baos.size() < 16 * 1024) {
                        if (cancelToken?.isCancelled() == true || (System.nanoTime() / 1_000_000L) >= deadlineMs) {
                            return null
                        }
                        val n = inp.read(buf)
                        if (n <= 0) break
                        baos.write(buf, 0, n)
                    }
                }
                baos.toByteArray()
            } else {
                null
            }
            if (System.nanoTime() / 1_000_000L >= deadlineMs) return null
            if (out != null && DnsPacketCodec.validateResponse(query, out).validPacket) out else null
        } catch (_: Exception) {
            null
        } finally {
            timeoutTask?.cancel(false)
            unregister?.invoke()
            try {
                conn?.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    fun exchangeDoHViaProxyPort(
        candidate: DnsCandidate,
        query: ByteArray,
        timeoutMs: Int = 2500,
        proxyPortOverride: Int? = null,
        credsOverride: SessionCredentials? = null,
        cancelToken: DnsCancelToken? = null,
    ): ByteArray? {
        val urlStr = if (candidate.port == 443) {
            "https://${candidate.host}${candidate.path}"
        } else {
            "https://${candidate.host}:${candidate.port}${candidate.path}"
        }
        val resp = UmiraySessionAuth.httpsViaProbeProxy(
            urlStr = urlStr,
            method = "POST",
            headers = mapOf(
                "Content-Type" to "application/dns-message",
                "Accept" to "application/dns-message",
            ),
            requestBody = query,
            connectTimeoutMs = timeoutMs,
            readTimeoutMs = timeoutMs,
            maxResponseBytes = 16 * 1024,
            credsOverride = credsOverride,
            proxyPortOverride = proxyPortOverride,
            cancelToken = cancelToken,
            totalBudgetMs = timeoutMs,
        ) ?: return null
        if (resp.statusCode !in 200..299 || resp.body.isEmpty()) return null
        return if (DnsPacketCodec.validateResponse(query, resp.body).validPacket) resp.body else null
    }

    private fun exchangeDoHViaProbeProxy(
        candidate: DnsCandidate,
        query: ByteArray,
        timeoutMs: Int = 3500,
        cancelToken: DnsCancelToken? = null,
        credsOverride: SessionCredentials? = null,
    ): ByteArray? = exchangeDoHViaProxyPort(
        candidate = candidate,
        query = query,
        timeoutMs = timeoutMs,
        proxyPortOverride = null,
        cancelToken = cancelToken,
        credsOverride = credsOverride,
    )

    private fun exchangeSystemLocal(
        query: ByteArray,
        network: Network?,
        timeoutMs: Int,
        cancelToken: DnsCancelToken?,
    ): ByteArray? {
        val net = network ?: return null
        if (cancelToken?.isCancelled() == true) return null
        val signal = CancellationSignal()
        val latch = CountDownLatch(1)
        val result = AtomicReference<ByteArray?>(null)
        val unregister = cancelToken?.register {
            try {
                signal.cancel()
            } catch (_: Exception) {
            }
            latch.countDown()
        }
        try {
            if (cancelToken?.isCancelled() == true) return null
            DnsResolver.getInstance().rawQuery(
                net,
                query,
                DnsResolver.FLAG_EMPTY,
                localDnsExec,
                signal,
                object : DnsResolver.Callback<ByteArray> {
                    override fun onAnswer(answer: ByteArray, rcode: Int) {
                        // Принимаем NOERROR (0) и NXDOMAIN (3) — не отбрасываем валидный NXDOMAIN!
                        if ((rcode == 0 || rcode == 3) && answer.isNotEmpty()) {
                            val check = DnsPacketCodec.validateResponse(query, answer)
                            if (check.isUsableLiveResponse()) {
                                result.set(answer)
                            }
                        }
                        latch.countDown()
                    }

                    override fun onError(error: DnsResolver.DnsException) {
                        latch.countDown()
                    }
                }
            )
            val deadline = (System.nanoTime() / 1_000_000L) + timeoutMs.toLong().coerceAtLeast(200L)
            while (latch.count > 0) {
                if (cancelToken?.isCancelled() == true) {
                    signal.cancel()
                    return null
                }
                val rem = deadline - (System.nanoTime() / 1_000_000L)
                if (rem <= 0L) {
                    signal.cancel()
                    break
                }
                latch.await(minOf(rem, 120L), TimeUnit.MILLISECONDS)
            }
        } catch (_: Exception) {
        } finally {
            unregister?.invoke()
        }
        return result.get()
    }

    /**
     * Отказоустойчивый резолв для `LocalDNSTransport.exchange()` (bootstrap / local DNS):
     * - соблюдает мгновенную отмену (закрывает активный сокет/соединение) с первой попытки;
     * - укладывается в жёсткий общий бюджет [LIVE_TOTAL_BUDGET_MS] (4500 мс);
     * - проверяет ответы по RFC 5452 §9.1 и не повторяет `system-local` дважды;
     * - использует строго нефильтрующих кандидатов актуальной сети.
     */
    fun resolveDirectWithFallback(
        context: Context,
        query: ByteArray,
        network: Network?,
        cancelToken: DnsCancelToken,
        networkKey: String = "",
        networkKind: String = "",
    ): ByteArray? {
        val state = loadState(context)
        val ordered = LinkedHashMap<String, DnsCandidate>()
        // Используем сохранённый рейтинг Direct ТОЛЬКО если профиль относится к текущей сети и не устарел
        if (isDirectFresh(state, networkKey, networkKind)) {
            for (r in directProfileFor(state, networkKey, networkKind).ranked) {
                if (!r.candidate.isAdblock) ordered[r.candidate.id] = r.candidate
            }
        }
        for (c in DIRECT_CANDIDATES) {
            if (!c.isAdblock && !ordered.containsKey(c.id)) ordered[c.id] = c
        }

        // Максимум 3 кандидата в рабочем пути + общий бюджет 4500 мс (включая system-local, без дубля)
        val candidates = ordered.values.take(3).toMutableList()
        if (candidates.none { it.type == "local" }) {
            DIRECT_CANDIDATES.firstOrNull { it.type == "local" }?.let { candidates.add(it) }
        }

        val deadlineMs = (System.nanoTime() / 1_000_000L) + LIVE_TOTAL_BUDGET_MS
        val effectiveKind = profileKeyFor(networkKey, networkKind)
        for ((idx, cand) in candidates.withIndex()) {
            if (cancelToken.isCancelled()) return null
            val remaining = (deadlineMs - (System.nanoTime() / 1_000_000L)).toInt()
            if (remaining < 250) break
            val attemptCap = if (idx == 0) 1200 else 1400
            val timeout = minOf(attemptCap, remaining)
            val ans = exchangeRaw(cand, query, network, timeout, cancelToken) ?: continue
            if (cancelToken.isCancelled() || System.nanoTime() / 1_000_000L >= deadlineMs) return null
            val validated = DnsPacketCodec.validateResponse(query, ans)
            if (validated.isUsableLiveResponse()) {
                if (idx > 0) {
                    UmiraySmartEngine.appendLog(
                        context,
                        "dns",
                        "bootstrap/direct DNS fallback: ${cand.label} (попытка #${idx + 1})"
                    )
                    SmartDevDiagnostics.recordDnsEvent(
                        context,
                        sessionGen = UmiraySessionAuth.current()?.generation ?: 0L,
                        netGen = UmiraySmartEngine.currentNetworkGeneration(),
                        scope = "direct",
                        netKind = effectiveKind.ifEmpty { "unknown" },
                        networkKey = networkKey,
                        nodeId = null,
                        outcome = "fallback",
                        elapsedMs = ((System.nanoTime() / 1_000_000L) - (deadlineMs - LIVE_TOTAL_BUDGET_MS)).toInt().coerceAtLeast(0),
                        count = idx + 1,
                    )
                    onDirectFallbackOccurred?.invoke(networkKey, effectiveKind)
                }
                return ans
            }
        }
        return null
    }

    /**
     * Подбор нефильтрующих Bootstrap/Direct DNS напрямую на физической сети.
     * - Объединяет одновременные вызовы для одного [networkKey].
     * - Гонка идёт по нейтральным канаркам (`ya.ru`, `cloudflare.com`), не раскрывая имена узлов.
     * - Затем проверяет домен ТОЛЬКО активного VPN-узла на лидере (с продвижением резерва при отказе).
     * - Отбрасывает устаревший результат, если активная сеть сменилась во время замера.
     */
    fun probeDirectDns(
        context: Context,
        network: Network?,
        networkKey: String,
        reason: String,
        isStillCurrentNetwork: (() -> Boolean)? = null,
        cancelToken: DnsCancelToken? = null,
        networkKind: String = "",
    ): DnsState {
        fun current() = cancelToken?.isCancelled() != true && isStillCurrentNetwork?.invoke() != false
        if (networkKey.isBlank() || network == null || !current()) return loadState(context)
        val effectiveKind = profileKeyFor(networkKey, networkKind)
        val coalesceKey = networkKey.ifBlank { "default" }
        val newFuture = CompletableFuture<DnsState>()
        val existing = inflightDirectProbes.putIfAbsent(coalesceKey, newFuture)
        if (existing != null) {
            return try {
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
                while (current() && System.nanoTime() < deadline) {
                    try {
                        return existing.get(100, TimeUnit.MILLISECONDS)
                    } catch (_: java.util.concurrent.TimeoutException) {
                        continue
                    }
                }
                loadState(context)
            } catch (_: Exception) {
                loadState(context)
            }
        }

        try {
            val probeStartNs = System.nanoTime()
            val canaryDomains = listOf("ya.ru", "cloudflare.com")
            UmiraySmartEngine.appendLog(
                context,
                "dns",
                "подбор Direct/Bootstrap DNS ($reason, сеть=$coalesceKey)"
            )

            val tasks = DIRECT_CANDIDATES.filter { !it.isAdblock }.map { cand ->
                Callable<DnsProbeResult?> {
                    var okCount = 0
                    var totalMs = 0L
                    for (domain in canaryDomains) {
                        val q = buildDnsAQuery(domain)
                        val t0 = System.nanoTime()
                        val resp = UmiraySmartEngine.trackProbeTraffic {
                            exchangeRaw(cand, q, network, 1500, cancelToken)
                        }
                        val dt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                        if (resp != null && DnsPacketCodec.validateResponse(q, resp).isValidProbeAnswer()) {
                            okCount++
                            totalMs += dt
                        }
                    }
                    if (okCount == 0) return@Callable null
                    val avgMs = (totalMs / okCount).toInt().coerceAtLeast(1)
                    DnsProbeResult(cand, avgMs, okCount, canaryDomains.size)
                }
            }

            val results = mutableListOf<DnsProbeResult>()
            val futures = probePool.invokeAll(tasks, 6, TimeUnit.SECONDS)
            for (f in futures) {
                try {
                    if (!f.isCancelled) f.get()?.let { results.add(it) }
                } catch (_: Exception) {
                }
            }

            // Отбрасываем устаревший результат, если физическая сеть уже изменилась
            if (!current()) {
                SmartDevDiagnostics.recordDnsEvent(
                    context,
                    sessionGen = UmiraySessionAuth.current()?.generation ?: 0L,
                    netGen = UmiraySmartEngine.currentNetworkGeneration(),
                    scope = "direct",
                    netKind = effectiveKind.ifEmpty { "unknown" },
                    networkKey = networkKey,
                    nodeId = null,
                    outcome = if (cancelToken?.isCancelled() == true) "cancelled" else "stale",
                    elapsedMs = ((System.nanoTime() - probeStartNs) / 1_000_000L).toInt().coerceAtLeast(0),
                    count = results.size,
                )
                val cur = loadState(context)
                newFuture.complete(cur)
                return cur
            }

            results.sortWith(
                compareByDescending<DnsProbeResult> { it.resolvedCount }
                    .thenBy { it.latencyMs }
            )

            // Приватная проверка домена ТОЛЬКО активного VPN-узла: проверяем лидера и
            // только при его отказе переходим к #2/#3/#4 (не рассылаем имя узла всем DNS!).
            val activeDomain = fetchActiveBootstrapDomain(context)
            val top = results.take(4).toMutableList()
            if (!activeDomain.isNullOrBlank() && top.isNotEmpty()) {
                var verifiedIdx = -1
                for ((idx, item) in top.withIndex()) {
                    val q = buildDnsAQuery(activeDomain)
                    val resp = exchangeRaw(item.candidate, q, network, 1500, cancelToken)
                    if (resp != null && DnsPacketCodec.validateResponse(q, resp).isValidProbeAnswer()) {
                        verifiedIdx = idx
                        break
                    }
                }
                if (verifiedIdx > 0) {
                    val winner = top.removeAt(verifiedIdx)
                    top.add(0, winner)
                    UmiraySmartEngine.appendLog(
                        context,
                        "dns",
                        "bootstrap DNS скорректирован под активный узел: ${winner.candidate.label}"
                    )
                }
            }

            // Повторная сверка актуальности сети прямо перед записью (исключает поздние ответы!)
            if (!current()) {
                val cur = loadState(context)
                newFuture.complete(cur)
                return cur
            }

            val prev = loadState(context)
            // Не перезаписываем и не продлеваем кэш пустым провальным замером
            if (top.isEmpty()) {
                UmiraySmartEngine.appendLog(context, "dns", "Direct DNS: нет ответов (предыдущий кэш не продлён)")
                val updatedFail = synchronized(stateLock) {
                    val latest = loadState(context)
                    if (!current()) latest else applyDirectProbeFailure(latest, networkKey, effectiveKind, clockMs())
                        .also { saveState(context, it) }
                }
                SmartDevDiagnostics.recordDnsEvent(
                    context,
                    sessionGen = UmiraySessionAuth.current()?.generation ?: 0L,
                    netGen = UmiraySmartEngine.currentNetworkGeneration(),
                    scope = "direct",
                    netKind = effectiveKind.ifEmpty { "unknown" },
                    networkKey = networkKey,
                    nodeId = null,
                    outcome = "empty",
                    elapsedMs = ((System.nanoTime() - probeStartNs) / 1_000_000L).toInt().coerceAtLeast(0),
                    count = 0,
                )
                newFuture.complete(updatedFail)
                return updatedFail
            }

            val next = synchronized(stateLock) {
                val latest = loadState(context)
                if (!current()) latest else applyDirectProbeSuccess(latest, networkKey, effectiveKind, top, clockMs())
                    .also { saveState(context, it) }
            }

            val summary = top.take(3).joinToString(", ") {
                "${it.candidate.label} (${it.latencyMs}мс, ${it.resolvedCount}/${it.totalCount})"
            }
            UmiraySmartEngine.appendLog(context, "dns", "Direct/Bootstrap DNS выбран: $summary")
            SmartDevDiagnostics.recordDnsEvent(
                context,
                sessionGen = UmiraySessionAuth.current()?.generation ?: 0L,
                netGen = UmiraySmartEngine.currentNetworkGeneration(),
                scope = "direct",
                netKind = effectiveKind.ifEmpty { "unknown" },
                networkKey = networkKey,
                nodeId = null,
                outcome = "ok",
                elapsedMs = ((System.nanoTime() - probeStartNs) / 1_000_000L).toInt().coerceAtLeast(0),
                count = top.size,
            )
            newFuture.complete(next)
            return next
        } catch (e: Exception) {
            val fallback = loadState(context)
            newFuture.complete(fallback)
            return fallback
        } finally {
            inflightDirectProbes.remove(coalesceKey, newFuture)
        }
    }

    /**
     * Подбор Proxy DNS через текущий активный выход VPN (`probe-in` с проверенным `probe`).
     * - Проверяет успех выбора `probe` до и после замера и обязательно восстанавливает его.
     * - Проверяет актуальность сессии/сети/узла ([isStillValid]) до применения и перед сохранением.
     * - При частичном замере НЕ переносит устаревшего победителя под новый ключ/срок!
     * - При пустом результате НЕ продлевает старый кэш.
     */
    fun probeProxyDns(
        context: Context,
        force: Boolean = false,
        networkKey: String = "",
        activeNodeId: String = "",
        isStillValid: (() -> Boolean)? = null,
        cancelToken: DnsCancelToken? = null,
    ): DnsState {
        val prev = loadState(context)
        if (networkKey.isBlank() || activeNodeId.isBlank()) return prev
        if (!force && !needsProxyRefresh(prev, networkKey, activeNodeId)) return prev
        if (isStillValid != null && !isStillValid()) return prev
        if (cancelToken?.isCancelled() == true) return prev
        val creds = UmiraySessionAuth.current() ?: return prev
        if (!UmiraySmartEngine.isXrayAlive(creds)) return prev
        val fullProfile = UmirayVpnService.usesFullProfile(creds.generation)
        val effectiveNodeId = activeNodeId.ifBlank { UmiraySmartEngine.getCurrentActiveNodeId(context) }
        val targetTag = if (effectiveNodeId.isNotBlank()) "node_$effectiveNodeId" else ""
        val coalesceKey = "${creds.generation}|$networkKey|$effectiveNodeId"
        val newFuture = CompletableFuture<DnsState>()
        val existing = inflightProxyProbes.putIfAbsent(coalesceKey, newFuture)
        if (existing != null) {
            return try {
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(14)
                while (cancelToken?.isCancelled() != true && isStillValid?.invoke() != false && System.nanoTime() < deadline) {
                    try {
                        return existing.get(100, TimeUnit.MILLISECONDS)
                    } catch (_: java.util.concurrent.TimeoutException) {
                        continue
                    }
                }
                loadState(context)
            } catch (_: Exception) {
                loadState(context)
            }
        }

        try {
            // Синхронизируем и ПРОВЕРЯЕМ probe под общим probeLock, чтобы конкуренция со Smart
            // не могла исказить или подменить выход во время замера Proxy DNS.
            val results = mutableListOf<DnsProbeResult>()
            val proxyStartNs = System.nanoTime()
            var selectorVerified = false
            UmiraySmartEngine.withProbeLock {
                if (isStillValid != null && !isStillValid()) return@withProbeLock
                if (UmiraySessionAuth.current()?.generation != creds.generation || targetTag.isBlank()) return@withProbeLock
                if (!fullProfile && UmiraySmartEngine.getSelectedXrayOutbound("live", creds) != targetTag) return@withProbeLock
                val prevSel = if (fullProfile) null else UmiraySmartEngine.getSelectedXrayOutbound("probe", creds)
                    ?: return@withProbeLock
                val batchCancel = DnsCancelToken()
                val detachCancel = cancelToken?.register { batchCancel.cancel() }
                try {
                    if (!fullProfile) {
                        val setOk = UmiraySmartEngine.selectXrayGroup("probe", targetTag, creds)
                        val confirmedBefore = setOk &&
                            UmiraySmartEngine.getSelectedXrayOutbound("probe", creds) == targetTag
                        if (!confirmedBefore) {
                            UmiraySmartEngine.appendLog(
                                context,
                                "dns",
                                "Proxy DNS: не удалось переключить probe на $targetTag — замер отменён"
                            )
                            return@withProbeLock
                        }
                    }
                    UmiraySmartEngine.appendLog(
                        context,
                        "dns",
                        "подбор Proxy DNS через текущий выход (${effectiveNodeId.ifBlank { "default" }}, сеть=${networkKey.ifBlank { "?" }}, кандидатов=${PROXY_CANDIDATES.size})"
                    )

                    val testDomains = listOf("api.telegram.org", "www.youtube.com")
                    val tasks = PROXY_CANDIDATES.map { cand ->
                        Callable<DnsProbeResult?> {
                            var ok = 0
                            var msSum = 0L
                            for (dom in testDomains) {
                                if (Thread.currentThread().isInterrupted || UmiraySessionAuth.current()?.generation != creds.generation || cancelToken?.isCancelled() == true) return@Callable null
                                if (isStillValid != null && !isStillValid()) return@Callable null
                                val q = buildDnsAQuery(dom)
                                val t0 = System.nanoTime()
                                val resp = exchangeDoHViaProbeProxy(cand, q, 3500, batchCancel, creds)
                                val dt = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                                if (resp != null && DnsPacketCodec.validateResponse(q, resp).isValidProbeAnswer()) {
                                    ok++
                                    msSum += dt
                                }
                            }
                            if (ok == 0) return@Callable null
                            DnsProbeResult(cand, (msSum / ok).toInt().coerceAtLeast(1), ok, testDomains.size)
                        }
                    }

                    val futures = probePool.invokeAll(tasks, 12, TimeUnit.SECONDS)
                    for (f in futures) {
                        try {
                            if (!f.isCancelled) f.get()?.let { results.add(it) }
                        } catch (_: Exception) {
                        }
                    }

                    val confirmedAfter = fullProfile ||
                        (UmiraySmartEngine.getSelectedXrayOutbound("probe", creds) == targetTag &&
                            UmiraySmartEngine.getSelectedXrayOutbound("live", creds) == targetTag)
                    selectorVerified = confirmedAfter
                    if (!confirmedAfter) {
                        UmiraySmartEngine.appendLog(
                            context,
                            "dns",
                            "Proxy DNS: probe изменился во время замера — результат отброшен"
                        )
                    }
                } finally {
                    batchCancel.cancel()
                    detachCancel?.invoke()
                    val restored = prevSel == null || (
                        UmiraySmartEngine.selectXrayGroup("probe", prevSel, creds) &&
                            UmiraySmartEngine.getSelectedXrayOutbound("probe", creds) == prevSel
                    )
                    selectorVerified = selectorVerified && restored && UmiraySessionAuth.current()?.generation == creds.generation
                }
            }

            val netKindStr = inferNetworkKind(networkKey).ifEmpty { "unknown" }
            if (!selectorVerified || UmiraySessionAuth.current()?.generation != creds.generation || cancelToken?.isCancelled() == true) {
                SmartDevDiagnostics.recordDnsEvent(
                    context, creds.generation, UmiraySmartEngine.currentNetworkGeneration(),
                    "proxy", netKindStr, networkKey, effectiveNodeId,
                    outcome = "cancelled",
                    elapsedMs = ((System.nanoTime() - proxyStartNs) / 1_000_000L).toInt().coerceAtLeast(0),
                    count = results.size,
                )
                val cur = loadState(context)
                newFuture.complete(cur)
                return cur
            }
            if (isStillValid != null && !isStillValid()) {
                UmiraySmartEngine.appendLog(
                    context,
                    "dns",
                    "Proxy DNS: сеть/узел/сессия изменились во время замера — поздний результат отброшен"
                )
                SmartDevDiagnostics.recordDnsEvent(
                    context, creds.generation, UmiraySmartEngine.currentNetworkGeneration(),
                    "proxy", netKindStr, networkKey, effectiveNodeId,
                    outcome = "stale",
                    elapsedMs = ((System.nanoTime() - proxyStartNs) / 1_000_000L).toInt().coerceAtLeast(0),
                    count = results.size,
                )
                val cur = loadState(context)
                newFuture.complete(cur)
                return cur
            }

            // Пустой замер НИКОГДА не продлевает старый 7-дневный кэш!
            if (results.isEmpty()) {
                UmiraySmartEngine.appendLog(
                    context,
                    "dns",
                    "Proxy DNS: ни один DoH-кандидат не ответил через текущий выход (кэш не продлён)"
                )
                val updatedFail = synchronized(stateLock) {
                    val latest = loadState(context)
                    if (cancelToken?.isCancelled() == true || isStillValid?.invoke() == false ||
                        UmiraySessionAuth.current()?.generation != creds.generation) latest
                    else applyProxyProbeFailure(latest, networkKey, effectiveNodeId, clockMs())
                        .also { saveState(context, it) }
                }
                SmartDevDiagnostics.recordDnsEvent(
                    context, creds.generation, UmiraySmartEngine.currentNetworkGeneration(),
                    "proxy", netKindStr, networkKey, effectiveNodeId,
                    outcome = "empty",
                    elapsedMs = ((System.nanoTime() - proxyStartNs) / 1_000_000L).toInt().coerceAtLeast(0),
                    count = 0,
                )
                newFuture.complete(updatedFail)
                return updatedFail
            }

            val next = synchronized(stateLock) {
                val latest = loadState(context)
                val stillValid = cancelToken?.isCancelled() != true &&
                    isStillValid?.invoke() != false &&
                    UmiraySessionAuth.current()?.generation == creds.generation
                if (!stillValid) latest
                else applyProxyProbeSuccess(latest, networkKey, effectiveNodeId, results, clockMs(), stillValid)
                    .also { saveState(context, it) }
            }

            UmiraySmartEngine.appendLog(
                context,
                "dns",
                "Proxy DNS выбран: основной=${next.proxyBest?.candidate?.label ?: "нет"}, резерв=${next.proxyFallback?.candidate?.label ?: "нет"}, adblock=${next.proxyAdblockBest?.candidate?.label ?: "нет"} (резерв=${next.proxyAdblockFallback?.candidate?.label ?: "нет"})"
            )
            SmartDevDiagnostics.recordDnsEvent(
                context, creds.generation, UmiraySmartEngine.currentNetworkGeneration(),
                "proxy", netKindStr, networkKey, effectiveNodeId,
                outcome = "ok",
                elapsedMs = ((System.nanoTime() - proxyStartNs) / 1_000_000L).toInt().coerceAtLeast(0),
                count = results.size,
            )
            newFuture.complete(next)
            return next
        } catch (_: Exception) {
            val fallback = loadState(context)
            newFuture.complete(fallback)
            return fallback
        } finally {
            inflightProxyProbes.remove(coalesceKey, newFuture)
        }
    }
}
