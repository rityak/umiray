package com.umiray.client

import android.content.Context
import android.net.TrafficStats
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.Future
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

data class SmartLteFilter(
    val policy: String = "off",
    val keywords: List<String> = listOf(
        "lte",
        "4g",
        "wl",
        "бс",
        "белые списки",
        "белый список",
        "белых списков",
        "белого списка",
        "белый интернет",
        "white list",
        "whitelist",
        "мост",
        "обход",
        "антиглушилка",
        "глушилка",
    ),
    val matchSourceName: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("policy", policy)
        .put("keywords", JSONArray(keywords))
        .put("match_source_name", matchSourceName)

    companion object {
        fun fromJson(obj: JSONObject?): SmartLteFilter {
            val defaults = SmartLteFilter()
            return if (obj == null) defaults else SmartLteFilter(
                policy = obj.optString("policy", defaults.policy),
                keywords = obj.optJSONArray("keywords")?.let { words ->
                    List(words.length()) { words.getString(it) }
                } ?: defaults.keywords,
                matchSourceName = obj.optBoolean("match_source_name"),
            )
        }
    }
}

/** Одновременно существует только одно пробуждение Rust. */
internal class SmartRetryTimer(
    private val scheduleTask: (Long, () -> Unit) -> (() -> Unit),
) {
    private var ticket = 0L
    private var cancelTask: (() -> Unit)? = null

    @Synchronized
    fun schedule(command: JSONObject, due: (JSONObject) -> Unit) {
        val retryId = command.getLong("retry_id")
        val delayMs = command.getLong("delay_ms")
        cancel()
        val scheduledTicket = ticket
        cancelTask = scheduleTask(delayMs) {
            val current = synchronized(this) {
                if (ticket != scheduledTicket) false else {
                    ticket++
                    cancelTask = null
                    true
                }
            }
            if (current) due(JSONObject().put("type", "retry_due").put("retry_id", retryId))
        }
    }

    @Synchronized
    fun cancel() {
        ticket++
        cancelTask?.invoke()
        cancelTask = null
    }
}

internal fun smartNodeAllowed(
    nodeId: String,
    networkKind: String,
    manualMode: Boolean? = null,
    invoke: (String, String) -> String = UmirayNative::invoke,
): Boolean = runCatching {
    val request = JSONObject().put("target_node_id", nodeId).put("network_kind", networkKind)
    manualMode?.let { request.put("manual_mode", it) }
    val response = JSONObject(invoke("internal_smart_check_node_allowed", request.toString()))
    response.optBoolean("ok") && response.optBoolean("data")
}.getOrDefault(false)

internal fun readSmartSettingsStrict(
    readNative: () -> String,
    readBackup: () -> String,
): SmartSettings {
    val nativeFailure = try {
        val response = JSONObject(readNative())
        check(response.getBoolean("ok")) { "Не удалось прочитать настройки Smart через FFI" }
        return SmartSettings.fromJson(response.getJSONObject("data"))
    } catch (e: Exception) {
        e
    } catch (e: LinkageError) {
        e
    }

    try {
        return SmartSettings.fromJson(JSONObject(readBackup()))
    } catch (e: Exception) {
        throw IllegalStateException("Не удалось прочитать настройки Smart", nativeFailure).apply {
            addSuppressed(e)
        }
    }
}

/**
 * Настройки Умного режима Android (хранятся и валидируются в `umiray-core::smart` через FFI).
 * Поле `checkDepth` (`"auto"` | `"always"` | `"off"`, D-019) по умолчанию `"auto"`.
 */
data class SmartSettings(
    val checkDepth: String = "auto",
    val autoCheckEnabled: Boolean = true,
    val intervalMin: Int = 5,
    val autoSwitchEnabled: Boolean = true,
    val keepHighPing: Boolean = true,
    val checkTelegram: Boolean = true,
    val checkYoutube: Boolean = true,
    val checkInstagram: Boolean = false,
    val checkOpenAi: Boolean = false,
    val checkCloudflare: Boolean = false,
    val subAutoUpdateEnabled: Boolean = true,
    val subAutoUpdateHours: Int = 24,
    val autoWinnerSpeedTest: Boolean = false,
    val lteFilter: SmartLteFilter = SmartLteFilter(),
) {
    fun toJson(): JSONObject = JSONObject()
        .put("check_depth", normalizeDepth(checkDepth))
        .put("auto_check_enabled", autoCheckEnabled)
        .put("interval_min", intervalMin)
        .put("auto_switch_enabled", autoSwitchEnabled)
        .put("keep_high_ping", keepHighPing)
        .put("check_telegram", checkTelegram)
        .put("check_youtube", checkYoutube)
        .put("check_instagram", checkInstagram)
        .put("check_openai", checkOpenAi)
        .put("check_cloudflare", checkCloudflare)
        .put("sub_auto_update_enabled", subAutoUpdateEnabled)
        .put("sub_auto_update_hours", subAutoUpdateHours)
        .put("auto_winner_speed_test", autoWinnerSpeedTest)
        .put("lte_filter", lteFilter.toJson())

    companion object {
        fun normalizeDepth(raw: String?): String = when (raw?.trim()?.lowercase()) {
            "always" -> "always"
            "off" -> "off"
            else -> "auto"
        }

        fun fromJson(obj: JSONObject?): SmartSettings {
            if (obj == null) return SmartSettings()
            val iv = obj.optInt("interval_min", 5).coerceIn(1, 60)
            val subH = obj.optInt("sub_auto_update_hours", 24).coerceIn(1, 168)
            return SmartSettings(
                checkDepth = normalizeDepth(obj.optString("check_depth", "auto")),
                autoCheckEnabled = obj.optBoolean("auto_check_enabled", true),
                intervalMin = iv,
                autoSwitchEnabled = obj.optBoolean("auto_switch_enabled", true),
                keepHighPing = obj.optBoolean("keep_high_ping", true),
                checkTelegram = obj.optBoolean("check_telegram", true),
                checkYoutube = obj.optBoolean("check_youtube", true),
                checkInstagram = obj.optBoolean("check_instagram", false),
                checkOpenAi = obj.optBoolean("check_openai", false),
                checkCloudflare = obj.optBoolean("check_cloudflare", false),
                subAutoUpdateEnabled = obj.optBoolean("sub_auto_update_enabled", true),
                subAutoUpdateHours = subH,
                autoWinnerSpeedTest = obj.optBoolean("auto_winner_speed_test"),
                lteFilter = SmartLteFilter.fromJson(obj.optJSONObject("lte_filter")),
            )
        }
    }
}

data class TransferVerifyResult(
    val ok: Boolean,
    val bytesRead: Int,
    val latencyMs: Int,
    val error: String? = null,
)

/** При истечении срока закрываем сокет второго запроса до возврата селектора. */
internal fun <T> executeSmartPair(
    parallel: Boolean,
    executor: java.util.concurrent.Executor,
    first: () -> T,
    second: () -> T,
    deadlineNs: Long = System.nanoTime() + TimeUnit.SECONDS.toNanos(5),
    stopPeer: (CompletableFuture<T>) -> T = { error("Истёк срок парной пробы") },
): Pair<T, T> {
    if (!parallel) return first() to second()
    val peer = CompletableFuture.supplyAsync({ second() }, executor)
    val main = try {
        first()
    } catch (e: Throwable) {
        stopPeer(peer)
        throw e
    }
    val other = try {
        peer.get((deadlineNs - System.nanoTime()).coerceAtLeast(0), TimeUnit.NANOSECONDS)
    } catch (_: java.util.concurrent.TimeoutException) {
        stopPeer(peer)
    } catch (_: InterruptedException) {
        val stopped = stopPeer(peer)
        Thread.currentThread().interrupt()
        stopped
    }
    return main to other
}

/** Чистая граница владения селектором; вызывающий держит общий probeLock. */
internal data class SelectorProbeResult<T>(val value: T?, val verified: Boolean)

internal fun <T> verifiedSelectorProbe(
    target: String,
    read: () -> String?,
    select: (expected: String, target: String) -> Boolean,
    canRequest: () -> Boolean = { true },
    block: () -> T,
): SelectorProbeResult<T> {
    if (target.isBlank()) return SelectorProbeResult(null, false)
    val previous = read()?.takeIf { it.isNotBlank() } ?: return SelectorProbeResult(null, false)
    var result: T? = null
    var verified = false
    try {
        if ((target == previous || select(previous, target)) && read() == target && canRequest()) {
            result = block()
            verified = read() == target
        }
    } finally {
        val selected = read()
        val restored = selected == previous ||
            (selected == target && select(target, previous) && read() == previous)
        verified = verified && restored
    }
    return SelectorProbeResult(result, verified)
}

/**
 * Тонкий исполнитель команд модуля `umiray-core::smart` и менеджер логов Android (D-019, T-027).
 *
 * Архитектурное разделение ответственности:
 * - Вся логика выбора, глубины проверок, классификации, окна 3 попыток, задержек и отката живёт
 *   строго в Rust `umiray-core::smart` (доступна через `UmirayNative.invoke("smart_*")`).
 * - Kotlin-слой НЕ содержит собственных формул ранжирования или фонового выбора: он лишь
 *   исполняет команды (`run_probe`, `apply_outbound`, `verify_active_route`, `persist_selected_node`,
 *   `rollback_outbound`, `update_progress_watch`), сериализует доступ к `probe` с `UmirayDnsEngine`,
 *   проверяет выход до/после и возвращает обезличенные метрики обратно в Rust.
 * - Весь сетевой I/O выполняется строго ВНЕ блокировки FFI.
 */
object UmiraySmartEngine {
    // Xray пока не передаёт счётчики прогресса активных TUN-потоков.
    internal const val PASSIVE_STALL_WATCHER_ENABLED = false
    private const val TAG = "UmiraySmart"
    private const val SETTINGS_FILE = "smart_settings.json"
    private const val LOG_FILE = "umiray_app.log"
    private const val MAX_LOG_LINES = 320
    const val TRANSFER_64K_BYTES = 65_536
    const val TRANSFER_256K_BYTES = 262_144

    private const val URL_PING = "https://www.gstatic.com/generate_204"
    private const val URL_TG_STATIC_64K = "https://telegram.org/js/telegram-web-app.js"
    private const val URL_YOUTUBE = "https://www.youtube.com/generate_204"
    private const val URL_INSTAGRAM = "https://graph.instagram.com/me"
    private const val URL_OPENAI_MODELS = "https://api.openai.com/v1/models"
    private const val URL_CLOUDFLARE = "https://cp.cloudflare.com/generate_204"
    private const val WINNER_BYTES = 4 * 1024 * 1024
    private const val URL_WINNER = "https://speed.cloudflare.com/__down?bytes=4194304"
    private const val URL_VERIFY_64K = "https://speed.cloudflare.com/__down?bytes=65536"
    private const val URL_SPEED_256K = "https://speed.cloudflare.com/__down?bytes=262144"

    // Xray exposes one mutable probe target. Raise the worker limit only with
    // independently addressable selectors, each with its own lease.
    private const val PROBE_IN_TRANSFER_LIMIT = 1
    private val probeLock = ReentrantLock(true)
    private val switchLock = Any()
    private val rollbackLock = Any()
    private val smartScheduler = java.util.concurrent.ScheduledThreadPoolExecutor(1) { r ->
        Thread(r, "umiray-smart-retry").apply { isDaemon = true }
    }.apply { removeOnCancelPolicy = true }
    private val retryTimer = SmartRetryTimer { delayMs, task ->
        val future = smartScheduler.schedule({ task() }, delayMs, TimeUnit.MILLISECONDS)
        val cancel: () -> Unit = { future.cancel(false) }
        cancel
    }
    private var startupGeneration = 0L // Под switchLock.

    private val recoveryExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "umiray-smart-recovery").apply { isDaemon = true }
    }
    internal val discoveryExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "umiray-smart-discovery").apply { isDaemon = true }
    }
    internal val healthExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "umiray-smart-health").apply { isDaemon = true }
    }
    private val probeCancellationExecutor = Executors.newCachedThreadPool { r ->
        Thread(r, "umiray-smart-cancel").apply { isDaemon = true }
    }
    private val winnerSpeedExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "umiray-smart-winner").apply { isDaemon = true }
    }

    /** Общая граница с ручным выбором и инвалидацией поколения в службе. */
    internal inline fun <T> withSwitchLock(block: () -> T): T = synchronized(switchLock) { block() }

    @Volatile
    var onRecoveryFailed: ((Long, String) -> Unit)? = null
    private val logLock = Any()
    private const val SMART_PING_LIMIT = 6
    private const val SMART_PING_QUEUE_TIMEOUT_MS = 10_000L
    private val smartPingPool = Executors.newFixedThreadPool(
        SMART_PING_LIMIT,
        object : ThreadFactory {
            private val idx = AtomicInteger(0)
            override fun newThread(r: Runnable): Thread =
                Thread(r, "umiray-smart-ping-${idx.incrementAndGet()}").apply { isDaemon = true }
        }
    )
    private val transferPool = Executors.newFixedThreadPool(PROBE_IN_TRANSFER_LIMIT) { r ->
        Thread(r, "umiray-smart-transfer").apply { isDaemon = true }
    }
    private val verifyPool = Executors.newSingleThreadExecutor { r ->
        Thread(r, "umiray-smart-verify").apply { isDaemon = true }
    }
    private val pingPool = Executors.newFixedThreadPool(3) { r ->
        Thread(r, "umiray-manual-ping").apply { isDaemon = true }
    }
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    private val networkGenCounter = AtomicLong(0L)
    private data class NetworkIdentity(
        val handle: Long?, val key: String, val kind: String, val validated: Boolean, val metered: Boolean,
    )
    @Volatile private var networkIdentity = NetworkIdentity(null, "", "none", false, false)
    private val liveOperation = AtomicLong(0L)
    private val cancellationEpoch = AtomicLong(0L)
    private data class AppliedLiveSelection(
        val credentials: SessionCredentials, val runId: Long, val network: Long, val operation: Long, val target: String,
    )
    private var appliedLiveSelection: AppliedLiveSelection? = null // Под switchLock.
    private val runs = ProbeRuns()
    private val cancelledRunId get() = runs.cancelledThrough
    private val probeTrafficLock = Any()
    private var probeTrafficEpoch = 0L
    private var activeTrafficProbes = 0
    // HTTPS вызывает begin/end на потоке пробы, включая отдельный поток парной проверки.
    private val trafficProbe = ThreadLocal<CancellableProbe>()

    internal class CancellableProbe {
        val token = DnsCancelToken()
        @Volatile var cancelled = false
            private set
        // Под probeTrafficLock.
        var activeTraffic = 0

        fun <T> trackTraffic(block: () -> T): T {
            val previous = trafficProbe.get()
            trafficProbe.set(this)
            try {
                return block()
            } finally {
                if (previous == null) trafficProbe.remove() else trafficProbe.set(previous)
            }
        }

        fun cancel() {
            synchronized(probeTrafficLock) {
                if (cancelled) return
                cancelled = true
                if (activeTraffic != 0) {
                    activeTrafficProbes -= activeTraffic
                    activeTraffic = 0
                    probeTrafficEpoch++
                }
            }
            // Закрытие сокета может задержаться в сетевом стеке.
            probeCancellationExecutor.execute { token.cancel() }
        }
    }

    internal inline fun <T> trackProbeTraffic(block: () -> T): T {
        beginProbeTraffic()
        try {
            return block()
        } finally {
            endProbeTraffic()
        }
    }

    internal fun beginProbeTraffic() = synchronized(probeTrafficLock) {
        val probe = trafficProbe.get()
        if (probe?.cancelled == true) return@synchronized
        probeTrafficEpoch++
        activeTrafficProbes++
        if (probe != null) probe.activeTraffic++
    }

    internal fun endProbeTraffic() = synchronized(probeTrafficLock) {
        val probe = trafficProbe.get()
        if (probe?.cancelled == true) return@synchronized
        probeTrafficEpoch++
        activeTrafficProbes--
        if (probe != null) probe.activeTraffic--
    }

    internal fun quietProbeEpoch(): Long? = synchronized(probeTrafficLock) {
        probeTrafficEpoch.takeIf { activeTrafficProbes == 0 }
    }

    private val trafficGate = SmartTrafficGate()

    @Volatile
    var onProgressWatchChanged: ((Boolean) -> Unit)? = null

    @Volatile
    var onActiveNodeSwitched: ((String, String) -> Unit)? = null

    private val uuidRegex = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    private val secretParamRegex = Regex("(?i)(password|passwd|secret|token|pbk|sid|key|uuid|auth)=([^&\\s\"']+)")
    private val bearerRegex = Regex("(?i)(authorization|proxy-authorization)\\s*:\\s*(bearer|basic)\\s+[A-Za-z0-9._~+/=-]+")
    private val urlCredsRegex = Regex("(https?://)[^/@\\s]+@")

    fun <T> withProbeLock(block: () -> T): T = probeLock.withLock { block() }

    fun currentNetworkGeneration(): Long = networkGenCounter.get()

    private fun cancelRunsThrough(runId: Long) = runs.cancelThrough(runId)

    internal class ProbeRuns {
        val cancelledThrough = AtomicLong(0L)
        private val active = AtomicInteger()
        private val probes = ConcurrentHashMap<CancellableProbe, Long>()

        fun isActive(): Boolean = active.get() != 0

        fun <T> execute(block: () -> T): T {
            active.incrementAndGet()
            try {
                return block()
            } finally {
                active.decrementAndGet()
            }
        }

        fun cancelThrough(runId: Long) {
            cancelledThrough.updateAndGet { maxOf(it, runId) }
            probes.forEach { (probe, runningId) ->
                if (runningId <= runId) probe.cancel()
            }
        }

        fun <T> runProbe(runId: Long, probe: CancellableProbe, block: () -> T): T {
            probes[probe] = runId
            try {
                if (cancelledThrough.get() >= runId) probe.cancel()
                return probe.trackTraffic(block)
            } finally {
                probes.remove(probe)
            }
        }
    }

    /** Немедленно отменяет любые активные пробы Smart (вызывается при остановке/отзыве VPN). */
    fun cancelAllActiveProbes() {
        retryTimer.cancel()
        cancelRunsThrough(Long.MAX_VALUE / 2)
        cancellationEpoch.incrementAndGet()
    }

    /** Сбрасывает глобальный флаг аварийной отмены при старте новой VPN-сессии. */
    fun resetCancelBarrier() {
        cancellationEpoch.incrementAndGet()
        cancelledRunId.set(0L)
        trafficGate.reset()
        withSwitchLock { appliedLiveSelection = null }
    }

    fun scrub(text: String): String {
        var s = uuidRegex.replace(text, "<uuid>")
        s = secretParamRegex.replace(s, "$1=<redacted>")
        s = bearerRegex.replace(s, "$1: $2 <redacted>")
        s = urlCredsRegex.replace(s, "$1<redacted>@")
        return s
    }

    fun appendLog(context: Context, category: String, message: String) {
        val ts = synchronized(timeFmt) { timeFmt.format(Date()) }
        val clean = scrub(message).replace('\n', ' ').trim()
        val line = "$ts [$category] $clean"
        Log.i(TAG, line)
        synchronized(logLock) {
            try {
                val f = File(context.applicationContext.filesDir, LOG_FILE)
                val existing = if (f.isFile) f.readLines().takeLast(MAX_LOG_LINES - 1) else emptyList()
                val next = (existing + line).joinToString("\n") + "\n"
                f.writeText(next)
            } catch (_: Exception) {
            }
        }
    }

    fun getLogs(context: Context): JSONObject {
        val appLines = synchronized(logLock) {
            val f = File(context.applicationContext.filesDir, LOG_FILE)
            if (f.isFile) f.readLines().takeLast(250).map { scrub(it) } else emptyList()
        }
        return JSONObject().put("app_logs", JSONArray(appLines)).put("core_logs", JSONArray())
    }

    fun clearLogs(context: Context) {
        synchronized(logLock) {
            runCatching { File(context.applicationContext.filesDir, LOG_FILE).writeText("") }
        }
        SmartDevDiagnostics.clear(context)
    }

    fun loadSettingsStrict(context: Context): SmartSettings = readSmartSettingsStrict(
        readNative = {
            UmirayNative.ensureInitialized(context)
            UmirayNative.invoke("smart_get_settings", "{}")
        },
        readBackup = { File(context.applicationContext.filesDir, SETTINGS_FILE).readText() },
    )

    fun loadSettings(context: Context): SmartSettings = try {
        loadSettingsStrict(context)
    } catch (_: Exception) {
        SmartSettings()
    }

    /** Сохраняет настройки Smart через единый Rust-слой и сразу применяет синхронные команды (глубина/наблюдатель). */
    fun saveSettings(context: Context, settings: SmartSettings): SmartSettings {
        try {
            UmirayNative.ensureInitialized(context)
            val req = JSONObject().put("settings", settings.toJson())
            val env = JSONObject(UmirayNative.invoke("smart_set_settings", req.toString()))
            if (env.optBoolean("ok", false)) {
                val data = env.getJSONObject("data")
                val saved = SmartSettings.fromJson(data.optJSONObject("settings"))
                handleSyncCommands(context, data.optJSONArray("commands"))
                appendLog(
                    context,
                    "smart",
                    "настройки: глубина=${saved.checkDepth}, авто=${saved.autoCheckEnabled} (${saved.intervalMin}м), переключение=${saved.autoSwitchEnabled}, tg=${saved.checkTelegram}, yt=${saved.checkYoutube}, ig=${saved.checkInstagram}, openai=${saved.checkOpenAi}, cf=${saved.checkCloudflare}"
                )
                return saved
            }
            throw IllegalStateException("Не удалось сохранить настройки Smart: ${env.optString("error")}")
        } catch (e: Exception) {
            throw IllegalStateException("Не удалось сохранить настройки Smart", e)
        }
    }

    fun getSmartState(context: Context): JSONObject {
        UmirayNative.ensureInitialized(context)
        val env = JSONObject(UmirayNative.invoke("smart_get_state", "{}"))
        return if (env.optBoolean("ok", false)) env.optJSONObject("data") ?: JSONObject() else JSONObject()
    }

    /** Передаёт состояние активной физической сети в Rust Smart (обновляет глубину без перезапуска туннеля). */
    fun syncNetworkState(context: Context, phys: UmirayNetworkHelper.PhysicalNetworkInfo?): JSONObject = withSwitchLock {
        val identity = NetworkIdentity(phys?.network?.networkHandle, phys?.networkKey.orEmpty(),
            phys?.networkKind ?: "none", phys?.isValidated == true, phys?.isMetered == true)
        val gen = if (identity != networkIdentity || networkGenCounter.get() == 0L) {
            retryTimer.cancel()
            networkIdentity = identity
            trafficGate.reset()
            networkGenCounter.incrementAndGet()
        } else {
            networkGenCounter.get()
        }
        val ev = JSONObject()
            .put("type", "network_changed")
            .put(
                "network",
                JSONObject()
                    .put("kind", identity.kind)
                    .put("generation", gen)
                    .put("key", identity.key)
                    .put("validated", identity.validated)
                    .put("metered", identity.metered)
            )
        dispatchEventSync(context, ev)
    }

    fun notifyVpnConnected(context: Context, sessionGen: Long, activeNodeId: String?, profileRevision: Long): JSONObject {
        val managed = UmiraySessionAuth.current()?.let { it.generation == sessionGen && !it.fullProfile } == true
        val ev = JSONObject()
            .put("type", "vpn_connected")
            .put("session_gen", sessionGen)
            .put("active_node_id", activeNodeId?.takeIf { managed && it.isNotBlank() } ?: JSONObject.NULL)
            .put("profile_revision", profileRevision)
        return dispatchEventSync(context, ev)
    }

    fun notifyVpnDisconnected(context: Context): JSONObject {
        retryTimer.cancel()
        return dispatchEventSync(context, JSONObject().put("type", "vpn_disconnected"))
    }

    fun notifyManualModeChanged(context: Context, manualMode: Boolean): JSONObject {
        val ev = JSONObject()
            .put("type", "manual_mode_changed")
            .put("manual_mode", manualMode)
        return dispatchEventSync(context, ev)
    }

    fun notifyManualNodeSelected(context: Context, nodeId: String, profileRevision: Long): JSONObject {
        UmiraySessionStore.updateCachedActiveNode(context, nodeId)
        val ev = JSONObject()
            .put("type", "manual_node_selected")
            .put("node_id", nodeId)
            .put("profile_revision", profileRevision)
        return dispatchEventSync(context, ev)
    }

    /**
     * Неблокирующий запуск замера скорости (4 МиБ) для финалиста, выбранного пользователем внутри Smart.
     * Синхронно переводит автомат в `measuring_winner` (без I/O), а скачивание запускает на отдельном
     * daemon-потоке; ошибка или отмена никогда не отключают VPN и не мешают повторному выбору.
     */
    fun measureSmartSelectedNodeAsync(
        context: Context,
        nodeId: String,
        profileRevision: Long,
        sessionGen: Long,
    ) {
        val creds = UmiraySessionAuth.current()?.takeIf { !it.fullProfile && it.generation == sessionGen } ?: return
        val appCtx = context.applicationContext
        val ev = JSONObject()
            .put("type", "smart_node_switch_confirmed")
            .put("node_id", nodeId)
            .put("profile_revision", profileRevision)
        val data = dispatchEventRaw(appCtx, ev) ?: return
        val cmds = data.optJSONArray("commands") ?: return
        if (cmds.length() == 0) return

        var runId = 0L
        var hasRunProbe = false
        for (i in 0 until cmds.length()) {
            val cmd = cmds.optJSONObject(i) ?: continue
            when (cmd.optString("type")) {
                "cancel_inflight_probes" -> {
                    val rid = cmd.optLong("run_id", 0L)
                    if (rid > 0L) cancelRunsThrough(rid)
                }
                "run_probe" -> {
                    hasRunProbe = true
                    runId = maxOf(runId, cmd.optLong("run_id", 0L))
                }
            }
        }
        if (!hasRunProbe) return
        if (runId > 1L) {
            cancelRunsThrough(runId - 1L)
        }
        val st = data.optJSONObject("state") ?: JSONObject()
        val settings = loadSettings(appCtx)
        SmartDevDiagnostics.recordSmartStart(
            appCtx,
            sessionGen = st.optLong("session_generation", sessionGen),
            netGen = st.optLong("network_generation", networkGenCounter.get()),
            runId = runId,
            trigger = "smart-user-selected",
            checkDepth = st.optString("check_depth_setting", settings.checkDepth),
            effectiveDepth = st.optString("effective_depth", "basic"),
            manualMode = st.optBoolean("manual_mode", false),
            autoSwitch = settings.autoSwitchEnabled,
            autoCheck = settings.autoCheckEnabled,
            activeNodeId = nodeId,
        )
        val capturedRunId = runId
        winnerSpeedExecutor.execute {
            if (cancelledRunId.get() >= capturedRunId || !UmiraySessionAuth.isCurrent(creds) ||
                !UmirayVpnService.isSmartSessionAlive(sessionGen)) {
                return@execute
            }
            runCatching {
                executeCommandLoop(
                    context = appCtx,
                    initialCommands = cmds,
                    isSessionAlive = { UmirayVpnService.isSmartSessionAlive(sessionGen) },
                    credsOverride = creds,
                    onSwitched = { id, lbl -> onActiveNodeSwitched?.invoke(id, lbl) },
                )
            }.onFailure { e ->
                Log.w(TAG, "winner-speed probe skipped/failed: ${e.javaClass.simpleName}")
            }
        }
    }

    /**
     * Передаёт очередную выборку системных счётчиков трафика в Rust Smart (только когда активен
     * усиленный наблюдатель прогресса). В простое не будит сеть; при подозрении на зависание
     * выполняет возвращённые Rust команды проверки текущего узла.
     */
    fun feedTrafficSample(
        context: Context,
        sessionGen: Long,
        isSessionAlive: () -> Boolean,
        activeTunUserFlows: () -> Int? = { null },
        onSwitched: (String, String) -> Unit,
    ) {
        if (!isSessionAlive() || !UmirayVpnService.isRunning.get()) return
        val creds = UmiraySessionAuth.current()?.takeIf { !it.fullProfile && it.generation == sessionGen } ?: return
        val pm = context.getSystemService(PowerManager::class.java)
        val interactive = pm?.isInteractive ?: true
        val deviceIdle = pm?.isDeviceIdleMode ?: false
        val epoch = quietProbeEpoch()
        val netGen = networkGenCounter.get()
        val operation = liveOperation.get()
        val sampledAt = SystemClock.elapsedRealtime()
        val uid = Process.myUid()
        val rawRx = TrafficStats.getUidRxBytes(uid)
        val rawTx = TrafficStats.getUidTxBytes(uid)
        val needsFlows = trafficGate.needsConnections(rawRx, rawTx, deviceIdle)
        val flows = if (needsFlows) runCatching(activeTunUserFlows).getOrNull()?.takeIf { it >= 0 } else null
        val data = withSwitchLock {
            if (!isSessionAlive() || !UmiraySessionAuth.isCurrent(creds) || netGen != networkGenCounter.get() ||
                operation != liveOperation.get()) return@withSwitchLock null
            synchronized(probeTrafficLock) {
                val cleanEpoch = epoch?.takeIf { it == quietProbeEpoch() }
                val cleanWindow = trafficGate.quietWindow(cleanEpoch)
                val eligible = cleanWindow && !deviceIdle && rawRx >= 0 && rawTx >= 0 &&
                    SystemClock.elapsedRealtime() - sampledAt <= 1_000L &&
                    SmartTrafficGate.hasRequiredFlowEvidence(needsFlows, flows)
                val counters = JSONObject()
                    .put("rx_bytes", rawRx.coerceAtLeast(0L))
                    .put("tx_bytes", rawTx.coerceAtLeast(0L))
                    .put("interactive", interactive)
                    // Этот флаг приостанавливает детектор Rust и очищает ожидание ответа.
                    .put("device_idle", !eligible)
                if (eligible && cleanEpoch != null) {
                    if (flows != null) counters.put("active_connections", flows)
                    counters.put("progress", JSONObject()
                        .put("elapsed_ms", sampledAt).put("probe_epoch", cleanEpoch)
                        .put("session_gen", sessionGen).put("network_gen", netGen))
                }
                dispatchEventRaw(context, JSONObject().put("type", "traffic_sample").put("counters", counters))
            }
        } ?: return
        val cmds = data.optJSONArray("commands") ?: return
        if (cmds.length() == 0) return
        // Проверяем, нужно ли запускать асинхронный цикл проб
        var hasAsync = false
        for (i in 0 until cmds.length()) {
            val cmd = cmds.optJSONObject(i) ?: continue
            when (cmd.optString("type")) {
                "cancel_inflight_probes" -> cancelRunsThrough(cmd.optLong("run_id"))
                "run_probe", "apply_outbound", "verify_active_route" -> hasAsync = true
            }
        }
        if (!hasAsync) {
            handleSyncCommands(context, cmds)
            return
        }
        executeHealthCommands(context, cmds, isSessionAlive, creds, onSwitched)
    }

    /**
     * Единая точка запуска Smart-подбора (старт, ручное обновление, фон, отказ старта).
     * Использует исключительно конечный автомат Rust `umiray-core::smart`.
     */
    fun runSmartSelection(
        context: Context,
        trigger: String,
        isSessionAlive: () -> Boolean = { UmirayVpnService.isRunning.get() },
        credsOverride: SessionCredentials? = null,
        onSwitched: (String, String) -> Unit = { id, lbl -> onActiveNodeSwitched?.invoke(id, lbl) },
    ): JSONObject {
        UmirayNative.ensureInitialized(context)
        val creds = credsOverride ?: UmiraySessionAuth.current()
        if (creds == null || creds.fullProfile || !UmiraySessionAuth.isCurrent(creds) || !isSessionAlive()) {
            return getSmartState(context)
        }

        val startEv = JSONObject()
            .put("type", "start_selection")
            .put("trigger", trigger)
        val data = withSwitchLock {
            if (!UmiraySessionAuth.isCurrent(creds) || !isSessionAlive()) return getSmartState(context)
            val physical = UmirayVpnService.currentPhysicalNetwork(context)
            if (!UmirayVpnService.isTunnelProbeNetworkCurrent(creds.generation, physical)) return getSmartState(context)
            syncNetworkState(context, physical)
            // Ручное обновление всегда проходит в Rust независимо от предыдущего автостарта.
            if (trigger == "startup") {
                val state = getSmartState(context)
                if (startupGeneration == creds.generation || state.optBoolean("manual_mode")) return state
                startupGeneration = creds.generation
            }
            dispatchEventRaw(context, startEv)
        }
            ?: throw IllegalStateException("Smart не принял запуск подбора")
        run {
            val st = data.optJSONObject("state") ?: JSONObject()
            val settings = loadSettings(context)
            SmartDevDiagnostics.recordSmartStart(
                context,
                sessionGen = st.optLong("session_generation", 0L),
                netGen = st.optLong("network_generation", networkGenCounter.get()),
                runId = st.optLong("run_id", 0L),
                trigger = trigger,
                checkDepth = st.optString("check_depth_setting", settings.checkDepth),
                effectiveDepth = st.optString("effective_depth", "basic"),
                manualMode = st.optBoolean("manual_mode", false),
                autoSwitch = settings.autoSwitchEnabled,
                autoCheck = settings.autoCheckEnabled,
                activeNodeId = st.optString("active_node_id", "").takeIf { it.isNotBlank() && it != "null" },
            )
        }
        val cmds = data.optJSONArray("commands") ?: JSONArray()
        for (i in 0 until cmds.length()) {
            val cmd = cmds.optJSONObject(i) ?: continue
            if (cmd.optString("type") == "cancel_inflight_probes") {
                cancelRunsThrough(cmd.optLong("run_id"))
            }
        }
        if (cmds.length() == 0) {
            return withSwitchLock {
                val st = getSmartState(context)
                if (isSessionAlive() && UmiraySessionAuth.isCurrent(creds)) {
                    recordSmartDecisionFromState(context, st)
                    UmiraySessionStore.saveSmartPoolFromState(context, st)
                }
                st
            }
        }
        return executeCommandLoop(
            context = context,
            initialCommands = cmds,
            isSessionAlive = isSessionAlive,
            credsOverride = creds,
            handoffDiscovery = trigger == "background-tick",
            onSwitched = onSwitched,
        ).also { state ->
            if ((trigger == "startup" || trigger == "manual-refresh") && state.optString("phase") == "idle") {
                val rows = state.optJSONArray("ranked_nodes") ?: return@also
                var checked = 0
                var passed = 0
                for (i in 0 until rows.length()) {
                    val row = rows.optJSONObject(i) ?: continue
                    if (!row.isNull("last_outcome")) checked++
                    if (row.optBoolean("admitted")) passed++
                }
                val limit = if (state.optBoolean("budget_limited")) " · достигнут лимит трафика" else ""
                appendLog(context, "smart", "Проверено $checked из ${rows.length()} · прошли $passed$limit")
            }
        }
    }

    private fun dispatchEventRaw(context: Context, event: JSONObject): JSONObject? {
        return try {
            UmirayNative.ensureInitialized(context)
            val req = JSONObject().put("event", event)
            if (event.optString("type") == "traffic_sample") req.put("commands_only", true)
            val env = JSONObject(UmirayNative.invoke("smart_dispatch_event", req.toString()))
            if (env.optBoolean("ok", false)) env.optJSONObject("data") else null
        } catch (e: Exception) {
            Log.w(TAG, "smart_dispatch_event failed: ${e.message}")
            null
        }
    }

    private fun dispatchEventSync(context: Context, event: JSONObject): JSONObject {
        val data = dispatchEventRaw(context, event) ?: throw IllegalStateException("Smart не принял событие ${event.optString("type")}")
        handleSyncCommands(context, data.optJSONArray("commands"))
        return data.optJSONObject("state") ?: JSONObject()
    }

    private fun scheduleRetry(context: Context, command: JSONObject) = withSwitchLock {
        val creds = UmiraySessionAuth.current() ?: return@withSwitchLock
        val network = networkGenCounter.get()
        val cancellation = cancellationEpoch.get()
        val alive = {
            UmiraySessionAuth.isCurrent(creds) && UmirayVpnService.isSmartSessionAlive(creds.generation) &&
                networkGenCounter.get() == network && cancellationEpoch.get() == cancellation
        }
        retryTimer.schedule(command) { event ->
            val data = withSwitchLock {
                if (!alive()) null else dispatchEventRaw(context, event)
            }
            val commands = data?.optJSONArray("commands")
            if (commands != null && commands.length() > 0) {
                executeHealthCommands(context, commands, alive, creds) { node, label ->
                    onActiveNodeSwitched?.invoke(node, label)
                }
            }
        }
    }

    private fun executeHealthCommands(
        context: Context,
        commands: JSONArray,
        alive: () -> Boolean,
        creds: SessionCredentials,
        onSwitched: (String, String) -> Unit,
    ) {
        healthExecutor.execute {
            if (alive()) runCatching {
                executeCommandLoop(context, commands, alive, creds, handoffDiscovery = true, onSwitched = onSwitched)
            }.onFailure { appendLog(context, "error", "сбой проверки рабочего маршрута Smart") }
        }
    }

    internal fun handleSyncCommands(context: Context, cmds: JSONArray?) {
        if (cmds == null) return
        for (i in 0 until cmds.length()) {
            val c = cmds.optJSONObject(i) ?: continue
            when (c.optString("type", "")) {
                "schedule_retry" -> scheduleRetry(context, c)
                "cancel_inflight_probes" -> {
                    val rid = c.optLong("run_id", 0L)
                    if (rid > 0L) cancelRunsThrough(rid)
                }
                "rollback_outbound" -> {
                    // Системные callbacks не ждут сетевую проверку восстановления.
                    val captured = UmiraySessionAuth.current()
                    recoveryExecutor.execute {
                        val alive = { captured != null && UmiraySessionAuth.isCurrent(captured) && UmirayVpnService.isSmartSessionAlive(c.optLong("session_gen")) }
                        val restored = executeRollback(context, c, captured, alive,
                            onSwitched = { id, label -> onActiveNodeSwitched?.invoke(id, label) })
                        handleSyncCommands(context, restored?.optJSONArray("commands"))
                    }
                }
                "update_progress_watch" -> {
                    val enabled = c.optBoolean("enabled", false) && UmiraySessionAuth.current()?.fullProfile != true
                    onProgressWatchChanged?.invoke(enabled)
                }
                "partial_degradation_observed" -> {
                    if (BuildConfig.DEBUG) Log.d(TAG, "Smart: partial degradation observed")
                }
                "log_event" -> {
                    appendLog(
                        context,
                        c.optString("category", "smart"),
                        c.optString("message", "")
                    )
                }
                "notify_recommendation" -> {
                    appendLog(
                        context,
                        "smart",
                        "рекомендация: узел ${c.optString("node_id")} (${c.optString("reason")})"
                    )
                }
                "report_failure" -> {
                    appendLog(
                        context,
                        "error",
                        "Smart [${c.optString("code")}]: ${c.optString("message")}"
                    )
                }
            }
        }
    }

    private fun executeCommandLoop(
        context: Context,
        initialCommands: JSONArray,
        isSessionAlive: () -> Boolean,
        credsOverride: SessionCredentials?,
        handoffDiscovery: Boolean = false,
        onSwitched: (String, String) -> Unit,
    ): JSONObject = runs.execute {
        val creds = credsOverride ?: UmiraySessionAuth.current()
        if (creds == null || creds.fullProfile || !UmiraySessionAuth.isCurrent(creds)) return@execute getSmartState(context)
        val cancellation = cancellationEpoch.get()
        val commandSession = (0 until initialCommands.length()).asSequence()
            .mapNotNull { initialCommands.optJSONObject(it) }
            .firstOrNull { it.has("session_gen") }?.optLong("session_gen")
        val alive = { isSessionAlive() && UmiraySessionAuth.isCurrent(creds) && cancellationEpoch.get() == cancellation &&
            (commandSession == null || (commandSession == creds.generation && UmirayVpnService.isSmartSessionAlive(commandSession))) }
        val pending = ArrayDeque<JSONObject>()
        enqueueCommands(pending, initialCommands)
        var latestState = JSONObject()
        var currentRun = (0 until initialCommands.length()).maxOfOrNull {
            initialCommands.optJSONObject(it)?.optLong("run_id", 0L) ?: 0L
        } ?: 0L
        var applied: JSONObject? = null
        if (BuildConfig.DEBUG) Log.d("SmartBaseline", "event=run_start ns=${System.nanoTime()} run=$currentRun")
        val probes = ProbeQueue()
        if (BuildConfig.DEBUG) probes.onCancelled = { baselineProbeEvent(it, "future_cancelled") }
        val executorClosing = AtomicBoolean(false)
        fun recordObs(obs: JSONObject, state: JSONObject = latestState) {
            recordProbeObservation(
                context,
                obs,
                checkDepth = state.optString("check_depth_setting", "").takeIf { it.isNotBlank() && it != "null" },
                effectiveDepth = state.optString("effective_depth", "").takeIf { it.isNotBlank() && it != "null" },
            )
        }
        fun resultEvent(obs: JSONObject, state: JSONObject = latestState): JSONObject {
            val pair = obs.optJSONObject("experiment_result")
            if (pair != null) {
                recordObs(pair.getJSONObject("telegram"), state)
                recordObs(pair.getJSONObject("cloudflare"), state)
                return pair
            }
            recordObs(obs, state)
            return JSONObject().put("type", "probe_result").put("observation", obs)
        }
        var firstReserveReported = false
        var confirmedReserveReported = false
        var selectionDeadlineNs: Long? = null
        fun updateDeadline() {
            selectionDeadlineNs = latestState.optLong("startup_remaining_ms", -1)
                .takeIf { it >= 0 }
                ?.let { System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(it) }
        }
        fun accept(data: JSONObject?) {
            check(data != null) { "Smart FFI не вернул результат" }
            latestState = data.optJSONObject("state") ?: latestState
            updateDeadline()
            if (BuildConfig.DEBUG && !confirmedReserveReported) {
                val ranked = latestState.optJSONArray("ranked_nodes")
                val active = latestState.optString("active_node_id")
                if (active.isNotBlank() && ranked != null) {
                    for (i in 0 until ranked.length()) {
                        val row = ranked.getJSONObject(i)
                        if (row.optString("node_id") == active || !row.optBoolean("admitted")) continue
                        if (!firstReserveReported) {
                            firstReserveReported = true
                            Log.d("SmartBaseline", "event=reserve_admitted ns=${System.nanoTime()} run=$currentRun")
                        }
                        if (!confirmedReserveReported && row.optInt("ready_count") >= 2 &&
                            row.optString("last_outcome") == "ready") {
                            confirmedReserveReported = true
                            Log.d("SmartBaseline", "event=reserve_two_ready ns=${System.nanoTime()} run=$currentRun")
                        }
                    }
                }
            }
            enqueueCommands(pending, data.optJSONArray("commands"))
        }
        try {
            latestState = getSmartState(context)
            updateDeadline()
            while (alive() && (pending.isNotEmpty() || probes.isNotEmpty())) {
                // После фиксации маршрута Rust открывает окно добора и возвращает пробы probe-in.
                if (handoffDiscovery && selectionDeadlineNs != null && !probes.isNotEmpty() &&
                    pending.firstOrNull()?.let {
                        it.optString("type") == "run_probe" && !it.optBoolean("verify_active_route") &&
                            it.optLong("run_id") == latestState.optLong("run_id")
                    } == true
                ) {
                    val continuation = JSONArray(pending.toList())
                    discoveryExecutor.execute {
                        if (alive()) runCatching {
                            executeCommandLoop(context, continuation, alive, creds, onSwitched = onSwitched)
                        }.onFailure { appendLog(context, "error", "сбой фонового добора Smart") }
                    }
                    break
                }
                if (pending.isEmpty()) {
                    val obs = probes.takeUntil(selectionDeadlineNs) {
                        cancellationEpoch.get() != cancellation || cancelledRunId.get() >= currentRun
                    }
                    if (obs != null) {
                        accept(dispatchEventRaw(context, resultEvent(obs)))
                    } else {
                        val tick = withSwitchLock {
                            if (!alive() || cancelledRunId.get() >= currentRun ||
                                getSmartState(context).optLong("run_id") != currentRun
                            ) null else dispatchEventRaw(context, JSONObject().put("type", "tick"))
                        } ?: break
                        accept(tick)
                    }
                    continue
                }
                val cmd = pending.removeFirst()
                val runId = cmd.optLong("run_id", 0L)
                currentRun = maxOf(currentRun, runId)
                val cancelled = { !alive() || (runId > 0 && cancelledRunId.get() >= runId) }
                when (cmd.optString("type")) {
                    "cancel_inflight_probes" -> {
                        handleSyncCommands(context, JSONArray().put(cmd))
                        val state = latestState
                        probes.cancel { result ->
                            dispatchEventRaw(context, resultEvent(result, state).put("account_only", true))
                        }
                    }
                    "schedule_retry" -> withSwitchLock {
                        if (!cancelled()) scheduleRetry(context, cmd)
                    }
                    "update_progress_watch", "partial_degradation_observed", "log_event",
                    "notify_recommendation", "report_failure" ->
                        handleSyncCommands(context, JSONArray().put(cmd))
                    "run_probe" -> {
                        if (BuildConfig.DEBUG) baselineProbeEvent(cmd, "submitted")
                        val commandNetwork = cmd.optLong("network_gen")
                        if (cancelled() || commandNetwork != networkGenCounter.get() ||
                            !isAutomaticNodeAllowed(context, cmd.optString("node_id"))
                        ) {
                            accept(dispatchEventRaw(context, resultEvent(failedObservation(cmd, "cancelled"))))
                            continue
                        }
                        val probe = CancellableProbe()
                        if (BuildConfig.DEBUG && cmd.has("experiment_pair")) {
                            probes.submitPair(cmd, probe) {
                                baselineProbeEvent(cmd, "started")
                                if (!isAutomaticNodeAllowed(context, cmd.optString("node_id"))) {
                                    return@submitPair CompletableFuture.completedFuture(failedObservation(cmd, "cancelled"))
                                }
                                runs.runProbe(runId, probe) {
                                    executeExperimentPair(cmd, creds, probe) {
                                        probe.cancelled || executorClosing.get() || cancelled() ||
                                            networkGenCounter.get() != cmd.optLong("network_gen")
                                    }
                                }
                            }
                            continue
                        }
                        val token = probe.token
                        val probeCancelled = { probe.cancelled || cancelled() || networkGenCounter.get() != cmd.optLong("network_gen") }
                        val submittedNs = System.nanoTime()
                        probes.submit(cmd, probe) { ping ->
                            runs.runProbe(runId, probe) {
                                if (BuildConfig.DEBUG) baselineProbeEvent(cmd, "started")
                                val result = withBaselineProbe(cmd) {
                                    when {
                                        probeCancelled() || !isAutomaticNodeAllowed(context, cmd.optString("node_id")) ->
                                            failedObservation(cmd, "cancelled")
                                        cmd.optBoolean("verify_active_route") ->
                                            executeSingleProbe(context, cmd, creds, token, probeCancelled, submittedNs, false)
                                        ping -> executePingProbe(cmd, creds, token, probeCancelled, submittedNs)
                                        else -> executeSingleProbe(context, cmd, creds, token, probeCancelled, submittedNs)
                                    }
                                }
                                if (BuildConfig.DEBUG && !result.has("experiment_result")) {
                                    baselineProbeEvent(cmd, "worker_result",
                                        " bytes=${result.optInt("bytes_read")} cancelled=${cancelled() || Thread.currentThread().isInterrupted || result.optString("failure_reason") == "cancelled"} tls_ms=${result.opt("tls_ms")} first_byte_ms=${result.opt("first_byte_ms")} elapsed_ms=${result.optInt("elapsed_ms")}")
                                }
                                result
                            }
                        }
                    }
                    "apply_outbound" -> withSwitchLock {
                        val nodeId = cmd.getString("node_id")
                        val fromNode = latestState.optString("active_node_id", "").takeIf { it.isNotBlank() && it != "null" }
                        val sGen = cmd.optLong("session_gen", 0L)
                        val nGen = latestState.optLong("network_generation", -1)
                        SmartDevDiagnostics.recordSwitchPhase(context, sGen, nGen, runId, "apply_req", fromNode, nodeId)
                        val t0 = System.nanoTime()
                        val previous = cmd.optString("previous_node_id").takeUnless { cmd.isNull("previous_node_id") || it.isBlank() }
                            ?.let { "node_$it" }
                        val target = "node_$nodeId"
                        val permitted = sGen == creds.generation && nGen == networkGenCounter.get() && !cancelled() &&
                            previous != null && getSelectedXrayOutbound("live", creds) == previous &&
                            isAutomaticNodeAllowed(context, nodeId) &&
                            nativePermission("internal_smart_can_apply", cmd)
                        val ok = if (permitted && previous != null) {
                            applied = cmd
                            val changed = changeXraySelection("live", previous, target, creds)
                            // Откат сверяет эту попытку даже при ошибке ответа после смены.
                            appliedLiveSelection = AppliedLiveSelection(creds, runId, nGen, liveOperation.get(), target)
                            changed && !cancelled()
                        } else false
                        val dtMs = ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(0)
                        SmartDevDiagnostics.recordSwitchPhase(
                            context, sGen, nGen, runId,
                            if (ok) "apply_ok" else "apply_fail",
                            fromNode, nodeId,
                            errorCategory = if (ok) null else "apply_failed",
                            elapsedMs = dtMs,
                        )
                        accept(dispatchEventRaw(context, JSONObject().put("type", "switch_applied")
                            .put("run_id", runId).put("node_id", nodeId).put("success", ok)
                            .put("error", if (ok) JSONObject.NULL else "применение отменено или не подтверждено")))
                    }
                    "verify_active_route" -> {
                        val nodeId = cmd.getString("node_id")
                        val selected = withSwitchLock { appliedRoute(creds, runId, "node_$nodeId") }
                        val obs = if (cancelled() || selected == null || !isAutomaticNodeAllowed(context, nodeId))
                            failedObservation(cmd, "cancelled", "verify-active-route")
                            else withBaselineProbe(cmd) { executeVerifyActiveRoute(cmd, creds, { cancelled() || !selected.current() }) }
                        recordObs(obs)
                        val vOk = obs.optBoolean("verified", false)
                        SmartDevDiagnostics.recordSwitchPhase(
                            context,
                            cmd.optLong("session_gen", 0L),
                            cmd.optLong("network_gen", networkGenCounter.get()),
                            runId,
                            if (vOk) "verify_ok" else "verify_fail",
                            latestState.optString("active_node_id", "").takeIf { it.isNotBlank() && it != "null" },
                            nodeId,
                            errorCategory = if (vOk) null else obs.optString("failure_reason", "verify_fail"),
                            elapsedMs = obs.optInt("elapsed_ms", 0),
                        )
                        accept(dispatchEventRaw(context, JSONObject().put("type", "post_switch_verify_result")
                            .put("run_id", runId).put("node_id", nodeId).put("observation", obs)))
                    }
                    "persist_selected_node" -> withSwitchLock {
                        val nodeId = cmd.getString("node_id")
                        val fromNode = latestState.optString("active_node_id", "").takeIf { it.isNotBlank() && it != "null" }
                        val sGen = cmd.optLong("session_gen", 0L)
                        val nGen = cmd.optLong("network_gen", networkGenCounter.get())
                        val res = if (!cancelled() && isAutomaticNodeAllowed(context, nodeId) &&
                            appliedRoute(creds, runId, "node_$nodeId") != null)
                            JSONObject(UmirayNative.invoke("internal_smart_persist", cmd.toString()))
                            else JSONObject().put("ok", false).put("error", "операция отменена")
                        if (res.optBoolean("ok")) {
                            // Успех FFI уже атомарно перевёл автомат через PersistResult.
                            applied = null
                            appliedLiveSelection = null
                            if (BuildConfig.DEBUG) baselineProbeEvent(cmd, "persist_ok")
                            SmartDevDiagnostics.recordSwitchPhase(context, sGen, nGen, runId, "persist_ok", fromNode, nodeId)
                            accept(res.getJSONObject("data"))
                            if (alive()) onSwitched(nodeId, lookupNodeLabel(context, nodeId))
                        } else {
                            val err = res.optString("error", "persist_failed")
                            val conflict = err.contains("ревиз", true)
                            SmartDevDiagnostics.recordSwitchPhase(
                                context, sGen, nGen, runId,
                                if (conflict) "persist_conflict" else "persist_fail",
                                fromNode, nodeId, errorCategory = err,
                            )
                            accept(dispatchEventRaw(context, JSONObject().put("type", "persist_result")
                                .put("run_id", runId).put("node_id", nodeId).put("success", false)
                                .put("revision_conflict", conflict).put("error", err)))
                        }
                    }
                    "rollback_outbound" -> {
                        val data = executeRollback(context, cmd, creds, alive, onSwitched)
                        if (data != null) accept(data)
                        applied = null
                    }
                }
            }
            if (BuildConfig.DEBUG) Log.d("SmartBaseline", "event=run_complete ns=${System.nanoTime()} run=$currentRun")
            if (cancelledRunId.get() >= currentRun) getSmartState(context) else latestState
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) Log.d("SmartBaseline", "event=run_failed ns=${System.nanoTime()} run=$currentRun")
            appendLog(context, "error", "Smart: исполнитель прерван (${e.javaClass.simpleName})")
            val recovery = dispatchEventRaw(context, JSONObject().put("type", "executor_failed")
                .put("run_id", currentRun).put("error", "android_executor_failed"))
            handleSyncCommands(context, recovery?.optJSONArray("commands"))
            // Если FFI недоступен, всё равно восстанавливаем подтверждённую цель из БД.
            if (recovery == null && applied != null && alive()) {
                executeRollback(context, applied!!, creds, alive, onSwitched, requirePermission = false)
            }
            throw IllegalStateException("Проверка Smart прервана", e)
        } finally {
            executorClosing.set(true)
            val state = latestState
            probes.cancel { result ->
                dispatchEventRaw(context, resultEvent(result, state).put("account_only", true))
            }
            if (state.length() > 0) withSwitchLock {
                val current = getSmartState(context)
                if (alive() && currentRun == current.optLong("run_id") &&
                    current.optLong("network_generation") == networkGenCounter.get()) {
                    recordSmartDecisionFromState(context, current)
                    UmiraySessionStore.saveSmartPoolFromState(context, current)
                }
            }
        }
    }

    private fun nativePermission(method: String, cmd: JSONObject): Boolean {
        val env = JSONObject(UmirayNative.invoke(method, cmd.toString()))
        return env.optBoolean("ok") && env.optBoolean("data")
    }

    private fun appliedRoute(creds: SessionCredentials, runId: Long, target: String): LiveRoute? {
        val pending = appliedLiveSelection ?: return null
        if (pending.credentials !== creds || pending.runId != runId || pending.target != target ||
            pending.network != networkGenCounter.get() || pending.operation != liveOperation.get()) return null
        return liveRoute(creds, target)
    }

    private fun isAutomaticNodeAllowed(context: Context, nodeId: String): Boolean {
        val physical = UmirayVpnService.currentPhysicalNetwork(context) ?: return false
        val creds = UmiraySessionAuth.current() ?: return false
        return physical.networkKey == networkIdentity.key &&
            UmirayVpnService.isTunnelProbeNetworkCurrent(creds.generation, physical) &&
            canUseTunnelPlan(false, nodeId, physical.networkKind, automatic = true) { id, kind, manual ->
                smartNodeAllowed(id, kind, manual)
            }
    }

    private fun executeRollback(
        context: Context,
        cmd: JSONObject,
        creds: SessionCredentials?,
        alive: () -> Boolean,
        onSwitched: (String, String) -> Unit,
        requirePermission: Boolean = true,
    ): JSONObject? = synchronized(rollbackLock) {
        val gen = cmd.optLong("session_gen")
        if (creds == null || creds.fullProfile || gen != creds.generation) return null
        val runId = cmd.optLong("run_id")
        val cancellation = cancellationEpoch.get()
        fun current(): Boolean = alive() && UmiraySessionAuth.isCurrent(creds) &&
            cancellationEpoch.get() == cancellation && UmirayVpnService.isSmartSessionAlive(gen)
        fun permitted(): Boolean = !requirePermission || nativePermission("internal_smart_can_rollback", cmd)
        fun authoritativeTarget(): Pair<String, String> {
            val env = JSONObject(UmirayNative.invoke("initial_snapshot", "{}"))
            check(env.optBoolean("ok")) { "не удалось прочитать текущую цель" }
            val snap = env.getJSONObject("data")
            val target = snap.getJSONObject("active_target")
            check(target.optString("kind") == "node") { "нет текущего узла" }
            return target.getString("node_id") to snap.get("revision").toString()
        }
        try {
            val plan = withSwitchLock {
                if (!current() || !permitted()) return@withSwitchLock null
                val target = authoritativeTarget()
                if (requirePermission && (target.first != cmd.optString("to_node_id") ||
                        target.second != cmd.optString("expected_revision"))) return@withSwitchLock null
                SmartDevDiagnostics.recordSwitchPhase(
                    context, gen, networkGenCounter.get(), runId,
                    "rollback_req", null, target.first,
                )
                if (!isAutomaticNodeAllowed(context, target.first)) return@withSwitchLock null
                val tag = "node_${target.first}"
                val old = getSelectedXrayOutbound("live", creds)
                if (old != tag) {
                    val pending = appliedLiveSelection
                    if (pending?.credentials !== creds || pending.runId != runId ||
                        pending.operation != liveOperation.get() || (old != null && old != pending.target)) {
                        return@withSwitchLock null
                    }
                    if (old != null) changeXraySelection("live", old, tag, creds)
                }
                Triple(target, liveRoute(creds, tag), liveOperation.get())
            } ?: return withSwitchLock {
                if (!current() || !permitted() || isAutomaticNodeAllowed(context, authoritativeTarget().first)) {
                    return@withSwitchLock null
                }
                onRecoveryFailed?.invoke(gen, "Предыдущий сервер недоступен на этой сети")
                if (!requirePermission) return@withSwitchLock null
                dispatchEventRaw(context, JSONObject().put("type", "rollback_result")
                    .put("run_id", runId).put("success", false)
                    .put("error", "Предыдущий сервер недоступен на этой сети"))
            }
            // Сетевой I/O не блокирует новый ручной выбор или инвалидацию поколения.
            val route = plan.second
            val result = if (route != null) verifyActiveTransfer64KiB(context, route.target, creds) { !current() || !route.current() }
                else TransferVerifyResult(false, 0, 0, "выход не восстановлен")
            return withSwitchLock {
                if (!current() || !permitted() || liveOperation.get() != plan.third || route?.current() == false)
                    return@withSwitchLock null
                if (authoritativeTarget() != plan.first || !isAutomaticNodeAllowed(context, plan.first.first))
                    return@withSwitchLock null
                val nodeId = plan.first.first
                val ok = result.ok && route?.confirmed() == true
                appliedLiveSelection = null
                SmartDevDiagnostics.recordSwitchPhase(
                    context, gen, networkGenCounter.get(), runId,
                    if (ok) "rollback_ok" else "rollback_fail",
                    null, nodeId,
                    errorCategory = if (ok) null else result.error,
                    elapsedMs = result.latencyMs,
                )
                if (ok) {
                    SmartDevDiagnostics.recordRecoveryVerified(
                        context, gen, networkGenCounter.get(), runId,
                        nodeId, result.bytesRead, result.latencyMs,
                    )
                    onSwitched(nodeId, lookupNodeLabel(context, nodeId))
                } else {
                    appendLog(context, "error", "не удалось проверить восстановление выхода")
                    onRecoveryFailed?.invoke(gen, "не удалось проверить восстановление выхода")
                }
                dispatchEventRaw(context, JSONObject().put("type", "rollback_result")
                    .put("run_id", runId).put("restored_node_id", if (ok) nodeId else JSONObject.NULL)
                    .put("success", ok).put("error", if (ok) JSONObject.NULL else "передача после восстановления не подтверждена"))
            }
        } catch (_: Exception) {
            if (current()) {
                appendLog(context, "error", "ошибка исполнения восстановления Smart")
                onRecoveryFailed?.invoke(gen, "ошибка исполнения восстановления Smart")
            }
            return null
        }
    }

    /** Очередь принимает готовые результаты, сетевой доступ к probe сериализован отдельно. */
    internal class ProbeQueue(private val pingTimeoutMs: Long = SMART_PING_QUEUE_TIMEOUT_MS) {
        private data class Task(
            val cmd: JSONObject,
            val deadlineNs: Long?,
            val transferResult: CompletableFuture<JSONObject>?,
            val probe: CancellableProbe?,
            val verify: Boolean = false,
        )

        private val completed = LinkedBlockingQueue<Future<JSONObject>>()
        private val pings = ExecutorCompletionService(smartPingPool, completed)
        private val tasks = mutableMapOf<Future<JSONObject>, Task>()
        var onCancelled: ((JSONObject) -> Unit)? = null

        fun isNotEmpty() = tasks.isNotEmpty()

        fun submit(cmd: JSONObject, probe: (Boolean) -> JSONObject) = submit(cmd, null, probe)

        fun submit(cmd: JSONObject, traffic: CancellableProbe?, probe: (Boolean) -> JSONObject) {
            val ping = cmd.getJSONObject("target").getString("kind") == "ping"
            val verify = cmd.optBoolean("verify_active_route")
            val count = tasks.values.count { (it.deadlineNs != null) == ping && it.verify == verify }
            check(count < (if (ping) SMART_PING_LIMIT else if (verify) 1 else PROBE_IN_TRANSFER_LIMIT)) { "Smart: превышен лимит одновременных проб" }
            val deadline = if (ping) System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(pingTimeoutMs) else null
            if (ping) {
                val future = pings.submit(Callable { probe(true) })
                tasks[future] = Task(cmd, deadline, null, traffic)
            } else {
                val pool = if (verify) verifyPool else transferPool
                trackTransfer(cmd, CompletableFuture.supplyAsync({ probe(false) }, pool), traffic, verify)
            }
        }

        fun submitPair(cmd: JSONObject, traffic: CancellableProbe? = null, probe: () -> CompletableFuture<JSONObject>) {
            check(tasks.values.count { it.deadlineNs == null && !it.verify } < PROBE_IN_TRANSFER_LIMIT) { "Smart: уже выполняется передача" }
            val result = CompletableFuture.supplyAsync(probe, transferPool)
                .thenCompose { it }
            trackTransfer(cmd, result, traffic)
        }

        private fun trackTransfer(
            cmd: JSONObject, result: CompletableFuture<JSONObject>, probe: CancellableProbe?, verify: Boolean = false,
        ) {
            tasks[result] = Task(cmd, null, result, probe, verify)
            result.whenComplete { _, _ -> completed.add(result) }
        }

        fun take(): JSONObject = checkNotNull(takeUntil(null))

        fun takeUntil(deadlineNs: Long?, stopped: (() -> Boolean)? = null): JSONObject? {
            while (tasks.isNotEmpty()) {
                if (stopped?.invoke() == true) return null
                val next = tasks.entries.filter { it.value.deadlineNs != null }.minByOrNull { it.value.deadlineNs!! }
                val pingDeadline = next?.value?.deadlineNs
                val deadline = listOfNotNull(deadlineNs, pingDeadline).minOrNull()
                val future = if (deadline == null && stopped == null) completed.take() else {
                    val now = System.nanoTime()
                    val wakeAt = if (stopped == null) checkNotNull(deadline)
                        else minOf(deadline ?: Long.MAX_VALUE, now + TimeUnit.MILLISECONDS.toNanos(100))
                    val finished = completed.poll((wakeAt - now).coerceAtLeast(0), TimeUnit.NANOSECONDS)
                    if (finished == null && (deadline == null || wakeAt < deadline)) continue
                    finished ?: run {
                        if (next == null || deadline == deadlineNs) return null
                        if (next.key.cancel(true)) {
                            next.value.probe?.cancel()
                            onCancelled?.invoke(next.value.cmd)
                            tasks.remove(next.key)
                            return failedObservation(next.value.cmd, "budget_exceeded")
                        }
                        // Задача уже завершена, дождаться публикации в очереди.
                        next.key
                    }
                }
                val task = tasks.remove(future) ?: continue // поздний ответ отменённой пробы
                try {
                    return future.get()
                } catch (e: java.util.concurrent.ExecutionException) {
                    if (task.deadlineNs == null) throw e
                    return failedObservation(task.cmd, "ping_executor_failed")
                }
            }
            error("Smart: нет ожидаемых проб")
        }

        fun cancel(accountTransfer: (JSONObject) -> Unit = {}) {
            tasks.forEach { (future, task) ->
                task.probe?.cancel()
                val transferResult = task.transferResult
                if (transferResult != null) {
                    // Рабочий поток сохраняет аренду и позднее возвращает фактический расход.
                    transferResult.thenAccept { accountTransfer(it) }
                } else if (future.cancel(true)) onCancelled?.invoke(task.cmd)
            }
            tasks.clear()
        }
    }

    internal fun failedObservation(cmd: JSONObject, reason: String, kind: String? = null): JSONObject =
        metricsToObservationJson(cmd, if (kind == null) cmd.getJSONObject("target") else JSONObject().put("kind", kind),
            DetailedProbeMetrics(false, null, 0, when (kind ?: cmd.optJSONObject("target")?.optString("kind")) {
                "transfer64-k", "verify-active-route" -> TRANSFER_64K_BYTES
                "winner-speed" -> WINNER_BYTES
                "transfer256-k" -> TRANSFER_256K_BYTES
                else -> 0
            }, null, null, null, null, cmd.optInt("timeout_ms", 1), 0, reason,
                failureStage = if (reason == "budget_exceeded") ProbeFailureStage.SELECT_OUTBOUND else ProbeFailureStage.UNKNOWN,
            ))

    private fun recordProbeObservation(
        context: Context,
        obs: JSONObject,
        checkDepth: String? = null,
        effectiveDepth: String? = null,
    ) {
        val targetObj = obs.optJSONObject("target")
        val targetStr = when (targetObj?.optString("kind")) {
            "service" -> "service:${targetObj.optString("service")}"
            else -> targetObj?.optString("kind").orEmpty()
        }
        val failureStage = ProbeFailureStage.entries.firstOrNull { it.wireName == obs.optString("failure_stage") }
        if (BuildConfig.DEBUG && failureStage != null) {
            baselineProbeEvent(obs, "probe_failure", " stage=${failureStage.wireName}")
        }
        SmartDevDiagnostics.recordProbeResult(
            context = context,
            sessionGen = obs.optLong("session_gen", 0L),
            netGen = obs.optLong("network_gen", networkGenCounter.get()),
            runId = obs.optLong("run_id", 0L),
            attempt = obs.optLong("attempt", 0L),
            nodeId = obs.optString("node_id", "").takeIf { it.isNotBlank() },
            target = targetStr,
            verified = obs.optBoolean("verified", false),
            httpStatus = if (obs.isNull("http_status")) null else obs.optInt("http_status"),
            bytesRead = obs.optInt("bytes_read", 0),
            targetBytes = obs.optInt("target_bytes", 0),
            tlsMs = if (obs.isNull("tls_ms")) null else obs.optInt("tls_ms"),
            firstByteMs = if (obs.isNull("first_byte_ms")) null else obs.optInt("first_byte_ms"),
            bytes16kMs = if (obs.isNull("bytes_16k_ms")) null else obs.optInt("bytes_16k_ms"),
            bytes32kMs = if (obs.isNull("bytes_32k_ms")) null else obs.optInt("bytes_32k_ms"),
            elapsedMs = obs.optInt("elapsed_ms", 0),
            maxIdleMs = obs.optInt("max_idle_ms", 0),
            errorCategory = obs.optString("failure_reason", "").takeIf { it.isNotBlank() && it != "null" },
            failureStage = failureStage,
            repeatFirstByteMs = if (obs.isNull("repeat_first_byte_ms")) null else obs.optInt("repeat_first_byte_ms"),
            checkDepth = checkDepth,
            effectiveDepth = effectiveDepth,
        )
    }

    private fun recordSmartDecisionFromState(context: Context, state: JSONObject) {
        val ld = state.optJSONObject("last_decision") ?: return
        val ranked = state.optJSONArray("ranked_nodes")
        var checked = 0
        var admitted = 0
        if (ranked != null) {
            for (i in 0 until ranked.length()) {
                val r = ranked.optJSONObject(i) ?: continue
                if (!r.isNull("last_outcome")) checked++
                if (r.optBoolean("admitted")) admitted++
            }
        }
        val activeId = state.optString("active_node_id", "").takeIf { it.isNotBlank() && it != "null" }
        val targetId = ld.optString("target_node_id", ld.optString("node_id", ""))
            .takeIf { it.isNotBlank() && it != "null" }
        SmartDevDiagnostics.recordSmartDecision(
            context = context,
            sessionGen = state.optLong("session_generation", 0L),
            netGen = state.optLong("network_generation", networkGenCounter.get()),
            runId = state.optLong("run_id", 0L),
            decision = ld.optString("kind", "idle"),
            activeNodeId = activeId,
            targetNodeId = targetId,
            reasonCategory = ld.optString("reason", ""),
            bytesSpentHour = state.optLong("bytes_spent_hour", 0L),
            winnerBytesHour = state.optLong("winner_bytes_spent_hour", 0L),
            budgetHour = state.optLong("bytes_budget_hour", 0L),
            budgetLimited = state.optBoolean("budget_limited", false),
            consecFailures = state.optInt("consecutive_active_failures", 0),
            candidatesChecked = checked,
            candidatesAdmitted = admitted,
        )
    }

    private fun enqueueCommands(queue: ArrayDeque<JSONObject>, arr: JSONArray?) {
        if (arr == null) return
        for (i in 0 until arr.length()) {
            arr.optJSONObject(i)?.let { queue.addLast(it) }
        }
    }

    private fun lookupNodeLabel(context: Context, nodeId: String): String {
        return try {
            val raw = UmirayNative.invoke("list_nodes", "{}")
            val arr = JSONObject(raw).optJSONArray("data") ?: return nodeId
            for (i in 0 until arr.length()) {
                val n = arr.optJSONObject(i) ?: continue
                if (n.optString("id") == nodeId) {
                    return n.optString("display_name", nodeId).ifBlank { nodeId }
                }
            }
            nodeId
        } catch (_: Exception) {
            nodeId
        }
    }

    private fun executePingProbe(
        cmd: JSONObject,
        creds: SessionCredentials?,
        token: DnsCancelToken,
        isCancelled: () -> Boolean,
        submittedNs: Long,
    ): JSONObject {
        val deadline = submittedNs + TimeUnit.MILLISECONDS.toNanos(SMART_PING_QUEUE_TIMEOUT_MS)
        val tag = "node_${cmd.optString("node_id")}"
        val target = cmd.getJSONObject("target")
        val metrics = pingThroughProbe(cmd, tag, creds, token, deadline, isCancelled)
        return metricsToObservationJson(cmd, target, metrics)
    }

    private fun pingThroughProbe(
        cmd: JSONObject,
        tag: String,
        creds: SessionCredentials?,
        token: DnsCancelToken,
        deadlineNs: Long,
        isCancelled: () -> Boolean,
        canRequest: () -> Boolean = { true },
    ): DetailedProbeMetrics = runWithVerifiedProbeSelector(cmd, tag, creds, deadlineNs, isCancelled, canRequest) { budgetMs ->
        val totalMs = minOf(budgetMs, cmd.optInt("timeout_ms", 4200))
        UmiraySessionAuth.httpsDetailedProbeViaProxy(
            urlStr = URL_PING,
            targetBytes = 0,
            expectedStatuses = 204..204,
            totalTimeoutMs = totalMs,
            maxIdleTimeoutMs = minOf(totalMs, cmd.optInt("max_idle_ms", totalMs)),
            credsOverride = creds,
            isCancelled = isCancelled,
            cancelToken = token,
        )
    }

    /**
     * Проверки разных узлов делят одну цель probe. Время в очереди входит в бюджет.
     */
    private fun <T> withProbeSelector(
        cmd: JSONObject,
        targetTag: String,
        creds: SessionCredentials?,
        deadlineNs: Long,
        isCancelled: () -> Boolean,
        canRequest: () -> Boolean = { true },
        block: (Int) -> T,
    ): SelectorProbeResult<T> {
        val waitingNs = System.nanoTime()
        val remaining = deadlineNs - waitingNs
        if (creds == null || creds.fullProfile || remaining <= 0 || isCancelled()) return SelectorProbeResult(null, false)
        val locked = try {
            // Отмена Discovery не должна ждать таймаута очереди селектора.
            var acquired = false
            var left = remaining
            while (!acquired && left > 0 && !isCancelled()) {
                acquired = probeLock.tryLock(minOf(left, TimeUnit.MILLISECONDS.toNanos(50)), TimeUnit.NANOSECONDS)
                left = deadlineNs - System.nanoTime()
            }
            acquired
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!locked) return SelectorProbeResult(null, false)
        val acquiredNs = System.nanoTime()
        try {
            if (isCancelled() || acquiredNs >= deadlineNs ||
                !UmirayVpnService.isTunnelProbeNetworkCurrent(creds.generation)
            ) return SelectorProbeResult(null, false)
            return verifiedSelectorProbe(
                targetTag,
                read = { getSelectedXrayOutbound("probe", creds) },
                select = { expected, target -> changeXraySelection("probe", expected, target, creds) },
                canRequest = { !isCancelled() && canRequest() && !isCancelled() && System.nanoTime() < deadlineNs },
            ) {
                val budget = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).toInt().coerceAtLeast(1)
                block(budget)
            }
        } finally {
            val releasedNs = System.nanoTime()
            probeLock.unlock()
            if (BuildConfig.DEBUG) {
                baselineProbeEvent(cmd, "selector", " waiting_ns=$waitingNs acquired_ns=$acquiredNs released_ns=$releasedNs")
            }
        }
    }

    private fun runWithVerifiedProbeSelector(
        cmd: JSONObject,
        tag: String,
        creds: SessionCredentials?,
        deadlineNs: Long,
        isCancelled: () -> Boolean,
        canRequest: () -> Boolean = { true },
        block: (Int) -> DetailedProbeMetrics,
    ): DetailedProbeMetrics {
        val result = withProbeSelector(cmd, tag, creds, deadlineNs, isCancelled, canRequest, block)
        val metrics = result.value ?: DetailedProbeMetrics(
            false, null, 0, 0, null, null, null, null, 1, 0, "probe_selection_unavailable",
            failureStage = ProbeFailureStage.SELECT_OUTBOUND,
        )
        return when {
            isCancelled() -> metrics.copy(
                verified = false,
                failureReason = "cancelled",
                failureStage = metrics.failureStage ?: ProbeFailureStage.UNKNOWN,
            )
            result.value == null && System.nanoTime() >= deadlineNs ->
                metrics.copy(failureReason = "budget_exceeded")
            result.value == null || result.verified -> metrics
            else -> metrics.copy(
                verified = false,
                failureReason = "probe_selection_not_verified_or_restored",
                failureStage = ProbeFailureStage.SELECT_OUTBOUND,
            )
        }
    }

    private val pairPeer = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "umiray-smart-pair").apply { isDaemon = true }
    }

    private fun executeExperimentPair(
        cmd: JSONObject,
        creds: SessionCredentials?,
        traffic: CancellableProbe,
        cancelled: () -> Boolean,
    ): CompletableFuture<JSONObject> {
        val telegramTarget = JSONObject().put("kind", "service").put("service", "telegram")
        val cloudflareTarget = JSONObject().put("kind", "experiment-cloudflare192-k")
        val timeoutMs = cmd.getInt("timeout_ms")
        val cloudflareBytes = 192 * 1024
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
        fun failed(bytes: Int, reason: String) =
            DetailedProbeMetrics(false, null, 0, bytes, null, null, null, null, 1, 0, reason)
        val peerToken = DnsCancelToken()
        var latePeer: CompletableFuture<DetailedProbeMetrics>? = null
        var cloudflarePrefix: DetailedProbeMetrics? = null
        fun probe(url: String, bytes: Int, name: String): DetailedProbeMetrics {
            val isCloudflare = bytes == cloudflareBytes
            val stopped = { cancelled() || (isCloudflare && peerToken.isCancelled()) }
            val remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
            if (stopped() || remaining <= 0) return failed(bytes, "cancelled_or_budget_exceeded")
            baselineProbeEvent(cmd, "pair_request_start", " goal=$name")
            val metrics = withBaselineProbe(cmd, " goal=$name") {
                UmiraySessionAuth.httpsDetailedProbeViaProxy(
                    urlStr = url, targetBytes = bytes, expectedStatuses = 200..200,
                    totalTimeoutMs = remaining.toInt(), maxIdleTimeoutMs = cmd.getInt("max_idle_ms"),
                    credsOverride = creds, isCancelled = stopped,
                    checkpointBytes = TRANSFER_64K_BYTES.takeIf { isCloudflare },
                    onCheckpoint = {
                        cloudflarePrefix = it
                        baselineHttpPhase("body_64k")
                    },
                    cancelToken = peerToken.takeIf { isCloudflare },
                )
            }
            baselineProbeEvent(cmd, "pair_request_end", " goal=$name bytes=${metrics.bytesRead} verified=${metrics.verified} tls_ms=${metrics.tlsMs} first_byte_ms=${metrics.firstByteMs} elapsed_ms=${metrics.elapsedMs}")
            return metrics
        }
        fun telegram() = probe(URL_TG_STATIC_64K, TRANSFER_64K_BYTES, "telegram")
        fun cloudflare() = traffic.trackTraffic {
            probe("https://speed.cloudflare.com/__down?bytes=$cloudflareBytes", cloudflareBytes, "cloudflare")
        }
        val result = if (BuildConfig.DEBUG && !cancelled()) {
            withProbeSelector(cmd, "node_${cmd.getString("node_id")}", creds, deadline, cancelled) {
                executeSmartPair(
                    cmd.getString("experiment_pair") == "parallel", pairPeer, ::telegram, ::cloudflare,
                    deadlineNs = deadline + TimeUnit.SECONDS.toNanos(1),
                    stopPeer = { pending ->
                        peerToken.cancel()
                        latePeer = pending
                        failed(cloudflareBytes, "pair_peer_timeout")
                    },
                )
            }
        } else SelectorProbeResult(null, false)
        fun response(cloudflare: DetailedProbeMetrics?): JSONObject {
            val valid = result.verified && !cancelled() && !peerToken.isCancelled()
            fun observation(target: JSONObject, metrics: DetailedProbeMetrics?, bytes: Int): JSONObject {
                val sample = metrics ?: failed(bytes, "pair_not_started")
                return metricsToObservationJson(cmd, target,
                    if (valid) sample else sample.copy(
                        verified = false,
                        failureReason = "pair_cancelled_or_selector_unverified",
                        failureStage = sample.failureStage ?: if (!result.verified) ProbeFailureStage.SELECT_OUTBOUND
                            else ProbeFailureStage.UNKNOWN,
                    ))
            }
            baselineProbeEvent(cmd, "pair_result",
                " variant=${cmd.optString("experiment_pair")} selector_verified=${result.verified} cancelled=${cancelled() || peerToken.isCancelled()}")
            return JSONObject().put("experiment_result", JSONObject()
                .put("type", "experiment_pair_result")
                .put("telegram", observation(telegramTarget, result.value?.first, TRANSFER_64K_BYTES))
                .put("cloudflare", observation(cloudflareTarget, cloudflare, cloudflareBytes))
                .put("cloudflare_64k", if (valid && cloudflare?.verified == true) {
                    cloudflarePrefix?.let {
                        observation(JSONObject().put("kind", "transfer64-k"), it, TRANSFER_64K_BYTES)
                    } ?: JSONObject.NULL
                } else JSONObject.NULL))
        }
        // После закрытия сокета замок можно освободить. Счётчик берём из
        // завершившегося чтения даже при отмене или запоздавшем потоке.
        return latePeer?.thenApply { response(it) }
            ?: CompletableFuture.completedFuture(response(result.value?.second))
    }

    private val baselineProbe = ThreadLocal<Pair<JSONObject, String>>()

    private inline fun <T> withBaselineProbe(cmd: JSONObject, fields: String = "", block: () -> T): T {
        if (!BuildConfig.DEBUG) return block()
        baselineProbe.set(cmd to fields)
        try {
            return block()
        } finally {
            baselineProbe.remove()
        }
    }

    internal fun baselineHttpPhase(phase: String, fields: String = "") {
        if (BuildConfig.DEBUG) baselineProbe.get()?.let { (cmd, labels) -> baselineProbeEvent(cmd, phase, "$labels$fields") }
    }

    private fun baselineProbeEvent(cmd: JSONObject, event: String, fields: String = "") {
        Log.d("SmartBaseline", "event=$event ns=${System.nanoTime()} session=${cmd.optLong("session_gen")} run=${cmd.optLong("run_id")} attempt=${cmd.optLong("attempt")}$fields")
    }

    class ComparisonDenied : Exception()

    private val comparison = SmartComparison()

    fun compareService(context: Context, service: String, active: String, reserve: String): JSONObject {
        val creds = checkNotNull(UmiraySessionAuth.current())
        check(!creds.fullProfile)
        val route = checkNotNull(liveRoute(creds, "node_$active"))
        val gen = route.network
        fun cancelled() = !UmirayVpnService.isPublishedSession(creds.generation) ||
            !route.current() || runs.isActive()
        return comparison.run(service, active, reserve, state = {
            check(!cancelled())
            val network = checkNotNull(UmirayVpnService.currentPhysicalNetwork(context))
            check(network.isValidated && network.networkKey == networkIdentity.key &&
                network.network.networkHandle == networkIdentity.handle)
            check(route.confirmed())
            getSmartState(context).also {
                check(it.getLong("network_generation") == gen && it.getLong("session_generation") == creds.generation)
                check(!cancelled())
            }
        }, enabled = {
            val settings = loadSettings(context)
            when (service) {
                "telegram" -> settings.checkTelegram
                "youtube" -> settings.checkYoutube
                "instagram" -> settings.checkInstagram
                "open-ai" -> settings.checkOpenAi
                "cloudflare" -> settings.checkCloudflare
                else -> false
            }
        }) { id ->
            if (!isAutomaticNodeAllowed(context, id)) throw ComparisonDenied()
            if (id == active &&
                !nativePermission("internal_smart_reserve_comparison", JSONObject().put("service", service))
            ) throw ComparisonDenied()
            val cmd = JSONObject().put("node_id", id).put("network_gen", gen)
                .put("target", JSONObject().put("kind", "service").put("service", service))
                .put("timeout_ms", 6000).put("max_idle_ms", 3000)
            executeSingleProbe(context, cmd, creds, DnsCancelToken(), ::cancelled, System.nanoTime(), false)
        }
    }

    private fun executeSingleProbe(
        context: Context,
        cmd: JSONObject,
        credsOverride: SessionCredentials?,
        token: DnsCancelToken,
        isCancelled: () -> Boolean,
        submittedNs: Long,
        allowRepeat: Boolean = true,
    ): JSONObject {
        val nodeId = cmd.optString("node_id", "")
        val targetObj = cmd.getJSONObject("target")
        val targetKind = targetObj.optString("kind", "transfer64-k")
        val timeoutMs = cmd.optInt("timeout_ms", 22_000)
        val maxIdleMs = cmd.optInt("max_idle_ms", 5_000)
        val tag = "node_$nodeId"

        if (targetKind == "winner-speed") {
            val networkKey = networkIdentity.key
            fun eligible(): Boolean {
                val physical = UmirayVpnService.currentPhysicalNetwork(context) ?: return false
                return physical.networkKind == "wifi" && physical.isValidated && !physical.isMetered &&
                    physical.networkKey == networkKey && networkGenCounter.get() == cmd.optLong("network_gen")
            }
            if (isCancelled() || !eligible()) return failedObservation(cmd, "wifi_unavailable")
            val result = executeVerifyActiveRoute(cmd, credsOverride, isCancelled, winner = true, token = token)
            if (!eligible()) result.put("verified", false).put("failure_reason", "wifi_changed")
            return result
        }

        val deadlineNs = submittedNs + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
        val networkKey = networkIdentity.key
        fun canRepeat(): Boolean =
            allowRepeat && !isCancelled() && System.nanoTime() < deadlineNs &&
                networkGenCounter.get() == cmd.optLong("network_gen") &&
                UmirayVpnService.currentPhysicalNetwork(context)?.let {
                    it.isValidated && !it.isMetered && it.networkKey == networkKey &&
                        (it.networkKind == "wifi" || it.networkKind == "ethernet")
                } == true

        fun measure(url: String, bytes: Int, status: Int): DetailedProbeMetrics {
            if (cmd.optBoolean("verify_active_route")) {
                val route = liveRoute(credsOverride, tag)?.takeIf { it.network == cmd.optLong("network_gen") }
                val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
                if (remainingMs <= 0) {
                    return DetailedProbeMetrics(false, null, 0, bytes, null, null, null, null, 1, 0,
                        "budget_exceeded", failureStage = ProbeFailureStage.SELECT_OUTBOUND)
                }
                return measureLiveRoute(route, bytes, remainingMs.toInt(), maxIdleMs, isCancelled, token, url, status)
            }
            return runWithVerifiedProbeSelector(cmd, tag, credsOverride, deadlineNs, isCancelled) { budgetMs ->
                UmiraySessionAuth.httpsDetailedProbeViaProxy(
                    urlStr = url,
                    targetBytes = bytes,
                    expectedStatuses = status..status,
                    totalTimeoutMs = budgetMs,
                    maxIdleTimeoutMs = maxIdleMs,
                    credsOverride = credsOverride,
                    isCancelled = isCancelled,
                    cancelToken = token,
                    canRepeat204 = ::canRepeat,
                )
            }
        }
        fun unknown(reason: String) = DetailedProbeMetrics(false, null, 0, 0, null, null, null, null, 1, 0, reason)

        val metrics = when (targetKind) {
            "ping" -> measure(URL_PING, 0, 204)
            "transfer64-k" -> measure(URL_VERIFY_64K, TRANSFER_64K_BYTES, 200)
            "transfer256-k" -> measure(URL_SPEED_256K, TRANSFER_256K_BYTES, 200)
            "service" -> when (targetObj.optString("service")) {
                "telegram" -> measure(URL_TG_STATIC_64K, TRANSFER_64K_BYTES, 200)
                "youtube" -> measure(URL_YOUTUBE, 0, 204)
                "instagram" -> measure(URL_INSTAGRAM, 0, 400)
                "open-ai" -> measure(URL_OPENAI_MODELS, 0, 401)
                "cloudflare" -> measure(URL_CLOUDFLARE, 0, 204)
                else -> unknown("unknown_service")
            }
            else -> unknown("unknown_target")
        }

        if (BuildConfig.DEBUG && targetObj.optString("kind") == "service") {
            Log.d(TAG, "service=${targetObj.optString("service")} status=${metrics.httpStatus} verified=${metrics.verified}")
        }
        return metricsToObservationJson(cmd, targetObj, metrics)
    }

    /**
     * Независимая проверка именно рабочего маршрута (`live`) после смены выхода.
     * Выделенный verify-in направлен прямо в live при обоих режимах маршрутизации.
     * Сверяет live до и после проверки маршрута или замера победителя.
     */
    private fun executeVerifyActiveRoute(
        cmd: JSONObject,
        credsOverride: SessionCredentials?,
        isCancelled: () -> Boolean,
        winner: Boolean = false,
        token: DnsCancelToken? = null,
    ): JSONObject {
        val nodeId = cmd.optString("node_id", "")
        val tag = "node_$nodeId"
        val timeoutMs = cmd.optInt("timeout_ms", 22_000)
        val maxIdleMs = cmd.optInt("max_idle_ms", 5_000)
        val size = if (winner) WINNER_BYTES else TRANSFER_64K_BYTES
        val targetObj = JSONObject().put("kind", if (winner) "winner-speed" else "verify-active-route")

        val creds = credsOverride ?: UmiraySessionAuth.current()
        val route = creds?.takeUnless { it.fullProfile }?.let { liveRoute(it, tag) }
            ?.takeIf { it.network == cmd.optLong("network_gen") }
        val metrics = measureLiveRoute(route, size, timeoutMs, maxIdleMs, isCancelled, token)
        return metricsToObservationJson(cmd, targetObj, metrics)
    }

    private fun measureLiveRoute(
        route: LiveRoute?,
        size: Int,
        timeoutMs: Int,
        maxIdleMs: Int,
        isCancelled: () -> Boolean,
        token: DnsCancelToken? = null,
        url: String = if (size == WINNER_BYTES) URL_WINNER else URL_VERIFY_64K,
        status: Int = 200,
    ): DetailedProbeMetrics {
        if (route == null || !route.current() || isCancelled() ||
            !UmirayVpnService.isTunnelProbeNetworkCurrent(route.credentials.generation)
        ) {
            return DetailedProbeMetrics(
                false, null, 0, size, null, null, null, null, 1, 0, "active_route_mismatch",
                failureStage = ProbeFailureStage.SELECT_OUTBOUND,
            )
        }
        val creds = route.credentials
        val metrics = UmiraySessionAuth.httpsDetailedProbeViaProxy(
            urlStr = url,
            targetBytes = size,
            expectedStatuses = status..status,
            totalTimeoutMs = timeoutMs,
            maxIdleTimeoutMs = maxIdleMs,
            proxyPortOverride = creds.verifyPort,
            credsOverride = creds,
            isCancelled = { isCancelled() || !route.current() },
            cancelToken = token,
        )
        return if (!isCancelled() && route.confirmed()) metrics
            else metrics.copy(
                verified = false,
                failureReason = "active_route_changed",
                failureStage = metrics.failureStage ?: ProbeFailureStage.UNKNOWN,
            )
    }

    private fun metricsToObservationJson(
        cmd: JSONObject,
        targetObj: JSONObject,
        m: DetailedProbeMetrics,
    ): JSONObject = JSONObject()
        .put("session_gen", cmd.optLong("session_gen", 0L))
        .put("network_gen", cmd.optLong("network_gen", 0L))
        .put("run_id", cmd.optLong("run_id", 0L))
        .put("node_id", cmd.optString("node_id", ""))
        .put("node_revision", cmd.optString("node_revision", "0"))
        .put("attempt", cmd.optLong("attempt", 1L))
        .put("target", targetObj)
        .put("verified", m.verified)
        .put("http_status", m.httpStatus ?: JSONObject.NULL)
        .put("bytes_read", m.bytesRead)
        .put("target_bytes", m.targetBytes)
        .put("tls_ms", m.tlsMs ?: JSONObject.NULL)
        .put("first_byte_ms", m.firstByteMs ?: JSONObject.NULL)
        .put("repeat_first_byte_ms", m.repeatFirstByteMs?.takeIf { m.verified } ?: JSONObject.NULL)
        .put("bytes_16k_ms", m.bytes16kMs ?: JSONObject.NULL)
        .put("bytes_32k_ms", m.bytes32kMs ?: JSONObject.NULL)
        .put("body_window_bytes", m.bodyWindowBytes ?: JSONObject.NULL)
        .put("body_window_us", m.bodyWindowUs ?: JSONObject.NULL)
        .put("elapsed_ms", m.elapsedMs)
        .put("max_idle_ms", m.maxIdleMs)
        .put("failure_reason", m.failureReason ?: JSONObject.NULL)
        .put("failure_stage", m.failureStage?.wireName
            ?: if (m.verified) JSONObject.NULL else ProbeFailureStage.UNKNOWN.wireName)

    fun isXrayAlive(credsOverride: SessionCredentials? = null): Boolean {
        val creds = credsOverride ?: UmiraySessionAuth.current() ?: return false
        return !creds.revoked.isCancelled() && runCatching { XrayBridge.running(creds.generation) }.getOrDefault(false)
    }

    private fun isNodeTag(tag: String) = tag.startsWith("node_") && tag.length > "node_".length

    fun getSelectedXrayOutbound(group: String, credsOverride: SessionCredentials? = null): String? {
        val creds = credsOverride ?: UmiraySessionAuth.current() ?: return null
        if ((group != "live" && group != "probe") || creds.fullProfile || !UmiraySessionAuth.isCurrent(creds)) return null
        return runCatching { XrayBridge.selection(creds.generation, group, "", "") }.getOrNull()
            ?.takeIf { isNodeTag(it) && UmiraySessionAuth.isCurrent(creds) }
    }

    // Вызывающий держит блокировку группы и передаёт цель, которую уже сверил.
    private fun changeXraySelection(group: String, expected: String, target: String, creds: SessionCredentials?): Boolean {
        if (creds == null || creds.fullProfile || !UmiraySessionAuth.isCurrent(creds) ||
            !isNodeTag(expected) || !isNodeTag(target)) return false
        if (expected == target) return getSelectedXrayOutbound(group, creds) == target
        if (group == "live") {
            liveOperation.incrementAndGet()
            trafficGate.reset()
        }
        val selection = runCatching { XrayBridge.selection(creds.generation, group, expected, target) }.getOrNull()
        return selection == target && getSelectedXrayOutbound(group, creds) == target
    }

    internal data class LiveRoute(
        val credentials: SessionCredentials,
        val target: String,
        val network: Long,
        val operation: Long,
        val cancellation: Long,
    ) {
        fun current(): Boolean =
            UmiraySessionAuth.isCurrent(credentials) && networkGenCounter.get() == network &&
                liveOperation.get() == operation && cancellationEpoch.get() == cancellation

        fun confirmed(): Boolean = current() && (if (credentials.fullProfile) isXrayAlive(credentials)
            else getSelectedXrayOutbound("live", credentials) == target) && current()
    }

    internal fun liveRoute(creds: SessionCredentials?, target: String): LiveRoute? = withSwitchLock {
        if (creds == null) return@withSwitchLock null
        LiveRoute(creds, target, networkGenCounter.get(), liveOperation.get(), cancellationEpoch.get())
            .takeIf { it.confirmed() }
    }

    fun getCurrentActiveNodeId(context: Context): String {
        val selectedNow = getSelectedXrayOutbound("live")
        if (!selectedNow.isNullOrBlank() && selectedNow.startsWith("node_")) {
            return selectedNow.removePrefix("node_")
        }
        return try {
            UmirayNative.ensureInitialized(context)
            val snapRaw = UmirayNative.invoke("initial_snapshot", "{}")
            val target = JSONObject(snapRaw).optJSONObject("data")?.optJSONObject("active_target")
            if (target?.optString("kind") == "node") target.optString("node_id", "") else ""
        } catch (_: Exception) {
            ""
        }
    }

    /** Ручные смены идут последовательно. Рабочий селектор доступен Smart во время проб. */
    private val manualSwitchLock = ReentrantLock()

    enum class ManualSwitchStatus(val wireName: String) {
        SWITCHED("switched"),
        RELOAD_REQUIRED("reload_required"),
        CANCELLED("cancelled"),
        STALE_SESSION("stale_session"),
    }

    fun switchActiveProxy(
        context: Context,
        nodeId: String,
        generation: Long,
        selectionIsCurrent: () -> Boolean,
        onVerified: () -> Unit,
        onRolledBack: (String) -> Unit = {},
    ): ManualSwitchStatus = manualSwitchLock.withLock {
        fun sessionFailure(): ManualSwitchStatus? = when {
            UmirayVpnService.isPublishedSessionStopping(generation) -> ManualSwitchStatus.CANCELLED
            !UmirayVpnService.isPublishedSession(generation) -> ManualSwitchStatus.STALE_SESSION
            else -> null
        }
        fun selectionCurrent() = runCatching(selectionIsCurrent).getOrDefault(false)
        fun reloadStatus() = sessionFailure() ?: if (selectionCurrent()) {
            sessionFailure() ?: ManualSwitchStatus.RELOAD_REQUIRED
        } else {
            ManualSwitchStatus.CANCELLED
        }
        sessionFailure()?.let { return it }
        val creds = UmiraySessionAuth.current()?.takeIf { it.generation == generation }
            ?: return ManualSwitchStatus.STALE_SESSION
        val target = "node_$nodeId"
        fun targetAllowed(): Boolean {
            val physical = UmirayVpnService.currentPhysicalNetwork(context) ?: return false
            return physical.networkKey == networkIdentity.key && smartNodeAllowed(nodeId, physical.networkKind)
        }
        val (previous, route, operation) = withSwitchLock {
            sessionFailure()?.let { return it }
            if (!selectionCurrent()) return ManualSwitchStatus.CANCELLED
            if (creds.fullProfile) return reloadStatus()
            val current = getSelectedXrayOutbound("live", creds) ?: return reloadStatus()
            if (!targetAllowed()) {
                val currentId = current.removePrefix("node_")
                if (isNodeTag(current) && isAutomaticNodeAllowed(context, currentId)) {
                    runCatching { onRolledBack(currentId) }
                }
                return ManualSwitchStatus.CANCELLED
            }
            val selected = changeXraySelection("live", current, target, creds)
            if (!selected && getSelectedXrayOutbound("live", creds) == current) return reloadStatus()
            Triple(current, if (selected) liveRoute(creds, target) else null, liveOperation.get())
        }
        val verify = route?.let {
            runCatching { verifyActiveTransfer64KiB(context, target, creds) { !route.current() } }.getOrNull()
        }
        val (restored, restoreOperation, operationCancelled) = withSwitchLock {
            sessionFailure()?.let { return it }
            if (liveOperation.get() != operation) return ManualSwitchStatus.CANCELLED
            val operationCancelled = route?.current() == false || !selectionCurrent() || !targetAllowed()
            if (!operationCancelled && verify?.ok == true && route.confirmed()) {
                sessionFailure()?.let { return it }
                onVerified()
                appendLog(context, "smart", "рабочий выход подтверждён: $nodeId")
                return sessionFailure() ?: ManualSwitchStatus.SWITCHED
            }
            val current = getSelectedXrayOutbound("live", creds)
            val previousAllowed = isNodeTag(previous) && isAutomaticNodeAllowed(context, previous.removePrefix("node_"))
            val restored = if (previousAllowed &&
                (current == previous || (current == target && changeXraySelection("live", target, previous, creds)))
            ) {
                liveRoute(creds, previous)
            } else null
            Triple(restored, liveOperation.get(), operationCancelled)
        }
        val recovery = restored?.let {
            runCatching { verifyActiveTransfer64KiB(context, previous, creds) { !restored.current() } }.getOrNull()
        }
        val previousNodeId = previous.removePrefix("node_").takeIf { it.isNotBlank() && it != previous }
        return withSwitchLock {
            sessionFailure()?.let { return it }
            if (operationCancelled || liveOperation.get() != restoreOperation ||
                restored?.current() == false || !selectionCurrent()
            ) {
                if (restored != null && previousNodeId != null && isAutomaticNodeAllowed(context, previousNodeId)) {
                    runCatching { onRolledBack(previousNodeId) }
                }
                return ManualSwitchStatus.CANCELLED
            }
            if (recovery?.ok != true || previousNodeId == null || !isAutomaticNodeAllowed(context, previousNodeId)) {
                onRecoveryFailed?.invoke(generation, "передача после восстановления не подтверждена")
                return ManualSwitchStatus.CANCELLED
            }
            val nextStatus = reloadStatus()
            if (nextStatus != ManualSwitchStatus.RELOAD_REQUIRED) {
                runCatching { onRolledBack(previousNodeId) }
            }
            nextStatus
        }
    }

    fun selectProbeOutbound(targetTag: String, credsOverride: SessionCredentials? = null): Boolean =
        selectXrayGroup("probe", targetTag, credsOverride)

    fun selectXrayGroup(group: String, targetTag: String, credsOverride: SessionCredentials? = null): Boolean {
        val creds = credsOverride ?: UmiraySessionAuth.current() ?: return false
        fun select(): Boolean {
            val previous = getSelectedXrayOutbound(group, creds) ?: return false
            return changeXraySelection(group, previous, targetTag, creds)
        }
        return when (group) {
            "live" -> withSwitchLock(::select)
            "probe" -> withProbeLock(::select)
            else -> false
        }
    }

    /**
     * Проверка через verify-in. Для полного профиля вход связан с проверенной целью
     * провайдера при компиляции; результат учитывается только в бюджете сеанса.
     */
    fun verifyActiveTransfer64KiB(
        context: Context,
        targetTag: String,
        credsOverride: SessionCredentials? = null,
        startupRevision: String? = null,
        isCancelled: () -> Boolean = { false },
    ): TransferVerifyResult {
        val creds = credsOverride ?: UmiraySessionAuth.current()
        val route = liveRoute(creds, targetTag)
        val m = measureLiveRoute(route, TRANSFER_64K_BYTES, 15_000, 5_000, isCancelled)
        val verified = m.verified && m.bytesRead == TRANSFER_64K_BYTES && route?.confirmed() == true && !isCancelled()
        val event = if (verified && startupRevision != null && route != null && !route.credentials.fullProfile && isNodeTag(targetTag)) {
            val identity = JSONObject().put("session_gen", route.credentials.generation).put("network_gen", route.network)
                .put("node_id", targetTag.removePrefix("node_")).put("node_revision", startupRevision)
            JSONObject().put("type", "startup_transfer").put("observation",
                metricsToObservationJson(identity, JSONObject().put("kind", "transfer64-k"), m))
        } else JSONObject().put("type", "account_transfer").put("bytes", m.bytesRead)
        val accounting = dispatchEventRaw(context, event)
        handleSyncCommands(context, accounting?.optJSONArray("commands"))
        val ok = accounting != null && verified && route?.confirmed() == true && !isCancelled()
        val err = if (ok) null else m.failureReason ?: "передано ${m.bytesRead}/$TRANSFER_64K_BYTES Б"
        if (BuildConfig.DEBUG && !ok) {
            val stage = m.failureStage ?: ProbeFailureStage.UNKNOWN
            Log.d(TAG, "transfer_verify_failed session=${creds?.generation} stage=${stage.wireName}")
        }
        return TransferVerifyResult(
            ok = ok,
            bytesRead = m.bytesRead,
            latencyMs = m.elapsedMs,
            error = err,
        )
    }

    internal fun filterLteNodes(
        context: Context,
        nodeIds: List<String>,
        networkKind: String = UmirayVpnService.currentPhysicalNetwork(context)?.networkKind ?: "none",
    ): List<String> {
        UmirayNative.ensureInitialized(context)
        val filter = JSONObject().put("network_kind", networkKind).put("node_ids", JSONArray(nodeIds))
        val response = JSONObject(UmirayNative.invoke("internal_smart_filter_ping_nodes", filter.toString()))
        check(response.optBoolean("ok")) { "Не удалось проверить доступность серверов" }
        val allowed = response.getJSONArray("data")
        return List(allowed.length()) { allowed.getString(it) }
    }

    /** Доверенный TCP cold+warm пинг внутри Rust FFI (используется для ручного режима ↻). */
    private fun rustTcpColdWarmMap(context: Context, nodeIds: List<String>): Map<String, Pair<Int, Int>> {
        val map = mutableMapOf<String, Pair<Int, Int>>()
        if (nodeIds.isEmpty()) return map
        try {
            UmirayNative.ensureInitialized(context)
            val req = JSONObject().put("node_ids", JSONArray(nodeIds))
            val raw = trackProbeTraffic { UmirayNative.invoke("internal_ping_cold_warm", req.toString()) }
            val env = JSONObject(raw)
            if (!env.optBoolean("ok", false)) return map
            val arr = env.optJSONArray("data") ?: return map
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val id = item.optString("node_id", "")
                if (id.isNotEmpty() && !item.isNull("warm_ms")) {
                    val cold = item.optInt("cold_ms", item.optInt("warm_ms", 1))
                    val warm = item.optInt("warm_ms", cold)
                    map[id] = cold to warm
                }
            }
        } catch (_: Exception) {
        }
        return map
    }

    /**
     * Замер пинга списка узлов для отображения в Ручном режиме (`↻`).
     * НЕ используется для принятия решений Smart (Smart вызывает `runSmartSelection`).
     */
    fun probeNodesPing(context: Context, nodeIds: List<String>): JSONArray {
        val creds = UmiraySessionAuth.current()
        val network = networkGenCounter.get()
        val cancellation = cancellationEpoch.get()
        val physical = UmirayVpnService.currentPhysicalNetwork(context)
        val networkKind = physical?.networkKind ?: "none"
        val originalBinding = creds?.let { UmirayVpnService.currentTunnelProbeBinding(it.generation, physical) }
        val targets = filterLteNodes(context, nodeIds, networkKind).take(24)
        val currentPhysical = UmirayVpnService.currentPhysicalNetwork(context)
        if (currentPhysical?.networkKey != physical?.networkKey ||
            currentPhysical?.networkKind != physical?.networkKind || networkGenCounter.get() != network
        ) return JSONArray()
        if (targets.isEmpty()) return JSONArray()
        if (!isXrayAlive(creds) || creds == null || creds.fullProfile) {
            if (UmirayVpnService.reportedState() != VpnTileState.DISCONNECTED &&
                (creds == null || !UmirayVpnService.isPublishedSession(creds.generation) ||
                    !UmirayVpnService.isTunnelProbeNetworkCurrent(creds.generation, currentPhysical))
            ) return JSONArray()
            val tcpMap = if (creds?.fullProfile == true) emptyMap() else rustTcpColdWarmMap(context, targets)
            val out = JSONArray()
            for (nid in targets) {
                val res = tcpMap[nid]
                out.put(
                    JSONObject()
                        .put("node_id", nid)
                        .put("cold_ms", res?.first ?: JSONObject.NULL)
                        .put("warm_ms", res?.second ?: JSONObject.NULL)
                        .put("method", if (res != null) "tcp" else "failed")
                        .put("reachable", res != null)
                )
            }
            UmiraySessionStore.updateManualPings(context, out)
            return out
        }

        if (originalBinding == null) return JSONArray()
        fun currentBinding(): TunnelProbeBinding? {
            if (!UmiraySessionAuth.isCurrent(creds) || networkGenCounter.get() != network ||
                cancellationEpoch.get() != cancellation
            ) return null
            return UmirayVpnService.currentTunnelProbeBinding(
                creds.generation, UmirayVpnService.currentPhysicalNetwork(context)
            )?.takeIf { it == originalBinding }
        }
        fun current() = currentBinding() != null
        if (!UmirayVpnService.isPublishedSession(creds.generation) || !current()) return JSONArray()
        val batchDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(16)
        val tasks = targets.map { nid ->
            Callable {
                val worker = Thread.currentThread()
                val cancelled = { !current() || worker.isInterrupted }
                fun ping(timeoutMs: Int): Int? {
                    val cmd = JSONObject().put("timeout_ms", timeoutMs)
                    val metrics = pingThroughProbe(cmd, "node_$nid", creds, DnsCancelToken(), batchDeadline, cancelled) {
                        val binding = currentBinding()
                        binding != null && smartNodeAllowed(nid, binding.networkKind, manualMode = false)
                    }
                    return metrics.elapsedMs.takeIf { metrics.verified }
                }
                val cold = ping(4200)
                val warm = cold?.let { ping(3800) }
                Triple(nid, cold, warm)
            }
        }
        val proxyResults = mutableMapOf<String, Pair<Int, Int?>>()
        val failedIds = mutableListOf<String>()
        val futures = pingPool.invokeAll(tasks, 16, TimeUnit.SECONDS)
        for (f in futures) {
            try {
                if (!f.isCancelled) {
                    val (nid, cold, warm) = f.get()
                    if (cold != null) proxyResults[nid] = cold to warm
                    else failedIds.add(nid)
                }
            } catch (_: Exception) {
            }
        }
        check(current()) { "VPN изменился во время проверки узлов" }
        val tcpFallback = if (current()) rustTcpColdWarmMap(context, failedIds) else emptyMap()
        val out = JSONArray()
        for (nid in targets) {
            val pr = proxyResults[nid]
            val fb = if (pr == null) tcpFallback[nid] else null
            val cold = pr?.first ?: fb?.first
            val warm = pr?.second ?: fb?.second
            val method = when {
                pr != null -> "proxy"
                fb != null -> "tcp-fallback"
                else -> "failed"
            }
            out.put(
                JSONObject()
                    .put("node_id", nid)
                    .put("cold_ms", cold ?: JSONObject.NULL)
                    .put("warm_ms", warm ?: JSONObject.NULL)
                    .put("method", method)
                    .put("reachable", cold != null)
            )
        }
        check(current()) { "VPN изменился во время проверки узлов" }
        UmiraySessionStore.updateManualPings(context, out)
        return out
    }
}
