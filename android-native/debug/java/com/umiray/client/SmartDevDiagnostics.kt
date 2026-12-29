package com.umiray.client

import android.content.Context
import android.os.PowerManager
import android.os.SystemClock
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Ограниченное локальное хранилище диагностики Smart (ТОЛЬКО для dev-сборки).
 * Не содержит зависимостей от Android SDK — тестируется напрямую в JUnit.
 *
 * Гарантии безопасности:
 * - только разрешённые структурированные поля и перечисленные категории ошибок;
 * - узлы обозначаются короткими псевдонимами A, B, ..., Z, AA;
 * - ключи сетей усекаются до 8 hex-символов SHA-256;
 * - неблокирующая ограниченная очередь: переполнение отбрасывает новые события со счётчиком;
 * - жёсткая ротация по размеру, числу сегментов и возрасту.
 */
internal class SmartDevDiagStore(
    val dir: File,
    private val maxSegmentBytes: Long = 512L * 1024L,
    private val maxSegments: Int = 4,
    private val maxAgeMs: Long = 7L * 24L * 3600L * 1000L,
    queueCapacity: Int = 512,
    private val bootIdProvider: () -> String = ::readBootIdHash,
    private val wallClockMs: () -> Long = { System.currentTimeMillis() },
    private val monoClockMs: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private sealed class Item {
        data class Event(val json: JSONObject) : Item()
        data class Flush(val latch: CountDownLatch) : Item()
        data class Clear(val latch: CountDownLatch) : Item()
    }

    private val queue = ArrayBlockingQueue<Item>(queueCapacity)
    private val writerLock = Any()
    private val metaLock = Any()
    private val droppedCounter = AtomicLong(0L)
    private val seqCounter = AtomicLong(0L)
    private val rotatedCounter = AtomicLong(0L)
    private val started = AtomicBoolean(false)

    private var bootId: String = "unknown0"
    private var procSeq: Long = 0L
    private val aliases = LinkedHashMap<String, String>()
    private var currentSegment = 0
    private var worker: Thread? = null

    private val metaFile get() = File(dir, "meta.json")
    private val aliasesFile get() = File(dir, "aliases.json")

    fun start(reason: String = "service_create") {
        synchronized(metaLock) {
            dir.mkdirs()
            loadMetaLocked()
            loadAliasesLocked()
            bootId = bootIdProvider().take(8).ifBlank { "unknown0" }
            procSeq += 1L
            saveMetaLocked()
        }
        if (started.compareAndSet(false, true)) {
            worker = Thread({ runWriterLoop() }, "umiray-dev-diag").apply {
                isDaemon = true
                start()
            }
        }
        enqueue(
            kind = "process_start",
            fields = mapOf("reason" to safeToken(reason, ALLOWED_REASONS, "other")),
        )
    }

    fun aliasFor(rawNodeId: String?): String? {
        val clean = rawNodeId?.trim().orEmpty()
        if (clean.isEmpty()) return null
        val digest = sha256Hex(clean).take(12)
        synchronized(metaLock) {
            aliases[digest]?.let { return it }
            val next = formatAlias(aliases.size)
            aliases[digest] = next
            saveAliasesLocked()
            return next
        }
    }

    fun hashKey(rawKey: String?): String {
        val clean = rawKey?.trim().orEmpty()
        if (clean.isEmpty()) return ""
        return sha256Hex(clean).take(8)
    }

    fun enqueue(
        kind: String,
        sessionGen: Long = 0L,
        netGen: Long = 0L,
        runId: Long = 0L,
        attempt: Long = 0L,
        fields: Map<String, Any?> = emptyMap(),
    ) {
        if (!started.get()) return
        val seq = seqCounter.incrementAndGet()
        val (curBoot, curProc) = synchronized(metaLock) { bootId to procSeq }
        val obj = JSONObject()
            .put("v", 1)
            .put("seq", seq)
            .put("ts_ms", wallClockMs())
            .put("mono_ms", monoClockMs())
            .put("boot_id", curBoot)
            .put("proc_seq", curProc)
            .put("session_gen", sessionGen)
            .put("net_gen", netGen)
            .put("run_id", runId)
            .put("attempt", attempt)
            .put("kind", kind)
        for ((k, v) in fields) {
            if (k !in ALLOWED_KEYS) continue
            if (k == "failure_stage") {
                sanitizeFailureStage(v as? String)?.let { obj.put(k, it) }
                continue
            }
            when (v) {
                null -> Unit
                is Boolean, is Int, is Long, is Double -> obj.put(k, v)
                is String -> if (v.isNotEmpty()) obj.put(k, v.take(64))
            }
        }
        if (!queue.offer(Item.Event(obj))) {
            droppedCounter.incrementAndGet()
        }
    }

    fun recordTunnelReload(sessionGen: Long, netGen: Long, reason: String) {
        enqueue(
            kind = "tunnel_reload",
            sessionGen = sessionGen,
            netGen = netGen,
            fields = mapOf("reason" to sanitizeTunnelReloadReason(reason)),
        )
    }

    fun flush(timeoutMs: Long = 2000L): Boolean {
        if (!started.get()) return true
        val latch = CountDownLatch(1)
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.coerceAtLeast(100L))
        val remOffer = (deadline - System.nanoTime()).coerceAtLeast(1L)
        if (!queue.offer(Item.Flush(latch), remOffer, TimeUnit.NANOSECONDS)) {
            // При переполненной очереди всё равно фиксируем метаданные без ожидания бесконечно.
            drainAndWrite(emptyList())
            return false
        }
        val rem = (deadline - System.nanoTime()).coerceAtLeast(1L)
        return latch.await(rem, TimeUnit.NANOSECONDS)
    }

    fun clear(timeoutMs: Long = 2000L) {
        if (!started.get()) {
            synchronized(writerLock) { clearFiles() }
            return
        }
        val latch = CountDownLatch(1)
        if (queue.offer(Item.Clear(latch))) {
            latch.await(timeoutMs.coerceAtLeast(100L), TimeUnit.MILLISECONDS)
        } else {
            queue.clear()
            synchronized(writerLock) { clearFiles() }
        }
    }

    fun droppedCount(): Long = droppedCounter.get()
    fun rotatedSegments(): Long = rotatedCounter.get()

    private fun runWriterLoop() {
        val batch = ArrayList<JSONObject>(16)
        while (true) {
            try {
                val first = queue.take()
                when (first) {
                    is Item.Event -> {
                        batch.add(first.json)
                        val waitEnd = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                        while (batch.size < 16) {
                            val rem = waitEnd - System.nanoTime()
                            if (rem <= 0L) break
                            val next = queue.poll(minOf(rem, TimeUnit.MILLISECONDS.toNanos(250)), TimeUnit.NANOSECONDS)
                                ?: break
                            when (next) {
                                is Item.Event -> batch.add(next.json)
                                is Item.Flush -> {
                                    drainAndWrite(batch)
                                    batch.clear()
                                    next.latch.countDown()
                                }
                                is Item.Clear -> {
                                    batch.clear()
                                    synchronized(writerLock) { clearFiles() }
                                    next.latch.countDown()
                                }
                            }
                        }
                        if (batch.isNotEmpty()) {
                            drainAndWrite(batch)
                            batch.clear()
                        }
                    }
                    is Item.Flush -> {
                        drainAndWrite(batch)
                        batch.clear()
                        first.latch.countDown()
                    }
                    is Item.Clear -> {
                        batch.clear()
                        synchronized(writerLock) { clearFiles() }
                        first.latch.countDown()
                    }
                }
            } catch (_: InterruptedException) {
                if (batch.isNotEmpty()) {
                    drainAndWrite(batch)
                    batch.clear()
                }
                return
            } catch (_: Exception) {
                batch.clear()
            }
        }
    }

    private fun drainAndWrite(events: List<JSONObject>) {
        synchronized(writerLock) {
            try {
                dir.mkdirs()
                pruneExpiredLocked(wallClockMs())
                if (events.isNotEmpty()) {
                    for (e in events) {
                        val bytes = (e.toString() + "\n").toByteArray(Charsets.UTF_8)
                        val target = segmentFile(currentSegment)
                        if (target.exists() && target.length() + bytes.size > maxSegmentBytes) {
                            rotateLocked()
                        }
                        segmentFile(currentSegment).appendBytes(bytes)
                    }
                }
                synchronized(metaLock) { saveMetaLocked() }
            } catch (_: Exception) {
                // Диагностика никогда не задерживает и не ломает трафик.
            }
        }
    }

    private fun rotateLocked() {
        currentSegment = (currentSegment + 1) % maxSegments
        val nextFile = segmentFile(currentSegment)
        if (nextFile.exists()) nextFile.delete()
        rotatedCounter.incrementAndGet()
    }

    private fun pruneExpiredLocked(nowMs: Long) {
        if (maxAgeMs <= 0L) return
        val cutoff = nowMs - maxAgeMs
        for (i in 0 until maxSegments) {
            val f = segmentFile(i)
            if (f.isFile && f.lastModified() in 1 until cutoff) {
                f.delete()
            }
        }
    }

    private fun clearFiles() {
        try {
            if (dir.isDirectory) {
                for (i in 0 until maxSegments) segmentFile(i).delete()
            }
            synchronized(metaLock) {
                currentSegment = 0
                droppedCounter.set(0L)
                rotatedCounter.set(0L)
                aliases.clear()
                saveAliasesLocked()
                saveMetaLocked()
            }
        } catch (_: Exception) {
        }
    }

    private fun segmentFile(index: Int): File = File(dir, "events-$index.jsonl")

    private fun loadMetaLocked() {
        try {
            if (!metaFile.isFile) return
            val obj = JSONObject(metaFile.readText())
            procSeq = obj.optLong("proc_seq", 0L).coerceAtLeast(0L)
            seqCounter.set(obj.optLong("seq", 0L).coerceAtLeast(0L))
            droppedCounter.set(obj.optLong("dropped_total", 0L).coerceAtLeast(0L))
            rotatedCounter.set(obj.optLong("rotated_segments", 0L).coerceAtLeast(0L))
            currentSegment = obj.optInt("current_segment", 0).coerceIn(0, maxSegments - 1)
        } catch (_: Exception) {
        }
    }

    private fun saveMetaLocked() {
        try {
            dir.mkdirs()
            val obj = JSONObject()
                .put("v", 1)
                .put("boot_id", bootId)
                .put("proc_seq", procSeq)
                .put("seq", seqCounter.get())
                .put("dropped_total", droppedCounter.get())
                .put("rotated_segments", rotatedCounter.get())
                .put("current_segment", currentSegment)
                .put("updated_at_ms", wallClockMs())
            val tmp = File(dir, "meta.json.tmp")
            tmp.writeText(obj.toString())
            if (!tmp.renameTo(metaFile)) {
                metaFile.writeText(obj.toString())
                tmp.delete()
            }
        } catch (_: Exception) {
        }
    }

    private fun loadAliasesLocked() {
        try {
            if (!aliasesFile.isFile) return
            val obj = JSONObject(aliasesFile.readText())
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val v = obj.optString(k, "")
                if (k.length == 12 && v.isNotBlank()) aliases[k] = v
            }
        } catch (_: Exception) {
        }
    }

    private fun saveAliasesLocked() {
        try {
            dir.mkdirs()
            val obj = JSONObject()
            for ((k, v) in aliases) obj.put(k, v)
            val tmp = File(dir, "aliases.json.tmp")
            tmp.writeText(obj.toString())
            if (!tmp.renameTo(aliasesFile)) {
                aliasesFile.writeText(obj.toString())
                tmp.delete()
            }
        } catch (_: Exception) {
        }
    }

    companion object {
        private val ALLOWED_KEYS = setOf(
            "reason", "net_kind", "net_hash", "validated", "metered", "route_changed",
            "state", "node", "err_cat", "failure_stage", "ui_visible", "interactive", "device_idle", "power_save",
            "trigger", "check_depth", "effective_depth", "manual_mode", "auto_switch", "auto_check",
            "active_node", "target", "verified", "http_status", "bytes_read", "target_bytes",
            "tls_ms", "first_byte_ms", "repeat_first_byte_ms", "bytes_16k_ms", "bytes_32k_ms", "elapsed_ms", "max_idle_ms",
            "cached", "decision", "target_node", "reason_cat", "bytes_spent_hour",
            "winner_bytes_hour", "budget_hour", "budget_limited", "consec_failures",
            "candidates_checked", "candidates_admitted", "phase", "from_node", "to_node",
            "scope", "outcome", "count",
        )

        private val ALLOWED_REASONS = setOf("service_create", "ui_create", "restart", "other")
        private val ALLOWED_NET_KINDS = setOf("wifi", "cellular", "ethernet", "unknown", "none")
        private val ALLOWED_VPN_STATES = setOf("starting", "connected", "disconnected", "revoked", "error")
        private val ALLOWED_TRIGGERS = setOf(
            "startup", "manual-refresh", "background-tick", "stall-suspected",
            "initial-verify-failed", "smart-user-selected", "other",
        )
        private val ALLOWED_DEPTHS = setOf("auto", "always", "off", "basic", "enhanced")
        private val ALLOWED_DECISIONS = setOf(
            "idle", "keep", "switched", "recommended", "rolled-back",
            "wait-for-network", "backoff", "failed", "other",
        )
        private val ALLOWED_SWITCH_PHASES = setOf(
            "apply_req", "apply_ok", "apply_fail", "verify_ok", "verify_fail",
            "persist_ok", "persist_conflict", "persist_fail",
            "rollback_req", "rollback_ok", "rollback_fail",
        )
        private val ALLOWED_DNS_OUTCOMES = setOf("ok", "empty", "stale", "cancelled", "fallback", "deferred")
        private val ALLOWED_TUNNEL_RELOAD_REASONS = setOf("apply_dns", "service_request", "core_request")
        private val ALLOWED_FAILURE_STAGES = ProbeFailureStage.entries.map { it.wireName }.toSet()

        internal fun safeToken(raw: String?, allowed: Set<String>, fallback: String): String {
            val clean = raw?.trim()?.lowercase().orEmpty()
            return if (clean in allowed) clean else fallback
        }

        internal fun sanitizeErrorCategory(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            val low = raw.lowercase()
            return when {
                "cancel" in low -> "cancelled"
                "budget" in low || "лимит" in low || "бюджет" in low -> "budget"
                "timeout" in low || "таймаут" in low -> "timeout"
                "stall" in low || "завис" in low -> "stall"
                "mismatch" in low || "selector" in low || "probe_sel" in low || "smart_auto" in low -> "route_mismatch"
                "wifi" in low -> "wifi_unavailable"
                "revision" in low || "ревиз" in low -> "revision_conflict"
                "challenge" in low || "captcha" in low -> "challenge"
                "redirect" in low -> "redirect"
                "http_451" in low -> "http_451"
                "http_" in low -> "http_error"
                "eof" in low || "short" in low || "length" in low -> "short_body"
                "encoding" in low || "content_type" in low || "unexpected_body" in low || "html" in low -> "unexpected_body"
                "tls" in low || "ssl" in low || "cert" in low -> "tls_error"
                "dns" in low -> "dns_error"
                "connect" in low -> "connect_error"
                "ping" in low -> "ping_failed"
                "protect" in low -> "protect_failed"
                "establish" in low -> "establish_failed"
                "permission" in low || "разрешен" in low -> "permission_denied"
                "persist" in low -> "persist_failed"
                "rollback" in low || "откат" in low -> "rollback_failed"
                else -> "other"
            }
        }

        internal fun sanitizeDecisionReason(raw: String?): String {
            if (raw.isNullOrBlank()) return "none"
            val low = raw.lowercase()
            return when {
                "текущий" in low || "keep" in low -> "keep_active"
                "бюджет" in low || "budget" in low -> "budget_limited"
                "автосмена отключена" in low -> "auto_switch_off"
                "выбран пользователем" in low -> "user_selected"
                "подтверждён" in low || "выбран" in low -> "confirmed_candidate"
                "нет активной сети" in low || "network" in low -> "no_network"
                "откат" in low || "rollback" in low -> "rollback"
                "ручной режим" in low -> "manual_mode"
                "таймаут" in low || "timeout" in low -> "timeout"
                "ревиз" in low -> "revision_conflict"
                "ошибк" in low || "fail" in low -> "error"
                else -> "other"
            }
        }

        internal fun sanitizeNetKind(raw: String?): String = safeToken(raw, ALLOWED_NET_KINDS, "unknown")
        internal fun sanitizeVpnState(raw: String?): String = safeToken(raw, ALLOWED_VPN_STATES, "error")
        internal fun sanitizeTrigger(raw: String?): String = safeToken(raw, ALLOWED_TRIGGERS, "other")
        internal fun sanitizeDepth(raw: String?): String = safeToken(raw, ALLOWED_DEPTHS, "auto")
        internal fun sanitizeDecision(raw: String?): String = safeToken(raw, ALLOWED_DECISIONS, "other")
        internal fun sanitizeSwitchPhase(raw: String?): String = safeToken(raw, ALLOWED_SWITCH_PHASES, "apply_fail")
        internal fun sanitizeDnsOutcome(raw: String?): String = safeToken(raw, ALLOWED_DNS_OUTCOMES, "empty")
        internal fun sanitizeTunnelReloadReason(raw: String?): String = safeToken(raw, ALLOWED_TUNNEL_RELOAD_REASONS, "other")

        internal fun sanitizeFailureStage(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            return safeToken(raw, ALLOWED_FAILURE_STAGES, "unknown")
        }

        internal fun sanitizeTarget(raw: String?): String {
            val clean = raw?.trim()?.lowercase().orEmpty()
            return when {
                clean in setOf(
                    "ping", "transfer64-k", "experiment-cloudflare192-k",
                    "transfer256-k", "winner-speed", "verify-active-route",
                ) -> clean
                clean.startsWith("service:") && clean.removePrefix("service:") in setOf(
                    "telegram", "youtube", "instagram", "open-ai", "cloudflare",
                ) -> clean
                else -> "other"
            }
        }

        internal fun formatAlias(index: Int): String {
            var n = index
            val sb = StringBuilder()
            do {
                sb.append(('A'.code + (n % 26)).toChar())
                n = (n / 26) - 1
            } while (n >= 0)
            return sb.reverse().toString()
        }

        private fun readBootIdHash(): String = try {
            val raw = File("/proc/sys/kernel/random/boot_id").readText().trim()
            if (raw.isEmpty()) "unknown0" else sha256Hex(raw).take(8)
        } catch (_: Exception) {
            "unknown0"
        }

        private fun sha256Hex(text: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
            val sb = StringBuilder(digest.size * 2)
            for (b in digest) sb.append(String.format("%02x", b.toInt() and 0xFF))
            return sb.toString()
        }
    }
}

/**
 * Точка входа dev-диагностики Smart для Android debug-сборок.
 * В release-сборке заменяется пустой заглушкой из `src/release/java`.
 */
object SmartDevDiagnostics {
    private const val JOURNAL_ENABLED = true
    @Volatile
    private var store: SmartDevDiagStore? = null

    @Volatile
    private var uiVisible: Boolean = false

    private fun ensureStore(context: Context): SmartDevDiagStore {
        store?.let { return it }
        synchronized(this) {
            store?.let { return it }
            val created = SmartDevDiagStore(
                dir = File(context.applicationContext.filesDir, "dev_smart_diag"),
                monoClockMs = { SystemClock.elapsedRealtime() },
            )
            created.start("service_create")
            store = created
            return created
        }
    }

    private fun readPowerState(context: Context): Triple<Boolean, Boolean, Boolean> = try {
        val pm = context.getSystemService(PowerManager::class.java)
        Triple(pm?.isInteractive ?: true, pm?.isDeviceIdleMode ?: false, pm?.isPowerSaveMode ?: false)
    } catch (_: Exception) {
        Triple(true, false, false)
    }

    fun initProcess(context: Context, reason: String = "service_create") {
        if (!JOURNAL_ENABLED) return
        synchronized(this) {
            val existing = store
            if (existing == null) {
                val created = SmartDevDiagStore(
                    dir = File(context.applicationContext.filesDir, "dev_smart_diag"),
                    monoClockMs = { SystemClock.elapsedRealtime() },
                )
                created.start(reason)
                store = created
            } else {
                existing.enqueue("process_start", fields = mapOf("reason" to SmartDevDiagStore.safeToken(reason, setOf("service_create", "ui_create", "restart", "other"), "other")))
            }
        }
    }

    fun recordNetworkChange(
        context: Context,
        netGen: Long,
        netKind: String,
        networkKey: String,
        validated: Boolean,
        metered: Boolean,
        routeChanged: Boolean,
    ) {
        if (!JOURNAL_ENABLED) return
        val s = ensureStore(context)
        s.enqueue(
            kind = "network_change",
            netGen = netGen,
            fields = mapOf(
                "net_kind" to SmartDevDiagStore.sanitizeNetKind(netKind),
                "net_hash" to s.hashKey(networkKey),
                "validated" to validated,
                "metered" to metered,
                "route_changed" to routeChanged,
            ),
        )
    }

    fun recordVpnState(
        context: Context,
        sessionGen: Long,
        state: String,
        nodeId: String? = null,
        errorCategory: String? = null,
    ) {
        if (!JOURNAL_ENABLED) return
        val s = ensureStore(context)
        s.enqueue(
            kind = "vpn_state",
            sessionGen = sessionGen,
            fields = mapOf(
                "state" to SmartDevDiagStore.sanitizeVpnState(state),
                "node" to s.aliasFor(nodeId),
                "err_cat" to SmartDevDiagStore.sanitizeErrorCategory(errorCategory),
            ),
        )
    }

    fun recordTunnelReload(context: Context, sessionGen: Long, netGen: Long, reason: String) {
        if (!JOURNAL_ENABLED) return
        ensureStore(context).recordTunnelReload(sessionGen, netGen, reason)
    }

    fun recordUiVisibility(context: Context, visible: Boolean) {
        if (!JOURNAL_ENABLED) return
        uiVisible = visible
        val s = ensureStore(context)
        val (interactive, idle, save) = readPowerState(context)
        s.enqueue(
            kind = "env_state",
            fields = mapOf(
                "ui_visible" to visible,
                "interactive" to interactive,
                "device_idle" to idle,
                "power_save" to save,
            ),
        )
    }

    fun recordSmartStart(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        trigger: String,
        checkDepth: String,
        effectiveDepth: String,
        manualMode: Boolean,
        autoSwitch: Boolean,
        autoCheck: Boolean,
        activeNodeId: String?,
    ) {
        if (!JOURNAL_ENABLED) return
        val s = ensureStore(context)
        val (interactive, idle, save) = readPowerState(context)
        s.enqueue(
            kind = "smart_start",
            sessionGen = sessionGen,
            netGen = netGen,
            runId = runId,
            fields = mapOf(
                "trigger" to SmartDevDiagStore.sanitizeTrigger(trigger),
                "check_depth" to SmartDevDiagStore.sanitizeDepth(checkDepth),
                "effective_depth" to SmartDevDiagStore.sanitizeDepth(effectiveDepth),
                "manual_mode" to manualMode,
                "auto_switch" to autoSwitch,
                "auto_check" to autoCheck,
                "active_node" to s.aliasFor(activeNodeId),
                "ui_visible" to uiVisible,
                "interactive" to interactive,
                "device_idle" to idle,
                "power_save" to save,
            ),
        )
    }

    internal fun buildProbeResultFields(
        nodeAlias: String?,
        target: String,
        verified: Boolean,
        httpStatus: Int?,
        bytesRead: Int,
        targetBytes: Int,
        tlsMs: Int?,
        firstByteMs: Int?,
        bytes16kMs: Int?,
        bytes32kMs: Int?,
        elapsedMs: Int,
        maxIdleMs: Int,
        errorCategory: String?,
        cached: Boolean = false,
        failureStage: ProbeFailureStage? = null,
        repeatFirstByteMs: Int? = null,
        checkDepth: String? = null,
        effectiveDepth: String? = null,
    ): Map<String, Any?> {
        val fields = mutableMapOf<String, Any?>(
            "node" to nodeAlias,
            "target" to SmartDevDiagStore.sanitizeTarget(target),
            "verified" to verified,
            "http_status" to httpStatus,
            "bytes_read" to bytesRead,
            "target_bytes" to targetBytes,
            "tls_ms" to tlsMs,
            "first_byte_ms" to firstByteMs,
            "bytes_16k_ms" to bytes16kMs,
            "bytes_32k_ms" to bytes32kMs,
            "elapsed_ms" to elapsedMs,
            "max_idle_ms" to maxIdleMs,
            "err_cat" to SmartDevDiagStore.sanitizeErrorCategory(errorCategory),
            "cached" to cached,
        )
        failureStage?.let {
            SmartDevDiagStore.sanitizeFailureStage(it.wireName)?.let { safeStage ->
                fields["failure_stage"] = safeStage
            }
        }
        if (repeatFirstByteMs != null && repeatFirstByteMs > 0) {
            fields["repeat_first_byte_ms"] = repeatFirstByteMs
        }
        if (!checkDepth.isNullOrBlank()) {
            fields["check_depth"] = SmartDevDiagStore.sanitizeDepth(checkDepth)
        }
        if (!effectiveDepth.isNullOrBlank()) {
            fields["effective_depth"] = SmartDevDiagStore.sanitizeDepth(effectiveDepth)
        }
        return fields
    }

    fun recordProbeResult(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        attempt: Long,
        nodeId: String?,
        target: String,
        verified: Boolean,
        httpStatus: Int?,
        bytesRead: Int,
        targetBytes: Int,
        tlsMs: Int?,
        firstByteMs: Int?,
        bytes16kMs: Int?,
        bytes32kMs: Int?,
        elapsedMs: Int,
        maxIdleMs: Int,
        errorCategory: String?,
        cached: Boolean = false,
        failureStage: ProbeFailureStage? = null,
        repeatFirstByteMs: Int? = null,
        checkDepth: String? = null,
        effectiveDepth: String? = null,
    ) {
        if (!JOURNAL_ENABLED) return
        val s = ensureStore(context)
        val fields = buildProbeResultFields(
            nodeAlias = s.aliasFor(nodeId),
            target = target,
            verified = verified,
            httpStatus = httpStatus,
            bytesRead = bytesRead,
            targetBytes = targetBytes,
            tlsMs = tlsMs,
            firstByteMs = firstByteMs,
            bytes16kMs = bytes16kMs,
            bytes32kMs = bytes32kMs,
            elapsedMs = elapsedMs,
            maxIdleMs = maxIdleMs,
            errorCategory = errorCategory,
            cached = cached,
            failureStage = failureStage,
            repeatFirstByteMs = repeatFirstByteMs,
            checkDepth = checkDepth,
            effectiveDepth = effectiveDepth,
        )
        s.enqueue(
            kind = "probe_result",
            sessionGen = sessionGen,
            netGen = netGen,
            runId = runId,
            attempt = attempt,
            fields = fields,
        )
    }

    fun recordSmartDecision(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        decision: String,
        activeNodeId: String?,
        targetNodeId: String?,
        reasonCategory: String,
        bytesSpentHour: Long,
        winnerBytesHour: Long,
        budgetHour: Long,
        budgetLimited: Boolean,
        consecFailures: Int,
        candidatesChecked: Int,
        candidatesAdmitted: Int,
    ) {
        if (!JOURNAL_ENABLED) return
        val s = ensureStore(context)
        val (interactive, idle, save) = readPowerState(context)
        s.enqueue(
            kind = "smart_decision",
            sessionGen = sessionGen,
            netGen = netGen,
            runId = runId,
            fields = mapOf(
                "decision" to SmartDevDiagStore.sanitizeDecision(decision),
                "active_node" to s.aliasFor(activeNodeId),
                "target_node" to s.aliasFor(targetNodeId),
                "reason_cat" to SmartDevDiagStore.sanitizeDecisionReason(reasonCategory),
                "bytes_spent_hour" to bytesSpentHour,
                "winner_bytes_hour" to winnerBytesHour,
                "budget_hour" to budgetHour,
                "budget_limited" to budgetLimited,
                "consec_failures" to consecFailures,
                "candidates_checked" to candidatesChecked,
                "candidates_admitted" to candidatesAdmitted,
                "ui_visible" to uiVisible,
                "interactive" to interactive,
                "device_idle" to idle,
                "power_save" to save,
            ),
        )
    }

    fun recordSwitchPhase(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        phase: String,
        fromNodeId: String?,
        toNodeId: String?,
        errorCategory: String? = null,
        elapsedMs: Int? = null,
    ) {
        if (!JOURNAL_ENABLED) return
        val s = ensureStore(context)
        s.enqueue(
            kind = "switch_phase",
            sessionGen = sessionGen,
            netGen = netGen,
            runId = runId,
            fields = mapOf(
                "phase" to SmartDevDiagStore.sanitizeSwitchPhase(phase),
                "from_node" to s.aliasFor(fromNodeId),
                "to_node" to s.aliasFor(toNodeId),
                "err_cat" to SmartDevDiagStore.sanitizeErrorCategory(errorCategory),
                "elapsed_ms" to elapsedMs,
            ),
        )
    }

    fun recordRecoveryVerified(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        nodeId: String?,
        bytesRead: Int,
        elapsedMs: Int,
    ) {
        if (!JOURNAL_ENABLED) return
        val s = ensureStore(context)
        s.enqueue(
            kind = "recovery_verified",
            sessionGen = sessionGen,
            netGen = netGen,
            runId = runId,
            fields = mapOf(
                "node" to s.aliasFor(nodeId),
                "bytes_read" to bytesRead,
                "elapsed_ms" to elapsedMs,
            ),
        )
    }

    fun recordDnsEvent(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        scope: String,
        netKind: String,
        networkKey: String,
        nodeId: String?,
        outcome: String,
        elapsedMs: Int,
        count: Int,
    ) {
        if (!JOURNAL_ENABLED) return
        val s = ensureStore(context)
        val safeScope = if (scope == "proxy") "proxy" else "direct"
        s.enqueue(
            kind = "dns_event",
            sessionGen = sessionGen,
            netGen = netGen,
            fields = mapOf(
                "scope" to safeScope,
                "net_kind" to SmartDevDiagStore.sanitizeNetKind(netKind),
                "net_hash" to s.hashKey(networkKey),
                "node" to s.aliasFor(nodeId),
                "outcome" to SmartDevDiagStore.sanitizeDnsOutcome(outcome),
                "elapsed_ms" to elapsedMs,
                "count" to count,
            ),
        )
    }

    fun flush() {
        if (JOURNAL_ENABLED) store?.flush()
    }

    fun clear(context: Context) {
        if (JOURNAL_ENABLED) ensureStore(context).clear()
    }
}
