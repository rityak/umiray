package com.umiray.client

import android.content.Context
import android.net.TrafficStats
import android.os.Process
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Персистентный кэш пула Smart и событийная статистика VPN для Android (0 фоновых таймеров).
 *
 * Хранит строго обезличенные данные в [filesDir] (`allowBackup="false"`):
 * - `smart_pool_cache.json`: последний подобранный пул узлов Smart + пинги ручного режима;
 * - `vpn_stats.json`: текущая непрерывная сессия, суммарные часы/трафик «за всё время» и
 *   кольцевая история последних подключённых серверов (до 30 записей).
 *
 * Запись на диск выполняется ТОЛЬКО на событиях жизненного цикла (старт/стоп/переключение узла,
 * завершение цикла Smart, сворачивание приложения) — без периодических фоновых задач.
 */
object UmiraySessionStore {
    private val lock = Any()
    private var storageDir: File? = null
    private var storage: SessionStorage? = null

    private fun ensureStorage(context: Context): SessionStorage {
        val dir = context.applicationContext.filesDir
        synchronized(lock) {
            val existing = storage
            if (existing != null && storageDir == dir) return existing
            val created = SessionStorage(dir)
            storageDir = dir
            storage = created
            return created
        }
    }

    private fun readUidRx(): Long = try {
        TrafficStats.getUidRxBytes(Process.myUid()).coerceAtLeast(0L)
    } catch (_: Exception) {
        0L
    }

    private fun readUidTx(): Long = try {
        TrafficStats.getUidTxBytes(Process.myUid()).coerceAtLeast(0L)
    } catch (_: Exception) {
        0L
    }

    fun saveSmartPoolFromState(context: Context, stateJson: JSONObject) {
        synchronized(lock) {
            ensureStorage(context).saveSmartPoolFromState(stateJson, System.currentTimeMillis())
        }
    }

    fun updateManualPings(context: Context, pingEntries: JSONArray) {
        synchronized(lock) {
            ensureStorage(context).updateManualPings(pingEntries, System.currentTimeMillis())
        }
    }

    fun updateCachedActiveNode(context: Context, nodeId: String) {
        if (nodeId.isBlank()) return
        synchronized(lock) {
            ensureStorage(context).updateCachedActiveNode(nodeId)
        }
    }

    fun loadSmartPoolCache(context: Context): JSONObject {
        synchronized(lock) {
            return ensureStorage(context).loadSmartPoolCacheJson()
        }
    }

    fun onTunnelConnected(context: Context, nodeId: String, nodeLabel: String): Long {
        synchronized(lock) {
            return ensureStorage(context).onTunnelConnected(
                nodeId = nodeId,
                nodeLabel = nodeLabel,
                nowWallMs = System.currentTimeMillis(),
                nowElapsedMs = SystemClock.elapsedRealtime(),
                uidRx = readUidRx(),
                uidTx = readUidTx(),
            )
        }
    }

    fun onNodeSwitched(context: Context, nodeId: String, nodeLabel: String, reason: String) {
        if (nodeId.isBlank()) return
        synchronized(lock) {
            ensureStorage(context).onNodeSwitched(
                nodeId = nodeId,
                nodeLabel = nodeLabel,
                reason = reason,
                nowWallMs = System.currentTimeMillis(),
                nowElapsedMs = SystemClock.elapsedRealtime(),
                uidRx = readUidRx(),
                uidTx = readUidTx(),
            )
        }
    }

    fun onTunnelStopped(context: Context, explicitStop: Boolean) {
        synchronized(lock) {
            ensureStorage(context).onTunnelStopped(
                explicitStop = explicitStop,
                nowWallMs = System.currentTimeMillis(),
                nowElapsedMs = SystemClock.elapsedRealtime(),
                uidRx = readUidRx(),
                uidTx = readUidTx(),
            )
        }
    }

    fun flushCheckpoint(context: Context, isRunning: Boolean) {
        synchronized(lock) {
            ensureStorage(context).flushCheckpoint(
                isRunning = isRunning,
                nowWallMs = System.currentTimeMillis(),
                nowElapsedMs = SystemClock.elapsedRealtime(),
                uidRx = readUidRx(),
                uidTx = readUidTx(),
            )
        }
    }

    fun getStatsView(context: Context, isRunning: Boolean): JSONObject {
        synchronized(lock) {
            return ensureStorage(context).buildStatsView(
                isRunning = isRunning,
                nowWallMs = System.currentTimeMillis(),
                nowElapsedMs = SystemClock.elapsedRealtime(),
                uidRx = readUidRx(),
                uidTx = readUidTx(),
            )
        }
    }

    fun getLiveTrafficOverlay(
        context: Context,
        isRunning: Boolean,
        uidRx: Long,
        uidTx: Long,
    ): JSONObject {
        synchronized(lock) {
            return ensureStorage(context).buildLiveTrafficOverlay(
                isRunning = isRunning,
                nowWallMs = System.currentTimeMillis(),
                nowElapsedMs = SystemClock.elapsedRealtime(),
                uidRx = uidRx,
                uidTx = uidTx,
            )
        }
    }

    fun resetStats(context: Context, isRunning: Boolean): JSONObject {
        synchronized(lock) {
            return ensureStorage(context).resetStats(
                isRunning = isRunning,
                nowWallMs = System.currentTimeMillis(),
                nowElapsedMs = SystemClock.elapsedRealtime(),
                uidRx = readUidRx(),
                uidTx = readUidTx(),
            )
        }
    }
}

/**
 * Чистое JVM-тестируемое хранилище кэша пула Smart и статистики VPN.
 */
internal class SessionStorage(private val dir: File) {

    companion object {
        private const val POOL_CACHE_FILE = "smart_pool_cache.json"
        private const val STATS_FILE = "vpn_stats.json"
        private const val MAX_CACHED_NODES = 24
        private const val MAX_RECENT_SERVERS = 30
        private const val VIEW_RECENT_SERVERS = 20
        private const val SCHEMA_VERSION = 1

        fun safeUidDelta(current: Long, last: Long): Long {
            val cur = current.coerceAtLeast(0L)
            if (last < 0L) return 0L
            return if (cur >= last) cur - last else cur
        }
    }

    private data class ActiveSession(
        var startedAtMs: Long,
        var lastCheckpointWallMs: Long,
        var lastCheckpointElapsedMs: Long,
        var lastUidRx: Long,
        var lastUidTx: Long,
        var rxBytes: Long,
        var txBytes: Long,
        var switches: Int,
        var currentNodeId: String,
        var currentNodeLabel: String,
        var currentNodeStartedAtMs: Long,
        var currentNodeRxStart: Long,
        var currentNodeTxStart: Long,
        var currentNodeReason: String,
    )

    private data class RecentServerRecord(
        val nodeId: String,
        val nodeLabel: String,
        val startedAtMs: Long,
        val endedAtMs: Long,
        val durationMs: Long,
        val rxBytes: Long,
        val txBytes: Long,
        val reason: String,
    )

    private data class StatsDocument(
        var totalConnectedMs: Long = 0L,
        var totalRxBytes: Long = 0L,
        var totalTxBytes: Long = 0L,
        var totalSessions: Int = 0,
        var totalAutoSwitches: Int = 0,
        var lastSessionDurationMs: Long = 0L,
        var lastSessionRxBytes: Long = 0L,
        var lastSessionTxBytes: Long = 0L,
        var lastSessionEndedAtMs: Long = 0L,
        var activeSession: ActiveSession? = null,
        val recentServers: MutableList<RecentServerRecord> = mutableListOf(),
    )

    private var statsLoaded = false
    private var statsDoc = StatsDocument()

    private fun poolFile(): File = File(dir, POOL_CACHE_FILE)
    private fun statsFile(): File = File(dir, STATS_FILE)

    private fun writeAtomic(target: File, content: String) {
        try {
            dir.mkdirs()
            val tmp = File(dir, "${target.name}.tmp")
            tmp.writeText(content)
            if (!tmp.renameTo(target)) {
                target.writeText(content)
                tmp.delete()
            }
        } catch (_: Exception) {
        }
    }

    private fun readJsonObject(file: File): JSONObject? {
        if (!file.isFile) return null
        return try {
            JSONObject(file.readText())
        } catch (_: Exception) {
            null
        }
    }

    // =========================================================================
    // 1. Кэш пула Smart + ручных пингов
    // =========================================================================

    fun loadSmartPoolCacheJson(): JSONObject {
        val raw = readJsonObject(poolFile())
        if (raw != null) {
            if (!raw.has("nodes")) raw.put("nodes", JSONArray())
            if (!raw.has("manual_pings")) raw.put("manual_pings", JSONObject())
            return raw
        }
        return JSONObject()
            .put("version", SCHEMA_VERSION)
            .put("updated_at_ms", 0L)
            .put("network_key", "")
            .put("network_kind", "unknown")
            .put("active_node_id", "")
            .put("nodes", JSONArray())
            .put("manual_pings", JSONObject())
            .put("manual_pings_updated_at_ms", 0L)
    }

    fun saveSmartPoolFromState(stateJson: JSONObject, nowWallMs: Long) {
        val ranked = stateJson.optJSONArray("ranked_nodes")
        val existing = loadSmartPoolCacheJson()
        val activeNodeId = stateJson.optString("active_node_id", "").takeUnless { it == "null" } ?: ""
        val manualPings = existing.optJSONObject("manual_pings") ?: JSONObject()

        val freshNodes = JSONArray()
        var hasMeasured = false
        if (ranked != null) {
            for (i in 0 until ranked.length()) {
                if (freshNodes.length() >= MAX_CACHED_NODES) break
                val item = ranked.optJSONObject(i) ?: continue
                val nid = item.optString("node_id", "").trim()
                if (nid.isEmpty()) continue
                val hasOutcome = !item.isNull("last_outcome")
                val hasPing = !item.isNull("ping_ms")
                val hasSpeed = !item.isNull("speed_kbps")
                val hasTransfer64 = !item.isNull("transfer_64k_ms")
                val admitted = item.optBoolean("admitted", false)
                if (!hasOutcome && !hasPing && !hasSpeed && !hasTransfer64 && !admitted) continue
                hasMeasured = true

                if (hasPing) {
                    val p = item.optInt("ping_ms", 0)
                    if (p > 0) manualPings.put(nid, p)
                }

                freshNodes.put(
                    JSONObject()
                        .put("node_id", nid)
                        .put("ping_ms", if (hasPing) item.optInt("ping_ms") else JSONObject.NULL)
                        .put("speed_kbps", if (hasSpeed) item.optInt("speed_kbps") else JSONObject.NULL)
                        .put("winner_speed_kbps", if (admitted && nid == activeNodeId &&
                            stateJson.optString("network_kind") == "wifi" && item.optInt("winner_speed_kbps") > 0
                        ) item.optInt("winner_speed_kbps") else JSONObject.NULL)
                        .put("transfer_64k_ms", if (hasTransfer64) item.optInt("transfer_64k_ms") else JSONObject.NULL)
                        .put("last_outcome", if (hasOutcome) item.optString("last_outcome") else JSONObject.NULL)
                        .put("tg_ok", if (item.isNull("tg_ok")) JSONObject.NULL else item.optBoolean("tg_ok"))
                        .put("yt_ok", if (item.isNull("yt_ok")) JSONObject.NULL else item.optBoolean("yt_ok"))
                        .put("ig_ok", if (item.isNull("ig_ok")) JSONObject.NULL else item.optBoolean("ig_ok"))
                        .put("openai_ok", if (item.isNull("openai_ok")) JSONObject.NULL else item.optBoolean("openai_ok"))
                        .put("cf_ok", if (item.isNull("cf_ok")) JSONObject.NULL else item.optBoolean("cf_ok"))
                        .put("admitted", admitted)
                        .put("finalist", admitted && item.optBoolean("finalist", true))
                        .put("checked_at_ms", nowWallMs)
                )
            }
        }

        if (!hasMeasured) {
            if (activeNodeId.isNotEmpty() && existing.optString("active_node_id", "") != activeNodeId) {
                existing.put("active_node_id", activeNodeId)
                writeAtomic(poolFile(), existing.toString())
            }
            return
        }

        val netKey = stateJson.optString("network_key", "").takeUnless { it == "null" } ?: ""
        val netKind = stateJson.optString("network_kind", "unknown").takeUnless { it == "null" } ?: "unknown"
        val out = JSONObject()
            .put("version", SCHEMA_VERSION)
            .put("updated_at_ms", nowWallMs)
            .put("service_session", stateJson.opt("session_generation"))
            .put("service_network", stateJson.opt("network_generation"))
            .put("service_run", stateJson.opt("run_id"))
            .put("network_key", netKey)
            .put("network_kind", netKind)
            .put("active_node_id", activeNodeId.ifEmpty { existing.optString("active_node_id", "") })
            .put("nodes", freshNodes)
            .put("manual_pings", manualPings)
            .put(
                "manual_pings_updated_at_ms",
                if (manualPings.length() > 0) nowWallMs else existing.optLong("manual_pings_updated_at_ms", 0L)
            )
        writeAtomic(poolFile(), out.toString())
    }

    fun updateManualPings(pingEntries: JSONArray, nowWallMs: Long) {
        val existing = loadSmartPoolCacheJson()
        val manualPings = existing.optJSONObject("manual_pings") ?: JSONObject()
        var updated = false
        for (i in 0 until pingEntries.length()) {
            val item = pingEntries.optJSONObject(i) ?: continue
            val nid = item.optString("node_id", "").trim()
            if (nid.isEmpty() || item.isNull("warm_ms")) continue
            val ms = item.optInt("warm_ms", 0)
            if (ms > 0) {
                manualPings.put(nid, ms)
                updated = true
            }
        }
        if (!updated) return
        existing.put("manual_pings", manualPings)
        existing.put("manual_pings_updated_at_ms", nowWallMs)
        writeAtomic(poolFile(), existing.toString())
    }

    fun updateCachedActiveNode(nodeId: String) {
        if (nodeId.isBlank() || !poolFile().isFile) return
        val existing = loadSmartPoolCacheJson()
        if (existing.optString("active_node_id", "") == nodeId) return
        existing.put("active_node_id", nodeId)
        writeAtomic(poolFile(), existing.toString())
    }

    // =========================================================================
    // 2. Событийная статистика VPN (текущая сессия + за всё время + история)
    // =========================================================================

    private fun ensureStatsLoaded(): StatsDocument {
        if (statsLoaded) return statsDoc
        statsLoaded = true
        val raw = readJsonObject(statsFile()) ?: return statsDoc
        val doc = StatsDocument(
            totalConnectedMs = raw.optLong("total_connected_ms", 0L).coerceAtLeast(0L),
            totalRxBytes = raw.optLong("total_rx_bytes", 0L).coerceAtLeast(0L),
            totalTxBytes = raw.optLong("total_tx_bytes", 0L).coerceAtLeast(0L),
            totalSessions = raw.optInt("total_sessions", 0).coerceAtLeast(0),
            totalAutoSwitches = raw.optInt("total_auto_switches", 0).coerceAtLeast(0),
            lastSessionDurationMs = raw.optLong("last_session_duration_ms", 0L).coerceAtLeast(0L),
            lastSessionRxBytes = raw.optLong("last_session_rx_bytes", 0L).coerceAtLeast(0L),
            lastSessionTxBytes = raw.optLong("last_session_tx_bytes", 0L).coerceAtLeast(0L),
            lastSessionEndedAtMs = raw.optLong("last_session_ended_at_ms", 0L).coerceAtLeast(0L),
        )
        val actObj = raw.optJSONObject("active_session")
        if (actObj != null && actObj.optLong("started_at_ms", 0L) > 0L) {
            doc.activeSession = ActiveSession(
                startedAtMs = actObj.optLong("started_at_ms", 0L),
                lastCheckpointWallMs = actObj.optLong("last_checkpoint_wall_ms", actObj.optLong("started_at_ms", 0L)),
                lastCheckpointElapsedMs = actObj.optLong("last_checkpoint_elapsed_ms", 0L),
                lastUidRx = actObj.optLong("last_uid_rx", -1L),
                lastUidTx = actObj.optLong("last_uid_tx", -1L),
                rxBytes = actObj.optLong("rx_bytes", 0L).coerceAtLeast(0L),
                txBytes = actObj.optLong("tx_bytes", 0L).coerceAtLeast(0L),
                switches = actObj.optInt("switches", 0).coerceAtLeast(0),
                currentNodeId = actObj.optString("current_node_id", ""),
                currentNodeLabel = actObj.optString("current_node_label", ""),
                currentNodeStartedAtMs = actObj.optLong("current_node_started_at_ms", actObj.optLong("started_at_ms", 0L)),
                currentNodeRxStart = actObj.optLong("current_node_rx_start", 0L).coerceAtLeast(0L),
                currentNodeTxStart = actObj.optLong("current_node_tx_start", 0L).coerceAtLeast(0L),
                currentNodeReason = actObj.optString("current_node_reason", "connect"),
            )
        }
        val recArr = raw.optJSONArray("recent_servers")
        if (recArr != null) {
            for (i in 0 until minOf(recArr.length(), MAX_RECENT_SERVERS)) {
                val r = recArr.optJSONObject(i) ?: continue
                val nid = r.optString("node_id", "")
                val lbl = r.optString("node_label", nid)
                if (nid.isEmpty() && lbl.isEmpty()) continue
                doc.recentServers.add(
                    RecentServerRecord(
                        nodeId = nid,
                        nodeLabel = lbl,
                        startedAtMs = r.optLong("started_at_ms", 0L),
                        endedAtMs = r.optLong("ended_at_ms", 0L),
                        durationMs = r.optLong("duration_ms", 0L).coerceAtLeast(0L),
                        rxBytes = r.optLong("rx_bytes", 0L).coerceAtLeast(0L),
                        txBytes = r.optLong("tx_bytes", 0L).coerceAtLeast(0L),
                        reason = r.optString("reason", "connect"),
                    )
                )
            }
        }
        statsDoc = doc
        return statsDoc
    }

    private fun saveStats(doc: StatsDocument) {
        val root = JSONObject()
            .put("version", SCHEMA_VERSION)
            .put("total_connected_ms", doc.totalConnectedMs)
            .put("total_rx_bytes", doc.totalRxBytes)
            .put("total_tx_bytes", doc.totalTxBytes)
            .put("total_sessions", doc.totalSessions)
            .put("total_auto_switches", doc.totalAutoSwitches)
            .put("last_session_duration_ms", doc.lastSessionDurationMs)
            .put("last_session_rx_bytes", doc.lastSessionRxBytes)
            .put("last_session_tx_bytes", doc.lastSessionTxBytes)
            .put("last_session_ended_at_ms", doc.lastSessionEndedAtMs)

        val act = doc.activeSession
        if (act != null) {
            root.put(
                "active_session",
                JSONObject()
                    .put("started_at_ms", act.startedAtMs)
                    .put("last_checkpoint_wall_ms", act.lastCheckpointWallMs)
                    .put("last_checkpoint_elapsed_ms", act.lastCheckpointElapsedMs)
                    .put("last_uid_rx", act.lastUidRx)
                    .put("last_uid_tx", act.lastUidTx)
                    .put("rx_bytes", act.rxBytes)
                    .put("tx_bytes", act.txBytes)
                    .put("switches", act.switches)
                    .put("current_node_id", act.currentNodeId)
                    .put("current_node_label", act.currentNodeLabel)
                    .put("current_node_started_at_ms", act.currentNodeStartedAtMs)
                    .put("current_node_rx_start", act.currentNodeRxStart)
                    .put("current_node_tx_start", act.currentNodeTxStart)
                    .put("current_node_reason", act.currentNodeReason)
            )
        } else {
            root.put("active_session", JSONObject.NULL)
        }

        val recArr = JSONArray()
        for (rec in doc.recentServers.take(MAX_RECENT_SERVERS)) {
            recArr.put(
                JSONObject()
                    .put("node_id", rec.nodeId)
                    .put("node_label", rec.nodeLabel)
                    .put("started_at_ms", rec.startedAtMs)
                    .put("ended_at_ms", rec.endedAtMs)
                    .put("duration_ms", rec.durationMs)
                    .put("rx_bytes", rec.rxBytes)
                    .put("tx_bytes", rec.txBytes)
                    .put("reason", rec.reason)
            )
        }
        root.put("recent_servers", recArr)
        writeAtomic(statsFile(), root.toString())
    }

    private fun pushRecentServer(doc: StatsDocument, rec: RecentServerRecord) {
        if (rec.nodeId.isBlank() && rec.nodeLabel.isBlank()) return
        doc.recentServers.add(0, rec)
        while (doc.recentServers.size > MAX_RECENT_SERVERS) {
            doc.recentServers.removeAt(doc.recentServers.lastIndex)
        }
    }

    private fun accumulateTraffic(act: ActiveSession, nowWallMs: Long, nowElapsedMs: Long, uidRx: Long, uidTx: Long) {
        val cleanRx = uidRx.coerceAtLeast(0L)
        val cleanTx = uidTx.coerceAtLeast(0L)
        act.rxBytes += safeUidDelta(cleanRx, act.lastUidRx)
        act.txBytes += safeUidDelta(cleanTx, act.lastUidTx)
        act.lastUidRx = cleanRx
        act.lastUidTx = cleanTx
        if (nowWallMs > act.lastCheckpointWallMs) act.lastCheckpointWallMs = nowWallMs
        if (nowElapsedMs >= act.lastCheckpointElapsedMs) act.lastCheckpointElapsedMs = nowElapsedMs
    }

    private fun finalizeActiveSession(doc: StatsDocument, endWallMs: Long) {
        val act = doc.activeSession ?: return
        val safeEnd = maxOf(endWallMs, act.startedAtMs)
        val dur = (safeEnd - act.startedAtMs).coerceAtLeast(0L)
        doc.totalConnectedMs += dur
        doc.totalRxBytes += act.rxBytes
        doc.totalTxBytes += act.txBytes
        doc.lastSessionDurationMs = dur
        doc.lastSessionRxBytes = act.rxBytes
        doc.lastSessionTxBytes = act.txBytes
        doc.lastSessionEndedAtMs = safeEnd
        if (act.currentNodeId.isNotBlank() || act.currentNodeLabel.isNotBlank()) {
            val nodeEnd = maxOf(safeEnd, act.currentNodeStartedAtMs)
            pushRecentServer(
                doc,
                RecentServerRecord(
                    nodeId = act.currentNodeId,
                    nodeLabel = act.currentNodeLabel.ifBlank { act.currentNodeId },
                    startedAtMs = act.currentNodeStartedAtMs,
                    endedAtMs = nodeEnd,
                    durationMs = (nodeEnd - act.currentNodeStartedAtMs).coerceAtLeast(0L),
                    rxBytes = (act.rxBytes - act.currentNodeRxStart).coerceAtLeast(0L),
                    txBytes = (act.txBytes - act.currentNodeTxStart).coerceAtLeast(0L),
                    reason = act.currentNodeReason,
                )
            )
        }
        doc.activeSession = null
    }

    fun onTunnelConnected(
        nodeId: String,
        nodeLabel: String,
        nowWallMs: Long,
        nowElapsedMs: Long,
        uidRx: Long,
        uidTx: Long,
    ): Long {
        val doc = ensureStatsLoaded()
        val cleanRx = uidRx.coerceAtLeast(0L)
        val cleanTx = uidTx.coerceAtLeast(0L)
        val label = nodeLabel.ifBlank { nodeId }

        val existing = doc.activeSession
        if (existing != null) {
            val rebooted = nowElapsedMs < existing.lastCheckpointElapsedMs
            val clockMovedBack = nowWallMs < existing.startedAtMs
            if (!rebooted && !clockMovedBack) {
                // Бесшовное продолжение сессии при reload / START_STICKY / Always-on перезапуске процесса.
                accumulateTraffic(existing, nowWallMs, nowElapsedMs, cleanRx, cleanTx)
                if (nodeId.isNotBlank() && nodeId != existing.currentNodeId) {
                    if (existing.currentNodeId.isNotBlank()) {
                        val nodeEnd = maxOf(nowWallMs, existing.currentNodeStartedAtMs)
                        pushRecentServer(
                            doc,
                            RecentServerRecord(
                                nodeId = existing.currentNodeId,
                                nodeLabel = existing.currentNodeLabel.ifBlank { existing.currentNodeId },
                                startedAtMs = existing.currentNodeStartedAtMs,
                                endedAtMs = nodeEnd,
                                durationMs = (nodeEnd - existing.currentNodeStartedAtMs).coerceAtLeast(0L),
                                rxBytes = (existing.rxBytes - existing.currentNodeRxStart).coerceAtLeast(0L),
                                txBytes = (existing.txBytes - existing.currentNodeTxStart).coerceAtLeast(0L),
                                reason = existing.currentNodeReason,
                            )
                        )
                    }
                    existing.currentNodeId = nodeId
                    existing.currentNodeLabel = label
                    existing.currentNodeStartedAtMs = nowWallMs
                    existing.currentNodeRxStart = existing.rxBytes
                    existing.currentNodeTxStart = existing.txBytes
                    existing.currentNodeReason = "connect"
                } else if (label.isNotBlank()) {
                    existing.currentNodeLabel = label
                }
                saveStats(doc)
                return existing.startedAtMs
            }
            // Телефон перезагружался — честно закрываем прошлую сессию по её последнему чекпоинту.
            finalizeActiveSession(doc, existing.lastCheckpointWallMs)
        }

        doc.totalSessions += 1
        doc.activeSession = ActiveSession(
            startedAtMs = nowWallMs,
            lastCheckpointWallMs = nowWallMs,
            lastCheckpointElapsedMs = nowElapsedMs,
            lastUidRx = cleanRx,
            lastUidTx = cleanTx,
            rxBytes = 0L,
            txBytes = 0L,
            switches = 0,
            currentNodeId = nodeId,
            currentNodeLabel = label,
            currentNodeStartedAtMs = nowWallMs,
            currentNodeRxStart = 0L,
            currentNodeTxStart = 0L,
            currentNodeReason = "connect",
        )
        saveStats(doc)
        return nowWallMs
    }

    fun onNodeSwitched(
        nodeId: String,
        nodeLabel: String,
        reason: String,
        nowWallMs: Long,
        nowElapsedMs: Long,
        uidRx: Long,
        uidTx: Long,
    ) {
        if (nodeId.isBlank()) return
        val doc = ensureStatsLoaded()
        val act = doc.activeSession ?: return
        accumulateTraffic(act, nowWallMs, nowElapsedMs, uidRx, uidTx)
        val label = nodeLabel.ifBlank { nodeId }
        if (act.currentNodeId == nodeId) {
            if (label.isNotBlank()) act.currentNodeLabel = label
            saveStats(doc)
            return
        }
        if (act.currentNodeId.isNotBlank()) {
            val nodeEnd = maxOf(nowWallMs, act.currentNodeStartedAtMs)
            pushRecentServer(
                doc,
                RecentServerRecord(
                    nodeId = act.currentNodeId,
                    nodeLabel = act.currentNodeLabel.ifBlank { act.currentNodeId },
                    startedAtMs = act.currentNodeStartedAtMs,
                    endedAtMs = nodeEnd,
                    durationMs = (nodeEnd - act.currentNodeStartedAtMs).coerceAtLeast(0L),
                    rxBytes = (act.rxBytes - act.currentNodeRxStart).coerceAtLeast(0L),
                    txBytes = (act.txBytes - act.currentNodeTxStart).coerceAtLeast(0L),
                    reason = act.currentNodeReason,
                )
            )
        }
        val normReason = when (reason) {
            "auto", "smart_switch" -> "auto"
            "manual" -> "manual"
            else -> "connect"
        }
        act.currentNodeId = nodeId
        act.currentNodeLabel = label
        act.currentNodeStartedAtMs = nowWallMs
        act.currentNodeRxStart = act.rxBytes
        act.currentNodeTxStart = act.txBytes
        act.currentNodeReason = normReason
        if (normReason == "auto") {
            act.switches += 1
            doc.totalAutoSwitches += 1
        }
        saveStats(doc)
    }

    fun onTunnelStopped(
        explicitStop: Boolean,
        nowWallMs: Long,
        nowElapsedMs: Long,
        uidRx: Long,
        uidTx: Long,
    ) {
        val doc = ensureStatsLoaded()
        val act = doc.activeSession ?: return
        accumulateTraffic(act, nowWallMs, nowElapsedMs, uidRx, uidTx)
        if (explicitStop) {
            finalizeActiveSession(doc, nowWallMs)
        }
        saveStats(doc)
    }

    fun flushCheckpoint(
        isRunning: Boolean,
        nowWallMs: Long,
        nowElapsedMs: Long,
        uidRx: Long,
        uidTx: Long,
    ) {
        if (!isRunning) return
        val doc = ensureStatsLoaded()
        val act = doc.activeSession ?: return
        if (nowElapsedMs < act.lastCheckpointElapsedMs) return
        accumulateTraffic(act, nowWallMs, nowElapsedMs, uidRx, uidTx)
        saveStats(doc)
    }

    fun buildLiveTrafficOverlay(
        isRunning: Boolean,
        nowWallMs: Long,
        nowElapsedMs: Long,
        uidRx: Long,
        uidTx: Long,
    ): JSONObject {
        val doc = ensureStatsLoaded()
        val act = if (isRunning) doc.activeSession else null
        if (act == null || nowElapsedMs < act.lastCheckpointElapsedMs) {
            return JSONObject()
                .put("session_started_at_ms", 0L)
                .put("session_duration_ms", 0L)
                .put("session_rx_bytes", 0L)
                .put("session_tx_bytes", 0L)
                .put("total_connected_ms", doc.totalConnectedMs)
        }
        val deltaRx = safeUidDelta(uidRx, act.lastUidRx)
        val deltaTx = safeUidDelta(uidTx, act.lastUidTx)
        val sessRx = act.rxBytes + deltaRx
        val sessTx = act.txBytes + deltaTx
        val dur = (nowWallMs - act.startedAtMs).coerceAtLeast(0L)
        return JSONObject()
            .put("session_started_at_ms", act.startedAtMs)
            .put("session_duration_ms", dur)
            .put("session_rx_bytes", sessRx)
            .put("session_tx_bytes", sessTx)
            .put("total_connected_ms", doc.totalConnectedMs + dur)
    }

    fun buildStatsView(
        isRunning: Boolean,
        nowWallMs: Long,
        nowElapsedMs: Long,
        uidRx: Long,
        uidTx: Long,
    ): JSONObject {
        val doc = ensureStatsLoaded()
        val staleAfterReboot = doc.activeSession != null && nowElapsedMs < doc.activeSession!!.lastCheckpointElapsedMs
        if ((!isRunning || staleAfterReboot) && doc.activeSession != null) {
            // Осиротевшая сессия после перезагрузки или завершения сервиса ОС без ACTION_STOP.
            finalizeActiveSession(doc, doc.activeSession!!.lastCheckpointWallMs)
            saveStats(doc)
        }

        val act = if (isRunning) doc.activeSession else null
        var sessStarted = 0L
        var sessDur = 0L
        var sessRx = 0L
        var sessTx = 0L
        var sessSwitches = 0
        var curNodeId = ""
        var curNodeLabel = ""

        val recentArr = JSONArray()
        if (act != null) {
            val deltaRx = safeUidDelta(uidRx, act.lastUidRx)
            val deltaTx = safeUidDelta(uidTx, act.lastUidTx)
            sessStarted = act.startedAtMs
            sessDur = (nowWallMs - act.startedAtMs).coerceAtLeast(0L)
            sessRx = act.rxBytes + deltaRx
            sessTx = act.txBytes + deltaTx
            sessSwitches = act.switches
            curNodeId = act.currentNodeId
            curNodeLabel = act.currentNodeLabel.ifBlank { act.currentNodeId }

            if (curNodeId.isNotBlank() || curNodeLabel.isNotBlank()) {
                recentArr.put(
                    JSONObject()
                        .put("node_id", curNodeId)
                        .put("node_label", curNodeLabel)
                        .put("started_at_ms", act.currentNodeStartedAtMs)
                        .put("ended_at_ms", nowWallMs)
                        .put("duration_ms", (nowWallMs - act.currentNodeStartedAtMs).coerceAtLeast(0L))
                        .put("rx_bytes", (sessRx - act.currentNodeRxStart).coerceAtLeast(0L))
                        .put("tx_bytes", (sessTx - act.currentNodeTxStart).coerceAtLeast(0L))
                        .put("reason", act.currentNodeReason)
                        .put("active", true)
                )
            }
        }

        for (rec in doc.recentServers) {
            if (recentArr.length() >= VIEW_RECENT_SERVERS) break
            recentArr.put(
                JSONObject()
                    .put("node_id", rec.nodeId)
                    .put("node_label", rec.nodeLabel)
                    .put("started_at_ms", rec.startedAtMs)
                    .put("ended_at_ms", rec.endedAtMs)
                    .put("duration_ms", rec.durationMs)
                    .put("rx_bytes", rec.rxBytes)
                    .put("tx_bytes", rec.txBytes)
                    .put("reason", rec.reason)
                    .put("active", false)
            )
        }

        return JSONObject()
            .put("is_connected", act != null)
            .put("session_started_at_ms", sessStarted)
            .put("session_duration_ms", sessDur)
            .put("session_rx_bytes", sessRx)
            .put("session_tx_bytes", sessTx)
            .put("session_switches", sessSwitches)
            .put("current_node_id", curNodeId)
            .put("current_node_label", curNodeLabel)
            .put("total_connected_ms", doc.totalConnectedMs + sessDur)
            .put("total_rx_bytes", doc.totalRxBytes + sessRx)
            .put("total_tx_bytes", doc.totalTxBytes + sessTx)
            .put("total_sessions", doc.totalSessions)
            .put("total_auto_switches", doc.totalAutoSwitches)
            .put("last_session_duration_ms", doc.lastSessionDurationMs)
            .put("last_session_rx_bytes", doc.lastSessionRxBytes)
            .put("last_session_tx_bytes", doc.lastSessionTxBytes)
            .put("last_session_ended_at_ms", doc.lastSessionEndedAtMs)
            .put("recent_servers", recentArr)
    }

    fun resetStats(
        isRunning: Boolean,
        nowWallMs: Long,
        nowElapsedMs: Long,
        uidRx: Long,
        uidTx: Long,
    ): JSONObject {
        val doc = ensureStatsLoaded()
        val prevAct = if (isRunning) doc.activeSession else null
        val cleanRx = uidRx.coerceAtLeast(0L)
        val cleanTx = uidTx.coerceAtLeast(0L)
        doc.totalConnectedMs = 0L
        doc.totalRxBytes = 0L
        doc.totalTxBytes = 0L
        doc.totalSessions = if (prevAct != null) 1 else 0
        doc.totalAutoSwitches = 0
        doc.lastSessionDurationMs = 0L
        doc.lastSessionRxBytes = 0L
        doc.lastSessionTxBytes = 0L
        doc.lastSessionEndedAtMs = 0L
        doc.recentServers.clear()
        doc.activeSession = prevAct?.let {
            ActiveSession(
                startedAtMs = nowWallMs,
                lastCheckpointWallMs = nowWallMs,
                lastCheckpointElapsedMs = nowElapsedMs,
                lastUidRx = cleanRx,
                lastUidTx = cleanTx,
                rxBytes = 0L,
                txBytes = 0L,
                switches = 0,
                currentNodeId = it.currentNodeId,
                currentNodeLabel = it.currentNodeLabel,
                currentNodeStartedAtMs = nowWallMs,
                currentNodeRxStart = 0L,
                currentNodeTxStart = 0L,
                currentNodeReason = "connect",
            )
        }
        saveStats(doc)
        return buildStatsView(isRunning, nowWallMs, nowElapsedMs, cleanRx, cleanTx)
    }
}
