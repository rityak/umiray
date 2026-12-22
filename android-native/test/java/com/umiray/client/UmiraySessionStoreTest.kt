package com.umiray.client

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class UmiraySessionStoreTest {

    private fun tempDir() = Files.createTempDirectory("umiray-session-store-test").toFile()

    @Test
    fun persistedShortlistDistinguishesAdmissionAndWinnerMeasurement() {
        val dir = tempDir()
        val ranked = JSONArray()
        repeat(8) { i ->
            ranked.put(JSONObject().put("node_id", "n$i").put("admitted", true)
                .put("finalist", i < 5).put("last_outcome", "ready")
                .put("winner_speed_kbps", 34248))
        }
        SessionStorage(dir).saveSmartPoolFromState(
            JSONObject().put("active_node_id", "n2").put("network_kind", "wifi")
                .put("network_key", "test").put("ranked_nodes", ranked), 1_700_000_000_000L
        )
        val saved = SessionStorage(dir).loadSmartPoolCacheJson().getJSONArray("nodes")
        assertEquals(8, saved.length())
        repeat(saved.length()) { i ->
            val row = saved.getJSONObject(i)
            assertTrue(row.getBoolean("admitted"))
            assertEquals(i < 5, row.getBoolean("finalist"))
            assertEquals(i != 2, row.isNull("winner_speed_kbps"))
        }
    }

    @Test
    fun smartPoolCachePersistsAcrossReloadAndDoesNotOverwriteWithEmptyState() {
        val dir = tempDir()
        val store1 = SessionStorage(dir)
        val state = JSONObject()
            .put("network_key", "wifi:wlan0:home")
            .put("network_kind", "wifi")
            .put("active_node_id", "n-fi")
            .put(
                "ranked_nodes",
                JSONArray()
                    .put(
                        JSONObject()
                            .put("node_id", "n-fi")
                            .put("ping_ms", 38)
                            .put("speed_kbps", 24_500)
                            .put("last_outcome", "ready")
                            .put("tg_ok", true)
                            .put("yt_ok", true)
                            .put("admitted", true)
                    )
                    .put(
                        JSONObject()
                            .put("node_id", "n-de")
                            .put("ping_ms", 54)
                            .put("speed_kbps", 18_200)
                            .put("last_outcome", "ready")
                            .put("tg_ok", true)
                            .put("yt_ok", false)
                            .put("admitted", true)
                    )
            )

        store1.saveSmartPoolFromState(state, 1_700_000_000_000L)

        // Пустой снимок (например после истечения 10-минутного TTL) НЕ должен затирать валидный кэш.
        val emptyExpired = JSONObject()
            .put("network_key", "wifi:wlan0:home")
            .put("network_kind", "wifi")
            .put("active_node_id", "n-de")
            .put(
                "ranked_nodes",
                JSONArray().put(
                    JSONObject()
                        .put("node_id", "n-de")
                        .put("ping_ms", JSONObject.NULL)
                        .put("speed_kbps", JSONObject.NULL)
                        .put("last_outcome", JSONObject.NULL)
                        .put("admitted", false)
                )
            )
        store1.saveSmartPoolFromState(emptyExpired, 1_700_000_900_000L)

        // Новый экземпляр (как после перезапуска процесса/WebView) читает с диска.
        val store2 = SessionStorage(dir)
        val cached = store2.loadSmartPoolCacheJson()
        assertEquals(1_700_000_000_000L, cached.getLong("updated_at_ms"))
        assertEquals("wifi:wlan0:home", cached.getString("network_key"))
        assertEquals("n-de", cached.getString("active_node_id"))
        val nodes = cached.getJSONArray("nodes")
        assertEquals(2, nodes.length())
        assertEquals("n-fi", nodes.getJSONObject(0).getString("node_id"))
        assertEquals(38, nodes.getJSONObject(0).getInt("ping_ms"))
        assertEquals(24_500, nodes.getJSONObject(0).getInt("speed_kbps"))
        assertTrue(nodes.getJSONObject(0).getBoolean("tg_ok"))
        assertEquals(38, cached.getJSONObject("manual_pings").getInt("n-fi"))
    }

    @Test
    fun continuousSessionSurvivesProcessRestartAndAccumulatesLongUptime() {
        val dir = tempDir()
        val t0 = 1_700_000_000_000L
        val e0 = 10_000L

        val s1 = SessionStorage(dir)
        val started = s1.onTunnelConnected("n-fi", "Finland #1", t0, e0, 1_000L, 500L)
        assertEquals(t0, started)

        // Автосмена узла через 2 часа, трафик вырос на 50 МБ RX / 10 МБ TX
        val twoHours = 2L * 3_600_000L
        s1.onNodeSwitched("n-de", "Germany #2", "auto", t0 + twoHours, e0 + twoHours, 50_001_000L, 10_000_500L)

        // Процесс убит без явного ACTION_STOP (explicitStop = false) через 5 часов
        val fiveHours = 5L * 3_600_000L
        s1.onTunnelStopped(false, t0 + fiveHours, e0 + fiveHours, 120_001_000L, 25_000_500L)

        // Служба перезапущена ОС по START_STICKY без ребута телефона (elapsed вырос)
        val s2 = SessionStorage(dir)
        val resumed = s2.onTunnelConnected("n-de", "Germany #2", t0 + fiveHours + 5_000L, e0 + fiveHours + 5_000L, 120_001_000L, 25_000_500L)
        assertEquals(t0, resumed)

        // Пользователь зашёл через 700 часов непрерывной работы!
        val hours700 = 700L * 3_600_000L
        val view = s2.buildStatsView(true, t0 + hours700, e0 + hours700, 1_120_001_000L, 225_000_500L)
        assertTrue(view.getBoolean("is_connected"))
        assertEquals(t0, view.getLong("session_started_at_ms"))
        assertEquals(hours700, view.getLong("session_duration_ms"))
        assertEquals(hours700, view.getLong("total_connected_ms"))
        assertEquals(1_120_000_000L, view.getLong("session_rx_bytes"))
        assertEquals(225_000_000L, view.getLong("session_tx_bytes"))
        assertEquals(1, view.getInt("session_switches"))
        assertEquals(1, view.getInt("total_auto_switches"))
        assertEquals(1, view.getInt("total_sessions"))

        val recent = view.getJSONArray("recent_servers")
        assertEquals(2, recent.length())
        assertEquals("n-de", recent.getJSONObject(0).getString("node_id"))
        assertTrue(recent.getJSONObject(0).getBoolean("active"))
        assertEquals("n-fi", recent.getJSONObject(1).getString("node_id"))
        assertFalse(recent.getJSONObject(1).getBoolean("active"))
        assertEquals(twoHours, recent.getJSONObject(1).getLong("duration_ms"))

        // Явное отключение финализирует сессию в total_*
        s2.onTunnelStopped(true, t0 + hours700, e0 + hours700, 1_120_001_000L, 225_000_500L)
        val afterStop = s2.buildStatsView(false, t0 + hours700 + 60_000L, e0 + hours700 + 60_000L, 1_120_001_000L, 225_000_500L)
        assertFalse(afterStop.getBoolean("is_connected"))
        assertEquals(0L, afterStop.getLong("session_duration_ms"))
        assertEquals(hours700, afterStop.getLong("total_connected_ms"))
        assertEquals(hours700, afterStop.getLong("last_session_duration_ms"))
        assertEquals(1_120_000_000L, afterStop.getLong("total_rx_bytes"))
    }

    @Test
    fun rebootFinalizesPreviousSessionAtLastCheckpointWithoutInflatingOfflineTime() {
        val dir = tempDir()
        val t0 = 1_700_000_000_000L
        val e0 = 500_000L

        val s1 = SessionStorage(dir)
        s1.onTunnelConnected("n-fi", "Finland", t0, e0, 10_000L, 2_000L)
        s1.flushCheckpoint(true, t0 + 3_600_000L, e0 + 3_600_000L, 5_010_000L, 1_002_000L)

        // Телефон выключили на 10 часов и включили снова: elapsedRealtime сбросился в 15_000 мс (< e0 + 1ч).
        val s2 = SessionStorage(dir)
        val tAfterReboot = t0 + 11L * 3_600_000L
        val newStart = s2.onTunnelConnected("n-fi", "Finland", tAfterReboot, 15_000L, 200L, 100L)
        assertEquals(tAfterReboot, newStart)

        val view = s2.buildStatsView(true, tAfterReboot + 60_000L, 75_000L, 1_200L, 600L)
        // Старая сессия засчитана ровно за 1 час (до чекпоинта), новая — за 1 минуту, не за 11 часов!
        assertEquals(60_000L, view.getLong("session_duration_ms"))
        assertEquals(3_600_000L + 60_000L, view.getLong("total_connected_ms"))
        assertEquals(2, view.getInt("total_sessions"))
        // Трафик тоже корректно сложился: 5_000_000 от старой + 1_000 от новой
        assertEquals(5_001_000L, view.getLong("total_rx_bytes"))
    }

    @Test
    fun resetStatsClearsTotalsWhileKeepingActiveSessionClean() {
        val dir = tempDir()
        val t0 = 1_700_000_000_000L
        val s = SessionStorage(dir)
        s.onTunnelConnected("n-fi", "Finland", t0, 1_000L, 100L, 50L)
        s.onTunnelStopped(true, t0 + 3_600_000L, 3_601_000L, 10_000_100L, 2_000_050L)
        s.onTunnelConnected("n-de", "Germany", t0 + 4_000_000L, 4_001_000L, 10_000_100L, 2_000_050L)

        val resetView = s.resetStats(true, t0 + 5_000_000L, 5_001_000L, 15_000_100L, 3_000_050L)
        assertTrue(resetView.getBoolean("is_connected"))
        assertEquals(0L, resetView.getLong("total_connected_ms"))
        assertEquals(0L, resetView.getLong("total_rx_bytes"))
        assertEquals(1, resetView.getInt("total_sessions"))
        assertEquals(1, resetView.getJSONArray("recent_servers").length())
    }
}
