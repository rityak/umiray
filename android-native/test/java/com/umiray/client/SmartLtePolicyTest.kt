package com.umiray.client

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.FileNotFoundException

class SmartLtePolicyTest {
    @Test
    fun lteFilterSurvivesSavingOtherSettings() {
        val filter = JSONObject()
            .put("policy", "cellular_only")
            .put("keywords", JSONArray(listOf("lte", "белые списки")))
            .put("match_source_name", true)
        val before = SmartSettings.fromJson(JSONObject().put("lte_filter", filter))
        val after = SmartSettings.fromJson(before.copy(autoCheckEnabled = false).toJson())
        assertFalse(after.autoCheckEnabled)
        assertEquals(before.lteFilter, after.lteFilter)
        assertEquals("off", SmartSettings.fromJson(JSONObject()).lteFilter.policy)
        assertTrue(SmartLteFilter.fromJson(filter.put("keywords", JSONArray())).keywords.isEmpty())
    }

    @Test
    fun lteProbesWaitUntilTheTunnelMatchesTheSelectedPhysicalNetwork() {
        val wifi = "wifi:wlan0:17"
        val cellular = "cell:rmnet0:31"
        val requests = mutableListOf<String>()
        fun probeAllowed(tunnel: TunnelProbeBinding, generation: Long, key: String, kind: String): Boolean =
            tunnel.matches(generation, key, kind) && smartNodeAllowed("lte", kind, false) { _, raw ->
                val network = JSONObject(raw).getString("network_kind")
                requests += network
                JSONObject().put("ok", true).put("data", network == "cellular").toString()
            }

        val wifiTunnel = TunnelProbeBinding(41, wifi, "wifi")
        assertFalse(probeAllowed(wifiTunnel, 41, cellular, "cellular"))
        assertTrue(requests.isEmpty())

        val cellularTunnel = TunnelProbeBinding(42, cellular, "cellular")
        assertFalse(probeAllowed(cellularTunnel, 41, cellular, "cellular"))
        assertTrue(probeAllowed(cellularTunnel, 42, cellular, "cellular"))
        assertFalse(probeAllowed(cellularTunnel, 42, wifi, "wifi"))
        assertFalse(cellularTunnel.matches(42, null, null))
        assertFalse(cellularTunnel.matches(42, cellular, "wifi"))
        assertEquals(listOf("cellular"), requests)
    }

    @Test
    fun queuedPingsRejectBindingsAcrossWifiCellularWifi() {
        val wifi = TunnelProbeBinding(41, "wifi:wlan0:17", "wifi")
        val cellular = TunnelProbeBinding(42, "cell:rmnet0:31", "cellular")
        val wifiAgain = wifi.copy(generation = 43)
        var physical = wifi
        var active = wifi
        val requests = mutableListOf<String>()
        fun ping(original: TunnelProbeBinding) = verifiedSelectorProbe(
            "candidate", { "candidate" }, { _, _ -> false },
            canRequest = {
                active == original && active.matches(active.generation, physical.networkKey, physical.networkKind)
            },
        ) { requests += active.networkKind }

        assertTrue(ping(wifi).verified)
        physical = cellular
        assertFalse(ping(wifi).verified) // Пакет дождался селектора после смены физической сети.
        active = cellular
        assertFalse(ping(wifi).verified)
        assertTrue(ping(cellular).verified)
        physical = wifiAgain
        assertFalse(ping(cellular).verified)
        active = wifiAgain
        assertFalse(ping(wifi).verified) // Совпали ключ и тип сети, но поколение уже другое.
        assertFalse(ping(cellular).verified)
        assertTrue(ping(wifiAgain).verified)
        assertEquals(listOf("wifi", "cellular", "wifi"), requests)
    }

    @Test
    fun pingChecksLatestNodePolicyAfterSelectingOutboundForEachRequest() {
        val binding = TunnelProbeBinding(42, "cell:rmnet0:31", "cellular")
        var selected = "dns"
        var allowed = true
        val requests = mutableListOf<String>()
        val policyChecks = mutableListOf<JSONObject>()
        fun ping(phase: String, onSelect: () -> Unit = {}) = verifiedSelectorProbe(
            "node_reserve",
            read = { selected },
            select = { _, target ->
                selected = target
                if (target == "node_reserve") onSelect()
                true
            },
            canRequest = {
                assertEquals("node_reserve", selected)
                smartNodeAllowed("reserve", binding.networkKind, false) { _, raw ->
                    policyChecks += JSONObject(raw)
                    JSONObject().put("ok", true).put("data", allowed).toString()
                }
            },
        ) { requests += phase }

        assertFalse(ping("queued cold") { allowed = false }.verified)
        allowed = true
        assertTrue(ping("cold").verified)
        allowed = false
        assertFalse(ping("warm").verified)
        assertEquals("dns", selected)
        assertEquals(listOf("cold"), requests)
        assertEquals(3, policyChecks.size)
        assertTrue(policyChecks.all {
            it.getString("target_node_id") == "reserve" && it.getString("network_kind") == "cellular" &&
                !it.getBoolean("manual_mode")
        })
    }

    @Test
    fun strictSettingsReadFailsWhenNativeAndBackupAreUnavailable() {
        val missing = FileNotFoundException("smart_settings.json")
        val failure = assertThrows(IllegalStateException::class.java) {
            readSmartSettingsStrict({ """{"ok":false}""" }, { throw missing })
        }
        assertTrue(failure.cause is IllegalStateException)
        assertEquals(missing, failure.suppressed.single())
        assertThrows(IllegalStateException::class.java) {
            readSmartSettingsStrict({ """{"ok":true,"data":null}""" }, { "malformed backup" })
        }
    }

    @Test
    fun strictSettingsReadPreservesLtePolicyFromNativeOrBackup() {
        val backup = """{"lte_filter":{"policy":"cellular_only"}}"""
        val native = """{"ok":true,"data":{"lte_filter":{"policy":"always_exclude"}}}"""
        val settings = readSmartSettingsStrict({ native }, { throw AssertionError("Unexpected backup read") })
        assertEquals("always_exclude", settings.lteFilter.policy)
        assertEquals(
            "cellular_only",
            readSmartSettingsStrict({ """{"ok":false}""" }, { backup }).lteFilter.policy,
        )
    }

    @Test
    fun successfulUiAndBackgroundUpdatesRecheckTheActiveRoute() {
        var routeAllowed = true
        var policyReloads = 0
        var tunnelReloads = 0
        fun allowed(id: String, kind: String, manual: Boolean?) =
            smartNodeAllowed(id, kind, manual) { _, raw ->
                assertEquals("active", JSONObject(raw).getString("target_node_id"))
                JSONObject().put("ok", true).put("data", routeAllowed).toString()
            }
        val reloadSmartPolicy = {
            policyReloads++
            if (!canUseTunnelPlan(false, "active", "wifi", false, ::allowed)) tunnelReloads++
        }
        val single = """{"ok":true,"data":{"not_modified":false}}"""
        handleSubscriptionUpdateResult("refresh_subscription", single, reloadSmartPolicy)
        assertEquals(1, policyReloads)
        assertEquals(0, tunnelReloads)

        routeAllowed = false // Провайдер переименовал узел или его dialer.
        handleSubscriptionUpdateResult("refresh_subscription", single, reloadSmartPolicy)
        handleSubscriptionUpdateResult("refresh_all_subscriptions",
            """{"ok":true,"data":{"refreshed":1,"failed":["offline"]}}""", reloadSmartPolicy)
        handleSubscriptionUpdateResult("refresh_all_subscriptions",
            """{"ok":true,"data":{"refreshed":0,"not_modified":1}}""", reloadSmartPolicy)
        handleSubscriptionUpdateResult("refresh_all_subscriptions",
            """{"ok":true,"data":{"refreshed":0,"failed":["offline"]}}""", reloadSmartPolicy)
        handleSubscriptionUpdateResult("refresh_subscription", """{"ok":false}""", reloadSmartPolicy)
        handleSubscriptionUpdateResult("initial_snapshot", """{"ok":true}""", reloadSmartPolicy)
        assertEquals(4, policyReloads)
        assertEquals(3, tunnelReloads)
    }

    @Test
    fun smartPoolCacheFiltersStandaloneManualPingsAsWellAsRows() {
        val cache = JSONObject("""{
            "nodes":[{"node_id":"regular"},{"node_id":"lte"}],
            "active_node_id":"lte",
            "manual_pings":{"regular":23,"lte":31,"manual_lte":55,"manual_regular":42}
        }""")
        filterSmartPoolCache(cache) { ids ->
            assertEquals(listOf("lte", "manual_lte", "manual_regular", "regular"), ids.sorted())
            ids.filter { !it.endsWith("lte") }
        }
        assertEquals(listOf("regular"), cache.getJSONArray("nodes").objects().map { it.getString("node_id") })
        assertEquals("", cache.getString("active_node_id"))
        val pings = cache.getJSONObject("manual_pings")
        assertEquals(setOf("regular", "manual_regular"), pings.keySet())
        assertEquals(23, pings.getInt("regular"))
        assertEquals(42, pings.getInt("manual_regular"))
    }

    @Test
    fun replacedAndCancelledRetryCannotSendRetryDue() {
        data class Task(val delay: Long, val action: () -> Unit, var cancelled: Boolean = false)
        val tasks = mutableListOf<Task>()
        val timer = SmartRetryTimer { delay, action ->
            val task = Task(delay, action)
            tasks += task
            val cancel: () -> Unit = { task.cancelled = true }
            cancel
        }
        val events = mutableListOf<JSONObject>()
        fun schedule(id: Long, delay: Long) {
            timer.schedule(JSONObject().put("type", "schedule_retry")
                .put("retry_id", id).put("delay_ms", delay).put("reason", "backoff"), events::add)
        }

        schedule(11, 2_000)
        schedule(12, 4_000)
        assertTrue(tasks[0].cancelled)
        assertEquals(4_000L, tasks[1].delay)
        tasks[0].action()
        tasks[1].action()
        assertEquals(1, events.size)
        assertEquals("retry_due", events.single().getString("type"))
        assertEquals(12L, events.single().getLong("retry_id"))

        schedule(13, 2_000)
        timer.cancel()
        assertTrue(tasks[2].cancelled)
        tasks[2].action()
        assertEquals(1, events.size)
    }

    @Test
    fun reuseAndRollbackMustCheckPolicyOnTheCurrentTransport() {
        val requests = mutableListOf<JSONObject>()
        var manualMode = false
        fun allowed(id: String, kind: String, manual: Boolean?) =
            smartNodeAllowed(id, kind, manual) { op, raw ->
                assertEquals("internal_smart_check_node_allowed", op)
                val args = JSONObject(raw)
                requests += args
                val permitted = args.optBoolean("manual_mode", manualMode) ||
                    args.getString("target_node_id") == "regular" ||
                    args.getString("network_kind") == "cellular"
                JSONObject().put("ok", true).put("data", permitted).toString()
            }

        assertTrue(canUseTunnelPlan(false, "lte", "cellular", false, ::allowed))
        assertFalse(canUseTunnelPlan(false, "lte", "wifi", false, ::allowed))
        assertFalse(canUseTunnelPlan(true, "lte", "wifi", false, ::allowed))
        assertTrue(canUseTunnelPlan(true, "regular", "wifi", false, ::allowed))
        assertTrue(canUseTunnelPlan(false, "regular", "wifi", true, ::allowed))
        manualMode = true
        assertTrue(canUseTunnelPlan(false, "lte", "wifi", false, ::allowed))
        assertTrue(canUseTunnelPlan(true, "lte", "wifi", false, ::allowed))
        assertFalse(canUseTunnelPlan(false, "lte", "wifi", true, ::allowed))
        assertFalse(canUseTunnelPlan(true, "lte", "wifi", true, ::allowed))
        assertFalse(requests.last().getBoolean("manual_mode"))
        assertFalse(smartNodeAllowed("lte", "wifi", false) { _, _ -> error("FFI unavailable") })
    }
}
