package com.umiray.client

import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean

/** Разовая диагностика. Не публикует наблюдения в историю подбора. */
internal class SmartComparison {
    private val busy = AtomicBoolean()

    fun run(
        service: String, active: String, reserve: String,
        state: () -> JSONObject, enabled: () -> Boolean,
        probe: (String) -> JSONObject,
    ): JSONObject {
        check(busy.compareAndSet(false, true))
        try {
            require(active.isNotBlank() && reserve.isNotBlank() && active != reserve)
            val initial = state()
            fun validate(s: JSONObject) {
                check(enabled() && s.getBoolean("connected") && s.getString("phase") == "idle")
                check(s.getString("active_node_id") == active)
                for (key in listOf("session_generation", "network_generation", "run_id")) {
                    check(s.getLong(key) == initial.getLong(key))
                }
                val rows = s.getJSONArray("ranked_nodes")
                check((0 until rows.length()).any {
                    val row = rows.getJSONObject(it)
                    row.optString("node_id") == reserve && row.optBoolean("admitted") &&
                        row.optBoolean("finalist", true) && row.optString("last_outcome") in listOf("ready", "slow")
                })
            }
            fun measure(id: String): JSONObject {
                val obs = probe(id)
                val reason = obs.optString("failure_reason")
                check(!reason.startsWith("probe_selection_") && reason !in listOf("cancelled", "unknown_service"))
                validate(state())
                return JSONObject().put("ok", obs.getBoolean("verified")).put("ms", obs.getLong("elapsed_ms"))
            }
            validate(initial)
            return JSONObject().put("service", service).put("active", measure(active)).put("reserve", measure(reserve))
        } finally {
            busy.set(false)
        }
    }
}
