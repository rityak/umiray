package com.umiray.client

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class SmartComparisonTest {
    private val comparison = SmartComparison()
    private val snapshot = JSONObject("""{
        "connected":true,"phase":"idle","session_generation":2,"network_generation":4,"run_id":6,
        "active_node_id":"A","ranked_nodes":[{"node_id":"B","admitted":true,"finalist":true,"last_outcome":"ready"}]
    }""")
    private fun sample(ok: Boolean) = JSONObject().put("verified", ok).put("elapsed_ms", 123)
    private fun runPair(probe: (String) -> JSONObject) =
        comparison.run("telegram", "A", "B", { JSONObject(snapshot.toString()) }, { true }, probe)

    @Test fun allFourResultsRestoreProbeAndLeaveWorkingRouteAlone() {
        for (a in listOf(false, true)) for (b in listOf(false, true)) {
            var selector = "initial"
            val calls = mutableListOf<String>()
            val result = runPair { id ->
                assertEquals("initial", selector)
                val attempt = verifiedSelectorProbe(id, { selector }, { _, it -> selector = it; true }) {
                    calls.add(selector)
                    sample(if (selector == "A") a else b)
                }
                assertTrue(attempt.verified)
                checkNotNull(attempt.value)
            }
            assertEquals(listOf("A", "B"), calls)
            assertEquals("initial", selector)
            assertEquals("A", snapshot.getString("active_node_id"))
            assertEquals(a, result.getJSONObject("active").getBoolean("ok"))
            assertEquals(b, result.getJSONObject("reserve").getBoolean("ok"))
        }
    }

    @Test fun discardStaleResultsAtEitherBoundary() {
        for (id in listOf("A", "B")) for ((key, value) in mapOf(
            "active_node_id" to "C", "network_generation" to 5, "session_generation" to 3,
            "run_id" to 7, "connected" to false, "phase" to "switching"
        )) {
            val previous = snapshot.get(key)
            var last = ""
            assertThrows(IllegalStateException::class.java) {
                runPair {
                    last = it
                    if (it == id) snapshot.put(key, value)
                    sample(true)
                }
            }
            assertEquals(id, last)
            snapshot.put(key, previous)
        }
    }

    @Test fun disabledOrUnconfirmedMakesNoRequests() {
        assertThrows(IllegalStateException::class.java) {
            comparison.run("telegram", "A", "B", { snapshot }, { false }) { throw AssertionError() }
        }
        snapshot.getJSONArray("ranked_nodes").getJSONObject(0).put("finalist", false)
        assertThrows(IllegalStateException::class.java) { runPair { throw AssertionError() } }
    }

    @Test fun selectorFailureAbortsAndReleasesGuard() {
        assertThrows(IllegalStateException::class.java) {
            runPair {
                assertEquals("A", it)
                sample(false).put("failure_reason", "probe_selection_not_verified_or_restored")
            }
        }
        runPair {
            assertThrows(IllegalStateException::class.java) { runPair { throw AssertionError() } }
            sample(true)
        }
    }
}
