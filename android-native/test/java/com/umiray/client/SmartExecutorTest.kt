package com.umiray.client

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class SmartExecutorTest {
    private fun command(revision: String = "18446744073709551615", attempt: Int = 1): JSONObject =
        JSONObject().put("session_gen", 4).put("network_gen", 8).put("run_id", 12)
            .put("node_id", "candidate").put("node_revision", revision).put("attempt", attempt)
            .put("timeout_ms", 4200).put("target", JSONObject().put("kind", "ping"))

    @Test
    fun allUnsignedRevisionBoundariesSurviveAndroidJsonAndTimeout() {
        for (revision in listOf("9007199254740991", "9007199254740992", "9223372036854775807", "9223372036854775808", "18446744073709551615")) {
            val result = UmiraySmartEngine.failedObservation(JSONObject(command(revision).toString()), "ping_timeout")
            val roundTrip = JSONObject(result.toString())
            assertEquals(revision, roundTrip.getString("node_revision"))
            assertEquals(4, roundTrip.getInt("session_gen"))
            assertEquals(8, roundTrip.getInt("network_gen"))
            assertEquals(12, roundTrip.getInt("run_id"))
            assertEquals(1, roundTrip.getInt("attempt"))
            assertFalse(roundTrip.getBoolean("verified"))
        }
    }

    @Test(timeout = 5000)
    fun firstReadyPingStartsTransferAndRefillsSlotWhileFivePingsAreBlocked() {
        val queue = UmiraySmartEngine.ProbeQueue()
        val slow = CountDownLatch(5)
        val release = CountDownLatch(1)
        val transfer = CountDownLatch(1)
        try {
            for (i in 1..5) queue.submit(command(attempt = i)) {
                slow.countDown()
                release.await()
                command(attempt = i)
            }
            queue.submit(command(attempt = 6)) {
                check(slow.await(2, TimeUnit.SECONDS))
                command(attempt = 6)
            }
            assertEquals(6, queue.take().getInt("attempt"))
            val heavy = command(attempt = 7).put("target", JSONObject().put("kind", "transfer64-k"))
            queue.submit(heavy) { ping ->
                check(!ping)
                transfer.countDown()
                release.await()
                heavy
            }
            queue.submit(command(attempt = 8)) { ping ->
                check(ping && transfer.await(2, TimeUnit.SECONDS))
                command(attempt = 8)
            }
            assertTrue(runCatching { queue.submit(heavy) { heavy } }.isFailure)
            assertTrue(runCatching { queue.submit(command()) { command() } }.isFailure)
            assertEquals(8, queue.take().getInt("attempt"))
            release.countDown()
            assertEquals(setOf(1, 2, 3, 4, 5, 7), List(6) { queue.take().getInt("attempt") }.toSet())
            assertFalse(queue.isNotEmpty())
        } finally {
            release.countDown()
            queue.cancel()
        }
    }

    @Test(timeout = 5000)
    fun timeoutInterruptsOnlyItsOwnPingAndLateCompletionIsIgnored() {
        val queue = UmiraySmartEngine.ProbeQueue(pingTimeoutMs = 300)
        val interrupted = CountDownLatch(1)
        queue.submit(command()) {
            try { CountDownLatch(1).await() } finally { interrupted.countDown() }
            command()
        }
        assertEquals("ping_timeout", queue.take().getString("failure_reason"))
        assertTrue(interrupted.await(1, TimeUnit.SECONDS))
        queue.submit(command(attempt = 2)) { command(attempt = 2) }
        assertEquals(2, queue.take().getInt("attempt"))
        assertFalse(queue.isNotEmpty())
    }

    @Test(timeout = 5000)
    fun failedPingReturnsObservationAndTransferExceptionTriggersRecovery() {
        val queue = UmiraySmartEngine.ProbeQueue()
        queue.submit(command()) { error("ping") }
        assertEquals("ping_executor_failed", queue.take().getString("failure_reason"))
        queue.submit(command().put("target", JSONObject().put("kind", "transfer64-k"))) { error("transfer") }
        assertTrue(runCatching { queue.take() }.exceptionOrNull() is java.util.concurrent.ExecutionException)
    }

    @Test
    fun selectorLeaseRestoresPreviousDnsSelectionAfterSuccessfulProbe() {
        var selected = "dns-current"
        val result = verifiedSelectorProbe("candidate", { selected }, { selected = it; true }) {
            assertEquals("candidate", selected)
            65536
        }
        assertEquals("dns-current", selected)
        assertTrue(result.verified)
        assertEquals(65536, result.value)
    }

    @Test
    fun selectorCannotBeProbedWithoutKnownPreviousSelection() {
        var touched = false
        val result = verifiedSelectorProbe("candidate", { null }, { touched = true; true }) { touched = true }
        assertFalse(touched)
        assertFalse(result.verified)
    }

    @Test
    fun selectorSelectFailureDoesNotRunNetworkProbe() {
        var calls = 0
        val result = verifiedSelectorProbe("candidate", { "previous" }, { it == "previous" }) { calls++ }
        assertEquals(0, calls)
        assertFalse(result.verified)
    }

    @Test
    fun changedSelectorOrFailedRestoreRejectsResultAndKeepsByteAccounting() {
        for (failRestore in listOf(false, true)) {
            var selected = "previous"
            val result = verifiedSelectorProbe("candidate", { selected }, {
                if (it == "previous" && failRestore) false else { selected = it; true }
            }) {
                if (!failRestore) selected = "unexpected"
                65536
            }
            assertFalse(result.verified)
            assertEquals(65536, result.value)
        }
    }

    @Test
    fun thrownProbeStillRestoresPreviousSelection() {
        var selected = "previous"
        try {
            verifiedSelectorProbe("candidate", { selected }, { selected = it; true }) {
                throw IllegalStateException("network")
            }
            fail("exception must propagate")
        } catch (_: IllegalStateException) {
            assertEquals("previous", selected)
        }
    }
}
