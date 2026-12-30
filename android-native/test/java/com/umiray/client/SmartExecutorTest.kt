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
    fun probeEpochRejectsOverlapsAndChangesBetweenQuietSamples() {
        val engine = UmiraySmartEngine
        val before = engine.quietProbeEpoch()
        assertNotNull(before)
        engine.trackProbeTraffic {
            assertNull(engine.quietProbeEpoch())
            runCatching {
                engine.trackProbeTraffic {
                    assertNull(engine.quietProbeEpoch())
                    error("probe cancelled")
                }
            }.onSuccess { fail("expected cancellation") }
            assertNull(engine.quietProbeEpoch())
        }
        assertEquals(before!! + 4, engine.quietProbeEpoch())
    }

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
        val timeout = queue.take()
        assertEquals("budget_exceeded", timeout.getString("failure_reason"))
        assertEquals("select_outbound", timeout.getString("failure_stage"))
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

    @Test(timeout = 5000)
    fun bothPairOrdersKeepOneSelectorLeaseAndReturnSeparateResults() {
        val executor = java.util.concurrent.Executors.newSingleThreadExecutor()
        try {
            for (parallel in listOf(false, true)) {
                val started = CountDownLatch(2)
                val firstDone = CountDownLatch(1)
                var selected = "dns"
                val start = System.nanoTime()
                val result = verifiedSelectorProbe("candidate", { selected }, { _, it -> selected = it; true }) {
                    executeSmartPair(parallel, executor, {
                        assertEquals("candidate", selected)
                        started.countDown()
                        if (parallel) assertTrue(started.await(1, TimeUnit.SECONDS))
                        Thread.sleep(150)
                        firstDone.countDown()
                        65536
                    }, {
                        assertEquals("candidate", selected)
                        if (!parallel) assertEquals(0L, firstDone.count)
                        started.countDown()
                        if (parallel) assertTrue(started.await(1, TimeUnit.SECONDS))
                        Thread.sleep(250)
                        16384
                    })
                }
                println("smart_pair parallel=$parallel elapsed_ms=${TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)}")
                assertTrue(result.verified)
                assertEquals(65536 to 16384, result.value)
                assertEquals("dns", selected)
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test(timeout = 5000)
    fun dnsCannotAcquireSelectorBeforeCancelledPairRestoresIt() {
        val executor = java.util.concurrent.Executors.newFixedThreadPool(2)
        val pairStarted = CountDownLatch(2)
        val networkChanged = CountDownLatch(1)
        val dnsWaiting = CountDownLatch(1)
        val dnsRead = CountDownLatch(1)
        var selected = "dns"
        try {
            val dns = executor.submit {
                assertTrue(pairStarted.await(1, TimeUnit.SECONDS))
                dnsWaiting.countDown()
                UmiraySmartEngine.withProbeLock {
                    assertEquals("dns", selected)
                    dnsRead.countDown()
                }
            }
            val result = UmiraySmartEngine.withProbeLock {
                verifiedSelectorProbe("candidate", { selected }, { _, it -> selected = it; true }) {
                    executeSmartPair(true, executor, {
                        pairStarted.countDown()
                        assertTrue(dnsWaiting.await(1, TimeUnit.SECONDS))
                        assertEquals(1L, dnsRead.count)
                        networkChanged.countDown()
                        8192
                    }, {
                        pairStarted.countDown()
                        assertTrue(networkChanged.await(1, TimeUnit.SECONDS))
                        16384
                    })
                }
            }
            dns.get(1, TimeUnit.SECONDS)
            assertEquals(8192 to 16384, result.value)
            assertEquals(0L, dnsRead.count)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test(timeout = 5000)
    fun surveyDeadlineCancelsTransferAndReleasesSelectorForDnsWithBytes() {
        val queue = UmiraySmartEngine.ProbeQueue()
        val token = DnsCancelToken()
        val started = CountDownLatch(1)
        val stopped = CountDownLatch(1)
        val accounted = CountDownLatch(1)
        val dns = java.util.concurrent.Executors.newSingleThreadExecutor()
        var selected = "dns"
        val unregister = token.register { stopped.countDown() }
        try {
            val transfer = command().put("target", JSONObject().put("kind", "transfer64-k"))
            queue.submit(transfer, token) {
                val result = UmiraySmartEngine.withProbeLock {
                    verifiedSelectorProbe("candidate", { selected }, { _, it -> selected = it; true }) {
                        started.countDown()
                        check(stopped.await(2, TimeUnit.SECONDS))
                        8192
                    }
                }
                check(result.verified)
                JSONObject().put("bytes_read", result.value)
            }
            assertTrue(started.await(1, TimeUnit.SECONDS))
            val dnsSelection = dns.submit<String> { UmiraySmartEngine.withProbeLock { selected } }
            assertNull(queue.takeUntil(System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(20)))
            assertFalse(dnsSelection.isDone)
            queue.cancel {
                assertEquals(8192, it.getInt("bytes_read"))
                accounted.countDown()
            }
            assertFalse(queue.isNotEmpty())
            assertEquals("dns", dnsSelection.get(1, TimeUnit.SECONDS))
            assertTrue(accounted.await(1, TimeUnit.SECONDS))
        } finally {
            token.cancel()
            unregister()
            dns.shutdownNow()
        }
    }

    @Test(timeout = 5000)
    fun cancellingQueueStillAccountsForLatePairExactlyOnce() {
        val queue = UmiraySmartEngine.ProbeQueue()
        val result = java.util.concurrent.CompletableFuture<JSONObject>()
        val accounted = CountDownLatch(1)
        val count = java.util.concurrent.atomic.AtomicInteger()
        queue.submitPair(JSONObject()) { result }
        queue.cancel { late ->
            assertEquals(8192, late.getInt("bytes"))
            count.incrementAndGet()
            accounted.countDown()
        }
        queue.cancel { count.incrementAndGet() }
        assertFalse(queue.isNotEmpty())
        result.complete(JSONObject().put("bytes", 8192))
        assertTrue(accounted.await(1, TimeUnit.SECONDS))
        assertEquals(1, count.get())
    }

    @Test(timeout = 5000)
    fun overduePeerIsStoppedBeforeRestoringSelector() {
        val executor = java.util.concurrent.Executors.newSingleThreadExecutor()
        val started = CountDownLatch(1)
        val stopped = CountDownLatch(1)
        var selected = "dns"
        try {
            val result = verifiedSelectorProbe("candidate", { selected }, { _, it ->
                if (it == "dns") assertEquals(0L, stopped.count)
                selected = it
                true
            }) {
                executeSmartPair(true, executor, {
                    assertTrue(started.await(1, TimeUnit.SECONDS))
                    8192
                }, {
                    started.countDown()
                    assertTrue(stopped.await(1, TimeUnit.SECONDS))
                    16384
                }, deadlineNs = System.nanoTime(), stopPeer = {
                    stopped.countDown()
                    0
                })
            }
            assertEquals(8192 to 0, result.value)
            assertEquals("dns", selected)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun selectorLeaseRestoresPreviousDnsSelectionAfterSuccessfulProbe() {
        var selected = "dns-current"
        val result = verifiedSelectorProbe("candidate", { selected }, { _, it -> selected = it; true }) {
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
        val result = verifiedSelectorProbe("candidate", { null }, { _, _ -> touched = true; true }) { touched = true }
        assertFalse(touched)
        assertFalse(result.verified)
    }

    @Test
    fun selectorSelectFailureDoesNotRunNetworkProbe() {
        var calls = 0
        val result = verifiedSelectorProbe("candidate", { "previous" }, { _, it -> it == "previous" }) { calls++ }
        assertEquals(0, calls)
        assertFalse(result.verified)
    }

    @Test
    fun changedSelectorOrFailedRestoreRejectsResultAndKeepsByteAccounting() {
        for (failRestore in listOf(false, true)) {
            var selected = "previous"
            val result = verifiedSelectorProbe("candidate", { selected }, { _, it ->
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
            verifiedSelectorProbe("candidate", { selected }, { _, it -> selected = it; true }) {
                throw IllegalStateException("network")
            }
            fail("exception must propagate")
        } catch (_: IllegalStateException) {
            assertEquals("previous", selected)
        }
    }
}
