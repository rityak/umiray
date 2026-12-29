package com.umiray.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class VpnStopGenerationTest {
    private class Session {
        val lifecycle = VpnSessionLifecycle().apply {
            tunnelGeneration.begin(17L)
            onStatsConnected()
            onConnected()
        }
        val closedTunnels = mutableListOf<Long>()
        val statsStops = mutableListOf<Boolean>()
        val observers = mutableSetOf("network", "packages")

        fun stop(
            generation: Long = lifecycle.tunnelGeneration.current(),
            explicit: Boolean = false,
            keepForeground: Boolean = false,
            permissionRevoked: Boolean = false,
        ) {
            lifecycle.stop(
                generation,
                explicitStop = explicit,
                keepForeground = keepForeground,
                permissionRevoked = permissionRevoked,
                closeTunnel = { closedTunnels.add(generation) },
                stopStats = { statsStops.add(it) },
                unregisterObservers = { observers.clear() },
            )
        }
    }

    @Test
    fun revokeThenDestroyFinalizesOnceAndRemovesObservers() {
        val session = Session()
        session.stop(explicit = true)
        assertTrue(session.observers.isEmpty())
        session.stop(generation = 17L, explicit = true, permissionRevoked = true)
        assertEquals(listOf(17L), session.closedTunnels)
        assertEquals(listOf(true), session.statsStops)
    }

    @Test
    fun destroyThenRevokeFinalizesOnceWhenAndroidAlreadyRevokedPermission() {
        val session = Session()
        session.stop(permissionRevoked = true)
        assertTrue(session.observers.isEmpty())
        session.stop(explicit = true)
        assertEquals(listOf(17L), session.closedTunnels)
        assertEquals(listOf(true), session.statsStops)
    }

    @Test
    fun lateRevokeFinalizesAfterDestroyCheckpointedWithoutRevokedPermission() {
        val session = Session()
        session.stop()
        assertTrue(session.observers.isEmpty())
        assertEquals(listOf(false), session.statsStops)
        session.stop(explicit = true)
        assertEquals(listOf(17L), session.closedTunnels)
        assertEquals(listOf(false, true), session.statsStops)
    }

    @Test
    fun confirmedSessionKeepsRetryingWithoutPhysicalNetwork() {
        val session = Session()
        session.lifecycle.beginRecovery()
        session.stop(keepForeground = true)
        for (generation in 18L..20L) {
            assertTrue(session.lifecycle.shouldRetryConfirmedSession("Ожидание физической сети"))
            session.lifecycle.tunnelGeneration.begin(generation)
            session.stop(keepForeground = true)
        }
        assertEquals(setOf("network", "packages"), session.observers)
        assertEquals(listOf(false), session.statsStops)
        assertFalse(session.lifecycle.shouldRetryConfirmedSession("Нет системного разрешения Android VPN"))
        session.lifecycle.onConnected()
        assertFalse(session.lifecycle.recoveringConfirmedSession)
    }

    @Test
    fun explicitStopWhileRecoveringFinalizesStatsAfterTunnelWasReleased() {
        val session = Session()
        session.lifecycle.beginRecovery()
        session.stop(keepForeground = true)
        assertEquals(0L, session.lifecycle.tunnelGeneration.current())
        session.stop(explicit = true)
        session.stop(permissionRevoked = true)
        assertEquals(listOf(17L), session.closedTunnels)
        assertEquals(listOf(false, true), session.statsStops)
        assertTrue(session.observers.isEmpty())
        assertFalse(session.lifecycle.recoveringConfirmedSession)
    }

    @Test
    fun cancellationBeforeRequestRegistrationPreventsStartDispatch() {
        val requests = VpnCommandRequests()
        val awaitingPermission = requests.beginConnectAttempt()
        val awaitingInitialization = requests.beginConnectAttempt()
        assertTrue(requests.isConnectAttemptCurrent(awaitingInitialization))
        var sentStop = false
        requests.cancelPendingConnections { sentStop = true }
        assertTrue(sentStop)

        for (attempt in listOf(awaitingPermission, awaitingInitialization)) {
            assertFalse(requests.isConnectAttemptCurrent(attempt))
            val failure = runCatching {
                requests.requestAndAwait(UmirayVpnService.ACTION_START, 100L, attempt) {
                    fail("отменённая попытка отправила ACTION_START")
                }
            }.exceptionOrNull()
            assertEquals("Подключение VPN отменено", failure?.message)
        }

        val freshAttempt = requests.beginConnectAttempt()
        assertTrue(requests.isConnectAttemptCurrent(freshAttempt))
        requests.requestAndAwait(UmirayVpnService.ACTION_START, 100L, freshAttempt) { id ->
            checkNotNull(requests[id]).complete()
        }
    }

    @Test
    fun oldCleanupDoesNotClaimNewGeneration() {
        val stopped = VpnStopGeneration().apply { begin(17) }
        val revoke = stopped.current()
        assertTrue(stopped.claim(revoke))
        stopped.begin(19)

        assertFalse(stopped.claim(revoke))
        assertEquals(19L, stopped.current())
        assertTrue(stopped.claim(19))
    }

    @Test
    fun cancellationReleasesWaitingConnectAndCannotBeOverwrittenByCompletion() {
        val request = VpnCommandRequest("start")
        val waiter = java.util.concurrent.FutureTask {
            try {
                request.await(300_000L)
                fail("cancelled request returned as a successful connection")
            } catch (e: IllegalStateException) {
                assertEquals("Подключение VPN отменено", e.message)
            }
        }
        val thread = Thread(waiter).apply { isDaemon = true }
        thread.start()
        request.cancel()
        request.complete()
        waiter.get(1L, java.util.concurrent.TimeUnit.SECONDS)
    }

    @Test
    fun foregroundFailureIsReturnedToWaitingCommand() {
        val requests = VpnCommandRequests()
        val failure = runCatching {
            requests.requestAndAwait(UmirayVpnService.ACTION_START, 100L, requests.beginConnectAttempt()) { id ->
                val request = checkNotNull(requests[id])
                request.fail("Android не разрешил запустить службу VPN")
                request.complete()
            }
        }.exceptionOrNull()
        assertEquals("Android не разрешил запустить службу VPN", failure?.message)
    }
}
