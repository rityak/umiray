package com.umiray.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnNetworkLossRaceTest {
    private val wifi = 101L
    private val cellular = 102L
    private val newWifi = 103L
    private val losses = PhysicalNetworkLosses()

    private fun candidates(active: Long?, vararg all: Long): List<Long> =
        physicalNetworkCandidates(active, all.asIterable(), losses.snapshot()) { it }

    @Test
    fun lostWifiIsExcludedFromBothActiveNetworkAndAllNetworks() {
        losses.onLost(wifi)

        assertNull(candidates(wifi, wifi).firstOrNull())
        assertEquals(listOf(cellular), candidates(wifi, wifi, cellular))
    }

    @Test
    fun successiveLossesExcludeBothTransportsStillListedByAndroid() {
        losses.onLost(cellular)
        assertEquals(listOf(wifi), candidates(cellular, cellular, wifi))

        losses.onLost(wifi)
        assertNull(candidates(wifi, cellular, wifi).firstOrNull())
    }

    @Test
    fun newlyAvailableNetworkCanReplaceTheLostNetwork() {
        losses.onLost(wifi)
        losses.onAvailable(newWifi)
        assertEquals(listOf(newWifi), candidates(wifi, wifi, newWifi))

        losses.onLost(wifi)
        assertEquals(listOf(newWifi), candidates(newWifi, wifi, newWifi))
    }

    @Test
    fun availabilityWithTheSameHandleClearsOnlyThatExclusion() {
        losses.onLost(wifi)
        losses.onLost(cellular)
        losses.onAvailable(wifi)
        losses.onAvailable(wifi)

        assertEquals(listOf(wifi), candidates(cellular, cellular, wifi))
    }

    @Test
    fun resettingObserversClearsLossesAndPreservesCandidateOrder() {
        losses.onLost(wifi)
        losses.onLost(cellular)
        assertNull(candidates(wifi, cellular, wifi).firstOrNull())

        losses.clear()

        assertEquals(listOf(wifi, cellular), candidates(wifi, cellular, wifi))
    }

    @Test
    fun successiveSystemSnapshotsKeepOnlyLossesStillKnownToAndroid() {
        for (handle in 1L..500L) {
            losses.onLost(handle)
            assertEquals(emptyList<Long>(), losses.candidates({ null to listOf(handle) }) { it })
            assertEquals(setOf(handle), losses.snapshot())
        }

        losses.candidates<Long>({ null to emptyList() }) { it }
        assertTrue(losses.snapshot().isEmpty())
    }

    @Test
    fun pruneKeepsNewAndRepeatedLossesThatArrivedDuringTheSystemRead() {
        losses.onLost(wifi)
        losses.onLost(cellular)

        losses.candidates<Long>({
            losses.onLost(wifi)
            losses.onLost(newWifi)
            null to emptyList()
        }) { it }

        assertEquals(setOf(wifi, newWifi), losses.snapshot())
    }

    @Test
    fun activeNetworkAloneKeepsItsExclusion() {
        losses.onLost(wifi)

        assertEquals(emptyList<Long>(), losses.candidates({ wifi to emptyList() }) { it })
        assertEquals(setOf(wifi), losses.snapshot())
    }

    @Test
    fun failedSystemReadDoesNotPruneExclusions() {
        losses.onLost(wifi)

        assertThrows(IllegalStateException::class.java) {
            losses.candidates<Long>({ throw IllegalStateException("allNetworks unavailable") }) { it }
        }
        assertEquals(setOf(wifi), losses.snapshot())
    }

    private class PublishedTunnel(private val tunnelNetwork: Long) {
        val lifecycle = VpnSessionLifecycle().apply {
            onStatsConnected()
            beginRecovery()
        }
        var physicalNetwork: Long? = tunnelNetwork
        var currentCallback = Any()
        var stopRequested = false
        var reads = 0
        var replacement: Long? = null
        private val checks = ArrayDeque<() -> Unit>()

        fun enqueueCheck(callback: Any) {
            checks.addLast {
                recheckPublishedPhysicalNetwork(
                    isCurrent = { currentCallback === callback && !stopRequested },
                    findPhysicalNetwork = {
                        reads++
                        physicalNetwork
                    },
                    isTunnelNetwork = { it == tunnelNetwork },
                    onNetworkLost = lifecycle::beginRecovery,
                    onNetworkChanged = { replacement = it },
                )
            }
        }

        fun runCheck() = checks.removeFirst().invoke()
    }

    @Test
    fun forcedCheckAfterPublicationRecoversWhenNetworkWasLostDuringPublication() {
        val tunnel = PublishedTunnel(wifi)
        assertEquals(wifi, tunnel.physicalNetwork)
        tunnel.physicalNetwork = null

        tunnel.lifecycle.onConnected { tunnel.enqueueCheck(tunnel.currentCallback) }
        assertFalse(tunnel.lifecycle.recoveringConfirmedSession)
        tunnel.runCheck()

        assertTrue(tunnel.lifecycle.recoveringConfirmedSession)
        assertNull(tunnel.replacement)
    }

    @Test
    fun forcedCheckAfterPublicationDetectsReplacementTransport() {
        val tunnel = PublishedTunnel(wifi)
        tunnel.physicalNetwork = cellular

        tunnel.lifecycle.onConnected { tunnel.enqueueCheck(tunnel.currentCallback) }
        tunnel.runCheck()

        assertEquals(cellular, tunnel.replacement)
        assertFalse(tunnel.lifecycle.recoveringConfirmedSession)
    }

    @Test
    fun queuedCheckIgnoresCallbackReplacedByReregistration() {
        val tunnel = PublishedTunnel(wifi)
        tunnel.lifecycle.onConnected { tunnel.enqueueCheck(tunnel.currentCallback) }
        tunnel.currentCallback = Any()
        tunnel.physicalNetwork = null

        tunnel.runCheck()

        assertEquals(0, tunnel.reads)
        assertFalse(tunnel.lifecycle.recoveringConfirmedSession)
    }

    @Test
    fun stopAfterLossPreventsRecoveryFromQueuedRecheck() {
        val tunnel = PublishedTunnel(wifi)
        tunnel.lifecycle.onConnected()
        tunnel.physicalNetwork = null
        tunnel.enqueueCheck(tunnel.currentCallback)
        tunnel.stopRequested = true

        tunnel.runCheck()

        assertEquals(0, tunnel.reads)
        assertFalse(tunnel.lifecycle.recoveringConfirmedSession)
    }

    @Test
    fun overlappingReadCannotPruneLossNeededByEarlierStaleRead() {
        // Read A starts before onLost(wifi) and captures stale snapshot containing wifi.
        // While A is suspended, onLost(wifi) arrives and Read B sees empty snapshot.
        // Read B must NOT prune wifi while Read A is still active, so A still filters wifi out.
        var readBResult: List<Long>? = null
        val readAResult = losses.candidates<Long>({
            val staleFromA = wifi to listOf(wifi)
            losses.onLost(wifi)
            readBResult = losses.candidates({ null to emptyList() }) { it }
            // wifi must still be retained until Read A completes
            assertEquals(setOf(wifi), losses.snapshot())
            staleFromA
        }) { it }

        assertEquals(emptyList<Long>(), readBResult)
        assertEquals(emptyList<Long>(), readAResult)
        // Once no overlapping reads remain, a subsequent empty snapshot safely prunes wifi.
        assertEquals(emptyList<Long>(), losses.candidates<Long>({ null to emptyList() }) { it })
        assertTrue(losses.snapshot().isEmpty())
    }

    @Test
    fun pendingDebounceFromPreviousGenerationIsReplacedAfterPublication() {
        assertTrue(
            shouldKeepPendingNetDebounce(
                routeChanged = false,
                pendingTaskActive = true,
                pendingGeneration = 5L,
                currentGeneration = 5L,
            ),
        )
        assertFalse(
            shouldKeepPendingNetDebounce(
                routeChanged = false,
                pendingTaskActive = true,
                pendingGeneration = 5L,
                currentGeneration = 6L,
            ),
        )
        assertFalse(
            shouldKeepPendingNetDebounce(
                routeChanged = true,
                pendingTaskActive = true,
                pendingGeneration = 6L,
                currentGeneration = 6L,
            ),
        )
    }
}
