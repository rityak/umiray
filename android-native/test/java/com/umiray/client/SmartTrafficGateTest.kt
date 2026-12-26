package com.umiray.client

import org.junit.Assert.*
import org.junit.Test

class SmartTrafficGateTest {
    @Test fun noLocalRequestsDuringHealthyDownloadOrIdle() {
        val gate = SmartTrafficGate()
        repeat(720) { i -> assertFalse(gate.needsConnections(i * 65536L, i * 900L, false)) }
        repeat(720) { assertFalse(gate.needsConnections(719 * 65536L, 719 * 900L, false)) }
    }

    @Test fun weakWindowsStillGetFreshCounts() {
        val gate = SmartTrafficGate()
        assertFalse(gate.needsConnections(0, 0, false))
        assertFalse(gate.needsConnections(100000, 900, false))
        assertFalse(gate.needsConnections(200000, 1800, false))
        repeat(4) { i ->
            assertTrue(gate.needsConnections(200000 + 1024L * i, 2700 + 900L * i, false))
        }
        assertFalse(gate.needsConnections(0, 0, false))
        assertFalse(gate.needsConnections(1024, 900, false))
    }

    @Test fun singleGetAndThenSilence() {
        val gate = SmartTrafficGate()
        assertFalse(gate.needsConnections(1000, 1000, false))
        assertTrue(gate.needsConnections(1000, 1128, false))
        assertTrue(gate.needsConnections(1000, 1128, false))
        assertFalse(gate.needsConnections(1000, 1128, false))
        assertFalse(gate.needsConnections(1000, 3128, true))
        assertFalse(gate.needsConnections(1000, 4100, false))
    }

    @Test fun timerRespectsIdleResetAndUnavailableCounters() {
        assertFalse(SmartTrafficGate.allowScheduled(0, 1000, true))
        assertFalse(SmartTrafficGate.allowScheduled(10, 10, false))
        assertFalse(SmartTrafficGate.allowScheduled(100, 0, false))
        assertTrue(SmartTrafficGate.allowScheduled(10, 11, false))
        assertTrue(SmartTrafficGate.allowScheduled(-1, -1, false))
    }
}
