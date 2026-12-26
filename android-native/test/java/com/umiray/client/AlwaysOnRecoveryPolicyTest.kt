package com.umiray.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class AlwaysOnRecoveryPolicyTest {

    @Test
    fun classifiesSystemServiceInterfaceAsAlwaysOnSticky() {
        val d = AlwaysOnRecoveryPolicy.classifyStart(
            intentPresent = true,
            action = AlwaysOnRecoveryPolicy.ACTION_SERVICE_INTERFACE,
            hasPendingRequest = false,
            isRunning = false,
            isDestroyed = false,
        )
        assertEquals(AlwaysOnRecoveryPolicy.StartCommand.START_TUNNEL, d.command)
        assertEquals(AlwaysOnRecoveryPolicy.TunnelStartTrigger.ALWAYS_ON_SYSTEM, d.trigger)
        assertEquals(AlwaysOnRecoveryPolicy.START_STICKY_CODE, d.stickyMode)
        assertTrue(d.requiresForeground)
        assertTrue(d.trigger.isSystemOrAlwaysOn)
    }

    @Test
    fun classifiesNullIntentAsStickyRestartAfterProcessKill() {
        val d = AlwaysOnRecoveryPolicy.classifyStart(
            intentPresent = false,
            action = null,
            hasPendingRequest = false,
            isRunning = false,
            isDestroyed = false,
        )
        assertEquals(AlwaysOnRecoveryPolicy.StartCommand.START_TUNNEL, d.command)
        assertEquals(AlwaysOnRecoveryPolicy.TunnelStartTrigger.STICKY_RESTART, d.trigger)
        assertEquals(AlwaysOnRecoveryPolicy.START_STICKY_CODE, d.stickyMode)
        assertTrue(d.requiresForeground)
        assertTrue(d.trigger.isSystemOrAlwaysOn)
    }

    @Test
    fun classifiesIntentWithNullActionAsSystemColdStart() {
        val d = AlwaysOnRecoveryPolicy.classifyStart(
            intentPresent = true,
            action = null,
            hasPendingRequest = false,
            isRunning = false,
            isDestroyed = false,
        )
        assertEquals(AlwaysOnRecoveryPolicy.StartCommand.START_TUNNEL, d.command)
        assertEquals(AlwaysOnRecoveryPolicy.TunnelStartTrigger.NULL_ACTION, d.trigger)
        assertEquals(AlwaysOnRecoveryPolicy.START_STICKY_CODE, d.stickyMode)
        assertTrue(d.requiresForeground)
        assertTrue(d.trigger.isSystemOrAlwaysOn)
    }

    @Test
    fun classifiesUserStartActionAsStickyNonSystem() {
        val d = AlwaysOnRecoveryPolicy.classifyStart(
            intentPresent = true,
            action = AlwaysOnRecoveryPolicy.ACTION_START,
            hasPendingRequest = true,
            isRunning = false,
            isDestroyed = false,
        )
        assertEquals(AlwaysOnRecoveryPolicy.StartCommand.START_TUNNEL, d.command)
        assertEquals(AlwaysOnRecoveryPolicy.TunnelStartTrigger.USER_ACTION, d.trigger)
        assertEquals(AlwaysOnRecoveryPolicy.START_STICKY_CODE, d.stickyMode)
        assertTrue(d.requiresForeground)
        assertFalse(d.trigger.isSystemOrAlwaysOn)
    }

    @Test
    fun stopActionReturnsNotStickyWithoutForeground() {
        val d = AlwaysOnRecoveryPolicy.classifyStart(
            intentPresent = true,
            action = AlwaysOnRecoveryPolicy.ACTION_STOP,
            hasPendingRequest = true,
            isRunning = true,
            isDestroyed = false,
        )
        assertEquals(AlwaysOnRecoveryPolicy.StartCommand.STOP, d.command)
        assertEquals(AlwaysOnRecoveryPolicy.START_NOT_STICKY_CODE, d.stickyMode)
        assertFalse(d.requiresForeground)
    }

    @Test
    fun reloadSmartIsNotStickyWhenTunnelIsNotRunning() {
        val stopped = AlwaysOnRecoveryPolicy.classifyStart(
            intentPresent = true,
            action = AlwaysOnRecoveryPolicy.ACTION_RELOAD_SMART,
            hasPendingRequest = false,
            isRunning = false,
            isDestroyed = false,
        )
        assertEquals(AlwaysOnRecoveryPolicy.StartCommand.RELOAD_SMART, stopped.command)
        assertEquals(AlwaysOnRecoveryPolicy.START_NOT_STICKY_CODE, stopped.stickyMode)
        assertFalse(stopped.requiresForeground)

        val running = AlwaysOnRecoveryPolicy.classifyStart(
            intentPresent = true,
            action = AlwaysOnRecoveryPolicy.ACTION_RELOAD_SMART,
            hasPendingRequest = false,
            isRunning = true,
            isDestroyed = false,
        )
        assertEquals(AlwaysOnRecoveryPolicy.START_STICKY_CODE, running.stickyMode)
        assertFalse(running.requiresForeground)
    }

    @Test
    fun retriesTransientColdStartFailuresForSystemAndAlwaysOnRestarts() {
        assertTrue(
            AlwaysOnRecoveryPolicy.shouldRetryAfterFailure(
                trigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.STICKY_RESTART,
                systemAlwaysOnEnabled = false,
                hasPendingUserRequest = false,
                explicitStopRequested = false,
                destroyed = false,
                reason = "no_physical_network",
            )
        )
        assertTrue(
            AlwaysOnRecoveryPolicy.shouldRetryAfterFailure(
                trigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.ALWAYS_ON_SYSTEM,
                systemAlwaysOnEnabled = true,
                hasPendingUserRequest = false,
                explicitStopRequested = false,
                destroyed = false,
                reason = "Узел «A» не прошёл проверку передачи (64 КиБ): таймаут",
            )
        )
        assertTrue(
            AlwaysOnRecoveryPolicy.shouldRetryAfterFailure(
                trigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.USER_ACTION,
                systemAlwaysOnEnabled = true,
                hasPendingUserRequest = false,
                explicitStopRequested = false,
                destroyed = false,
                reason = "Локальный контроллер sing-box не ответил после запуска",
            )
        )
    }

    @Test
    fun doesNotRetryOnExplicitStopDestroyUserRequestOrNonRetryableErrors() {
        assertFalse(
            AlwaysOnRecoveryPolicy.shouldRetryAfterFailure(
                trigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.ALWAYS_ON_SYSTEM,
                systemAlwaysOnEnabled = true,
                hasPendingUserRequest = false,
                explicitStopRequested = true,
                destroyed = false,
                reason = "timeout",
            )
        )
        assertFalse(
            AlwaysOnRecoveryPolicy.shouldRetryAfterFailure(
                trigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.STICKY_RESTART,
                systemAlwaysOnEnabled = true,
                hasPendingUserRequest = false,
                explicitStopRequested = false,
                destroyed = true,
                reason = "timeout",
            )
        )
        assertFalse(
            AlwaysOnRecoveryPolicy.shouldRetryAfterFailure(
                trigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.USER_ACTION,
                systemAlwaysOnEnabled = true,
                hasPendingUserRequest = true,
                explicitStopRequested = false,
                destroyed = false,
                reason = "timeout",
            )
        )
        for (fatal in listOf(
            "Нет системного разрешения Android VPN (VpnService.prepare)",
            "нет импортированных узлов — добавьте подписку или конфиг",
            "Не удалось проверить встроенные правила и резервную копию",
        )) {
            assertTrue("Expected fatal: $fatal", AlwaysOnRecoveryPolicy.isNonRetryableError(fatal))
            assertFalse(
                AlwaysOnRecoveryPolicy.shouldRetryAfterFailure(
                    trigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.ALWAYS_ON_SYSTEM,
                    systemAlwaysOnEnabled = true,
                    hasPendingUserRequest = false,
                    explicitStopRequested = false,
                    destroyed = false,
                    reason = fatal,
                )
            )
        }
    }

    @Test
    fun doesNotRetryNormalUserStartWhenAlwaysOnIsDisabled() {
        assertFalse(
            AlwaysOnRecoveryPolicy.shouldRetryAfterFailure(
                trigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.USER_ACTION,
                systemAlwaysOnEnabled = false,
                hasPendingUserRequest = false,
                explicitStopRequested = false,
                destroyed = false,
                reason = "connect_or_tls_timeout",
            )
        )
    }

    @Test
    fun retryBackoffGrowsAndCapsAtSixtySeconds() {
        assertEquals(2_000L, AlwaysOnRecoveryPolicy.retryDelayMs(0))
        assertEquals(4_000L, AlwaysOnRecoveryPolicy.retryDelayMs(1))
        assertEquals(8_000L, AlwaysOnRecoveryPolicy.retryDelayMs(2))
        assertEquals(15_000L, AlwaysOnRecoveryPolicy.retryDelayMs(3))
        assertEquals(30_000L, AlwaysOnRecoveryPolicy.retryDelayMs(4))
        assertEquals(60_000L, AlwaysOnRecoveryPolicy.retryDelayMs(5))
        assertEquals(60_000L, AlwaysOnRecoveryPolicy.retryDelayMs(99))
        assertEquals(2_000L, AlwaysOnRecoveryPolicy.retryDelayMs(-1))
    }

    @Test
    fun manifestDeclaresAlwaysOnSupportAndSystemExemptedVpnService() {
        val manifestFile = listOf(
            File("src/main/AndroidManifest.xml"),
            File("client/android-native/AndroidManifest.xml"),
        ).firstOrNull { it.isFile } ?: error("AndroidManifest.xml not found")
        val xml = manifestFile.readText()
        assertTrue(xml.contains("""android:name="android.permission.FOREGROUND_SERVICE""""))
        assertTrue(xml.contains("""android:name="android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED""""))
        assertTrue(xml.contains("""android:name=".UmirayVpnService""""))
        assertTrue(xml.contains("""android:permission="android.permission.BIND_VPN_SERVICE""""))
        assertTrue(xml.contains("""android:foregroundServiceType="systemExempted""""))
        assertTrue(xml.contains("""<action android:name="android.net.VpnService" />"""))
        assertTrue(xml.contains("""android:name="android.net.VpnService.SUPPORTS_ALWAYS_ON""""))
        assertTrue(xml.contains("""android:value="true""""))
    }
}
