package com.umiray.client

/**
 * Чистая JVM-политика запуска и самовосстановления Always-on VPN для [UmirayVpnService].
 * Не зависит от Android SDK и покрывается модульными тестами JUnit (T-011 / T-025).
 */
internal object AlwaysOnRecoveryPolicy {
    const val ACTION_SERVICE_INTERFACE = "android.net.VpnService"
    const val ACTION_START = "com.umiray.client.action.START_VPN"
    const val ACTION_STOP = "com.umiray.client.action.STOP_VPN"
    const val ACTION_RELOAD_SMART = "com.umiray.client.action.RELOAD_SMART"

    const val START_STICKY_CODE = 1
    const val START_NOT_STICKY_CODE = 2

    private val BACKOFF_MS = longArrayOf(
        2_000L,
        4_000L,
        8_000L,
        15_000L,
        30_000L,
        60_000L,
    )

    enum class StartCommand {
        STOP,
        RELOAD_SMART,
        START_TUNNEL,
    }

    enum class TunnelStartTrigger(val diagReason: String, val isSystemOrAlwaysOn: Boolean) {
        USER_ACTION("user_start", false),
        ALWAYS_ON_SYSTEM("always_on", true),
        STICKY_RESTART("sticky_restart", true),
        NULL_ACTION("null_action", true),
    }

    data class StartDecision(
        val command: StartCommand,
        val trigger: TunnelStartTrigger,
        val stickyMode: Int,
        val requiresForeground: Boolean,
    )

    /**
     * Классифицирует входящую команду `onStartCommand(intent, flags, startId)`.
     *
     * - `ACTION_STOP` всегда останавливает туннель и возвращает `START_NOT_STICKY`.
     * - `ACTION_RELOAD_SMART` удерживает `START_STICKY` только когда туннель уже запущен.
     * - `SERVICE_INTERFACE` (`android.net.VpnService`), `intent == null` (перезапуск `START_STICKY`
     *   после гибели процесса) и `intent.action == null` трактуются как системный/Always-on запуск
     *   и возвращают `START_STICKY` с обязательным переходом в foreground.
     */
    fun classifyStart(
        intentPresent: Boolean,
        action: String?,
        hasPendingRequest: Boolean,
        isRunning: Boolean,
        isDestroyed: Boolean,
        startStickyValue: Int = START_STICKY_CODE,
        startNotStickyValue: Int = START_NOT_STICKY_CODE,
    ): StartDecision {
        return when (action) {
            ACTION_STOP -> StartDecision(
                command = StartCommand.STOP,
                trigger = TunnelStartTrigger.USER_ACTION,
                stickyMode = startNotStickyValue,
                requiresForeground = false,
            )
            ACTION_RELOAD_SMART -> StartDecision(
                command = StartCommand.RELOAD_SMART,
                trigger = TunnelStartTrigger.USER_ACTION,
                stickyMode = if (isRunning && !isDestroyed) startStickyValue else startNotStickyValue,
                requiresForeground = false,
            )
            ACTION_START -> StartDecision(
                command = StartCommand.START_TUNNEL,
                trigger = TunnelStartTrigger.USER_ACTION,
                stickyMode = startStickyValue,
                requiresForeground = true,
            )
            ACTION_SERVICE_INTERFACE -> StartDecision(
                command = StartCommand.START_TUNNEL,
                trigger = TunnelStartTrigger.ALWAYS_ON_SYSTEM,
                stickyMode = startStickyValue,
                requiresForeground = true,
            )
            null -> StartDecision(
                command = StartCommand.START_TUNNEL,
                trigger = if (!intentPresent) {
                    TunnelStartTrigger.STICKY_RESTART
                } else {
                    TunnelStartTrigger.NULL_ACTION
                },
                stickyMode = startStickyValue,
                requiresForeground = true,
            )
            else -> StartDecision(
                command = StartCommand.START_TUNNEL,
                trigger = if (hasPendingRequest) {
                    TunnelStartTrigger.USER_ACTION
                } else {
                    TunnelStartTrigger.ALWAYS_ON_SYSTEM
                },
                stickyMode = startStickyValue,
                requiresForeground = true,
            )
        }
    }

    /**
     * Необратимые ошибки, при которых автоматические повторы без участия пользователя бессмысленны.
     */
    fun isNonRetryableError(reason: String?): Boolean {
        val low = reason?.trim()?.lowercase().orEmpty()
        return when {
            "vpnservice.prepare" in low -> true
            "нет системного разрешения" in low -> true
            "разрешение на создание vpn" in low -> true
            "нет импортированных узлов" in low -> true
            "не удалось проверить встроенные правила" in low -> true
            else -> false
        }
    }

    /**
     * Решает, нужно ли удержать foreground-сервис и запланировать повтор с backoff вместо `stopSelf()`.
     * Вызов `stopSelf()` отменяет системный `START_STICKY` и оставляет устройство без VPN до открытия UI.
     */
    fun shouldRetryAfterFailure(
        trigger: TunnelStartTrigger,
        systemAlwaysOnEnabled: Boolean,
        hasPendingUserRequest: Boolean,
        explicitStopRequested: Boolean,
        destroyed: Boolean,
        reason: String?,
    ): Boolean {
        if (destroyed || explicitStopRequested) return false
        if (isNonRetryableError(reason)) return false
        if (hasPendingUserRequest) return false
        return systemAlwaysOnEnabled || trigger.isSystemOrAlwaysOn
    }

    fun retryDelayMs(attempt: Int): Long {
        val idx = attempt.coerceAtLeast(0).coerceAtMost(BACKOFF_MS.lastIndex)
        return BACKOFF_MS[idx]
    }
}
