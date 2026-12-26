package com.umiray.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.TrafficStats
import android.os.PowerManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.util.Log
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.NetworkInterface as JavaNetIf
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Автономный фоновый VPN-сервис Umiray для Android 13+ (D-013, S-002, T-025).
 *
 * Гарантии жизненного цикла и безопасности:
 * - единственный последовательный владелец старта/перезагрузки/остановки (`worker`);
 * - поколение сессии (`sessionGen`) отменяет устаревшие фоновые задачи DNS и Smart;
 * - валидация итогового JSON через `Libbox.parseConfig` до касания работающего ядра;
 * - авторизация `clash_api` (Bearer) и `probe-in`/`mixed-in`/`verify-in` (Basic) свежими сессионными ключами;
 * - отказ `protect(fd)` пробрасывается как исключение, исключая петли трафика;
 * - при reload старый `tunPfd` закрывается ТОЛЬКО после успешного `establish()`, с откатом на `lastGood`;
 * - статус `connected` публикуется только после реальной проверки передачи 64 КиБ через выбранный узел.
 */
class UmirayVpnService : VpnService(), PlatformInterface, CommandServerHandler {

    companion object {
        private const val TAG = "UmirayVpnService"
        private const val CHANNEL_ID = "umiray_vpn_channel"
        private const val NOTIFICATION_ID = 1042

        const val ACTION_START = "com.umiray.client.action.START_VPN"
        const val ACTION_STOP = "com.umiray.client.action.STOP_VPN"
        const val ACTION_RELOAD_SMART = "com.umiray.client.action.RELOAD_SMART"


        val isRunning = AtomicBoolean(false)

        @Volatile
        var connectedSinceMs: Long = 0L

        @Volatile
        var currentActiveNodeId: String = ""

        @Volatile
        var isInvertedDirectActive: Boolean = false

        @Volatile
        var activeMixedPort: Int = 2080

        @Volatile
        var activeAdblockEnabled: Boolean = false

        @Volatile
        var activeAdblockDnsDegraded: Boolean = false

        @Volatile
        private var libboxInitialized = false

        private val nextGeneration = AtomicLong()
        private val requests = java.util.concurrent.ConcurrentHashMap<Long, CountDownLatch>()
        private val nextRequest = AtomicLong()
        private const val EXTRA_REQUEST = "request_id"

        @Volatile
        private var activeServiceInstance: UmirayVpnService? = null

        // Android exposes Always-on for the live service, without access to secure settings.
        fun systemAlwaysOn(): Boolean? =
            activeServiceInstance?.takeUnless { it.destroyed.get() }?.isAlwaysOn()

        fun refreshRelayChainFromCache() {
            activeServiceInstance?.refreshRelayFromSavedDnsState()
        }

        fun applyDirectDnsFromCache(generation: Long, networkKey: String) {
            activeServiceInstance?.queueDirectDnsApply(generation, networkKey)
        }

        fun onManualNodeSwitched(nodeId: String, label: String) {
            activeServiceInstance?.handleLiveActiveNodeChanged(nodeId, label, reason = "manual")
        }

        fun isSmartSessionAlive(generation: Long): Boolean {
            val service = activeServiceInstance ?: return false
            return !service.destroyed.get() && service.sessionGen.get() == generation &&
                UmiraySessionAuth.current()?.generation == generation
        }

        fun isPublishedSession(generation: Long): Boolean =
            isRunning.get() && activeServiceInstance?.publishedGeneration == generation &&
                isSmartSessionAlive(generation)

        /** Каждый вызов ждёт именно свою команду, включая восстановление после ошибки запуска. */
        fun requestAndAwait(intent: Intent, timeoutMs: Long, send: (Intent) -> Unit) {
            val id = nextRequest.incrementAndGet()
            val latch = CountDownLatch(1)
            requests[id] = latch
            try {
                send(intent.putExtra(EXTRA_REQUEST, id))
                check(latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
                    "Служба VPN не завершила операцию в срок"
                }
            } finally {
                requests.remove(id)
            }
        }
    }

    private data class LastGoodSession(
        val configJson: String,
        val configSha: String,
        val mixedPort: Int,
        val rulesetsMaterialized: Boolean,
        val activeNodeLabel: String,
        val activeNodeId: String,
        val creds: SessionCredentials,
        val adblockEnabled: Boolean,
        val isInvertedDirectMode: Boolean,
        val useConnectionOwnerLookup: Boolean,
        val appliedProxyDnsLabel: String,
        val appliedDirectDnsLabel: String,
        val directDnsEndpoint: DirectDnsEndpoint?,
        val networkKey: String,
    )

    private fun daemonFactory(prefix: String): ThreadFactory {
        val idx = AtomicInteger(0)
        return ThreadFactory { r ->
            Thread(r, "$prefix-${idx.incrementAndGet()}").apply { isDaemon = true }
        }
    }

    private val worker = Executors.newSingleThreadExecutor(daemonFactory("umiray-vpn-lifecycle"))
    private val dnsExecutor = Executors.newFixedThreadPool(4, daemonFactory("umiray-vpn-dns"))
    private val bgScheduler = Executors.newSingleThreadScheduledExecutor(daemonFactory("umiray-vpn-bg"))

    private val sessionGen = AtomicLong(0L)
    @Volatile private var publishedGeneration = 0L
    @Volatile private var lastDiagNetKey: String = ""
    @Volatile private var lastDiagNetMeta: String = ""

    private fun advanceGeneration() = sessionGen.updateAndGet { nextGeneration.incrementAndGet() }
    private val lastProtectWarnMs = AtomicLong(0L)
    private val destroyed = AtomicBoolean(false)
    private val cleanupStarted = AtomicBoolean(false)
    private val explicitStopRequested = AtomicBoolean(false)
    private val statePublishLock = Any()
    private val activeCancelToken = java.util.concurrent.atomic.AtomicReference(DnsCancelToken())
    private val relayCredsRef = java.util.concurrent.atomic.AtomicReference<SessionCredentials?>(null)

    @Volatile private var proxyDnsRelay: ProxyDnsFailoverRelay? = null
    private var bgTask: ScheduledFuture<*>? = null
    private var progressWatchTask: ScheduledFuture<*>? = null
    private var netDebounceTask: ScheduledFuture<*>? = null
    private var dnsMaintenanceTask: ScheduledFuture<*>? = null
    private var alwaysOnRetryTask: ScheduledFuture<*>? = null
    private val alwaysOnRetryAttempt = AtomicInteger(0)
    @Volatile private var lastStartTrigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.USER_ACTION
    @Volatile private var lastNetworkKind: String = ""
    @Volatile private var lastDirectFallbackRefreshMs: Long = 0L
    private var commandServer: CommandServer? = null
    private var tunPfd: ParcelFileDescriptor? = null
    @Volatile private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null
    private var lastGood: LastGoodSession? = null

    @Volatile
    private var defaultNetwork: Network? = null

    @Volatile
    private var myTunName: String = ""

    @Volatile
    private var activeNodeLabel: String = "Umiray"

    @Volatile
    private var lastNetworkKey: String = ""

    @Volatile
    private var lastAppliedProxyDnsLabel: String = ""

    @Volatile
    private var lastAppliedDirectDnsLabel: String = ""

    @Volatile
    private var isInvertedDirectMode: Boolean = false

    @Volatile
    private var useConnectionOwnerLookup: Boolean = false

    override fun onCreate() {
        super.onCreate()
        destroyed.set(false)
        cleanupStarted.set(false)
        activeServiceInstance = this
        SmartDevDiagnostics.initProcess(applicationContext, "service_create")
        ensureNotificationChannel()
        UmiraySmartEngine.onProgressWatchChanged = { enabled ->
            syncProgressWatcher(enabled)
        }
        UmiraySmartEngine.onRecoveryFailed = { generation, reason ->
            worker.execute {
                if (isSmartSessionAlive(generation)) {
                    val trigger = lastStartTrigger
                    if (shouldRetryColdStart(trigger, hasPendingUserRequest = false, reason = reason)) {
                        cancelActiveSessionOperations()
                        stopTunnelInternal(explicitStop = false, keepForeground = true)
                        publishErrorState("Повторное подключение: $reason")
                        scheduleAlwaysOnRetry(trigger, reason)
                    } else {
                        explicitStopRequested.set(true)
                        cancelActiveSessionOperations()
                        stopTunnelInternal(explicitStop = true)
                        publishErrorState(reason)
                        stopSelf()
                    }
                }
            }
        }
        UmiraySmartEngine.onActiveNodeSwitched = { newId, newName ->
            if (isRunning.get() && !destroyed.get()) {
                handleLiveActiveNodeChanged(newId, newName, reason = "smart_switch")
            }
        }
        UmirayDnsEngine.onDirectFallbackOccurred = { netKey, netKind ->
            val nowMono = android.os.SystemClock.elapsedRealtime()
            if (activeServiceInstance === this && isRunning.get() && !destroyed.get() &&
                netKey.isNotBlank() && netKey == lastNetworkKey &&
                nowMono - lastDirectFallbackRefreshMs >= 60_000L
            ) {
                lastDirectFallbackRefreshMs = nowMono
                val phys = defaultNetwork
                if (phys != null) {
                    scheduleDirectDnsRefresh(
                        gen = sessionGen.get(),
                        network = phys,
                        netKey = netKey,
                        netKind = netKind,
                        reason = "fallback",
                        force = true,
                    )
                }
            }
        }
    }

    /** Мгновенно отменяет все текущие сетевые операции (DNS/Smart/таймеры) без блокировки главного потока. */
    private fun cancelActiveSessionOperations(): Long {
        val nextGen = advanceGeneration()
        activeCancelToken.getAndSet(DnsCancelToken()).cancel()
        UmiraySmartEngine.cancelAllActiveProbes()
        cancelBackgroundSmartMonitor()
        cancelProgressWatcher()
        cancelNetDebounce()
        cancelDnsMaintenance()
        cancelAlwaysOnRetry()
        return nextGen
    }

    private fun handleLiveActiveNodeChanged(newId: String, newName: String, reason: String) {
        val prevId = currentActiveNodeId
        if (newId.isNotBlank()) currentActiveNodeId = newId
        if (newName.isNotBlank()) activeNodeLabel = newName
        if (newId.isNotBlank()) {
            UmiraySessionStore.onNodeSwitched(applicationContext, newId, activeNodeLabel, reason)
            UmiraySessionStore.updateCachedActiveNode(applicationContext, newId)
        }
        if (isRunning.get() && !destroyed.get()) {
            promoteForeground("Подключено · $activeNodeLabel")
        }
        // Синхронизируем lastGood (JSON + post-patch SHA-256 + activeNodeId) с новым активным узлом!
        synchronized(statePublishLock) {
            val prev = lastGood
            if (prev != null && newId.isNotBlank() && prev.activeNodeId != newId) {
                val updatedJson = updateConfigDefaultSelector(prev.configJson, "node_$newId")
                val updatedSha = sha256Hex(updatedJson)
                lastGood = prev.copy(
                    configJson = updatedJson,
                    configSha = updatedSha,
                    activeNodeId = newId,
                    activeNodeLabel = newName.ifBlank { prev.activeNodeLabel },
                    networkKey = lastNetworkKey,
                )
                publishConnectedStateIfCurrent(prev.creds.generation, prev.mixedPort,
                    updatedSha, prev.rulesetsMaterialized, prev.creds)
            }
        }
        // При смене активного узла без reload обновляем релей и запускаем подбор Proxy DNS для нового узла!
        if (newId.isNotBlank() && newId != prevId && isRunning.get() && !destroyed.get()) {
            val gen = sessionGen.get()
            val netKey = lastNetworkKey
            refreshRelayFromSavedDnsState()
            scheduleProxyDnsRefresh(gen, netKey, newId, reason)
        }
    }

    fun refreshRelayFromSavedDnsState() {
        val relay = proxyDnsRelay ?: return
        val netKey = lastNetworkKey
        val nodeId = currentActiveNodeId
        val adblock = activeAdblockEnabled
        val state = UmirayDnsEngine.loadState(applicationContext)
        val chain = UmirayDnsEngine.buildProxyRelayChain(state, netKey, nodeId, adblock)
        relay.updateChain(chain)
        val st = relay.currentStatus()
        activeAdblockDnsDegraded = st.adblockDegraded
        lastAppliedProxyDnsLabel = st.activeServerLabel
    }

    private fun ensureProxyDnsRelay(initialChain: ProxyDnsRelayChain): Int {
        val existing = proxyDnsRelay
        if (existing != null && existing.localPort > 0) {
            existing.updateChain(initialChain)
            return existing.localPort
        }
        val relay = ProxyDnsFailoverRelay(
            initialChain = initialChain,
            transport = { cand, query, timeoutMs, cancelTok ->
                val creds = relayCredsRef.get() ?: UmiraySessionAuth.current()
                if (creds == null) {
                    null
                } else {
                    UmirayDnsEngine.exchangeDoHViaProxyPort(
                        candidate = cand,
                        query = query,
                        timeoutMs = timeoutMs,
                        proxyPortOverride = creds.dnsInPort,
                        credsOverride = creds,
                        cancelToken = cancelTok,
                    )
                }
            },
            onStatusChanged = { status ->
                activeAdblockDnsDegraded = status.adblockDegraded
                lastAppliedProxyDnsLabel = status.activeServerLabel
                if (status.lastEvent.isNotBlank()) {
                    UmiraySmartEngine.appendLog(applicationContext, "dns", status.lastEvent)
                }
            },
        )
        val port = relay.start()
        proxyDnsRelay = relay
        return port
    }

    private fun scheduleProxyDnsRefresh(gen: Long, netKey: String, nodeId: String, reason: String) {
        if (nodeId.isBlank()) return
        val cancelTok = activeCancelToken.get()
        dnsExecutor.execute {
            try {
                if (reason == "connect") {
                    Thread.sleep(1000)
                }
                if (sessionGen.get() != gen || !isRunning.get() || destroyed.get() || cancelTok.isCancelled()) {
                    return@execute
                }
                if (lastNetworkKey != netKey || currentActiveNodeId != nodeId) return@execute
                val cur = UmirayDnsEngine.loadState(applicationContext)
                if (!UmirayDnsEngine.needsProxyRefresh(cur, netKey, nodeId)) {
                    refreshRelayFromSavedDnsState()
                    return@execute
                }
                val updated = UmirayDnsEngine.probeProxyDns(
                    context = applicationContext,
                    force = false,
                    networkKey = netKey,
                    activeNodeId = nodeId,
                    isStillValid = {
                        sessionGen.get() == gen &&
                            isRunning.get() &&
                            !destroyed.get() &&
                            lastNetworkKey == netKey &&
                            currentActiveNodeId == nodeId
                    },
                    cancelToken = cancelTok,
                )
                if (sessionGen.get() != gen || !isRunning.get() || destroyed.get() || cancelTok.isCancelled()) {
                    return@execute
                }
                if (lastNetworkKey != netKey || currentActiveNodeId != nodeId) return@execute
                // Применяем актуальную цепочку напрямую к работающему ProxyDnsFailoverRelay без reload tun0!
                val chain = UmirayDnsEngine.buildProxyRelayChain(updated, netKey, nodeId, activeAdblockEnabled)
                proxyDnsRelay?.updateChain(chain)
                val st = proxyDnsRelay?.currentStatus()
                if (st != null) {
                    activeAdblockDnsDegraded = st.adblockDegraded
                    lastAppliedProxyDnsLabel = st.activeServerLabel
                }
                if (activeAdblockEnabled && updated.proxyAdblockBest == null) {
                    UmiraySmartEngine.appendLog(
                        applicationContext,
                        "dns",
                        "AdBlock: фильтрующие Proxy DNS не ответили на ($netKey / $nodeId) — сохранены локальные .srs правила и обычный Proxy DNS через VPN"
                    )
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun isSystemAlwaysOnSafe(): Boolean = runCatching { isAlwaysOn() }.getOrDefault(false)

    private fun isSystemLockdownSafe(): Boolean = runCatching { isLockdownEnabled() }.getOrDefault(false)

    private fun shouldRetryColdStart(
        trigger: AlwaysOnRecoveryPolicy.TunnelStartTrigger,
        hasPendingUserRequest: Boolean,
        reason: String?,
    ): Boolean = AlwaysOnRecoveryPolicy.shouldRetryAfterFailure(
        trigger = trigger,
        systemAlwaysOnEnabled = isSystemAlwaysOnSafe(),
        hasPendingUserRequest = hasPendingUserRequest,
        explicitStopRequested = explicitStopRequested.get(),
        destroyed = destroyed.get(),
        reason = reason,
    )

    private fun cancelAlwaysOnRetry() {
        try {
            alwaysOnRetryTask?.cancel(false)
        } catch (_: Exception) {
        }
        alwaysOnRetryTask = null
    }

    private fun scheduleAlwaysOnRetry(
        trigger: AlwaysOnRecoveryPolicy.TunnelStartTrigger,
        reason: String,
    ) {
        if (destroyed.get() || explicitStopRequested.get()) return
        cancelAlwaysOnRetry()
        val attempt = alwaysOnRetryAttempt.getAndIncrement()
        val delayMs = AlwaysOnRecoveryPolicy.retryDelayMs(attempt)
        val statusText = if (reason == "no_physical_network") {
            "Ожидание сети..."
        } else {
            "Повторное подключение..."
        }
        runCatching { promoteForeground(statusText) }
        Log.w(TAG, "Always-on/STICKY retry #${attempt + 1} in ${delayMs}ms (trigger=${trigger.diagReason}, alwaysOn=${isSystemAlwaysOnSafe()}, lockdown=${isSystemLockdownSafe()}, reason=$reason)")
        UmiraySmartEngine.appendLog(
            applicationContext,
            "vpn",
            "повтор запуска #${attempt + 1} через ${delayMs / 1000} с (${trigger.diagReason}): $reason",
        )
        try {
            alwaysOnRetryTask = bgScheduler.schedule({
                if (destroyed.get() || explicitStopRequested.get() || isRunning.get()) return@schedule
                try {
                    worker.execute {
                        if (!destroyed.get() && !explicitStopRequested.get() && !isRunning.get()) {
                            startOrReloadTunnelInternal(
                                isReload = false,
                                reloadReason = "service_request",
                                trigger = trigger,
                                hasPendingUserRequest = false,
                            )
                        }
                    }
                } catch (_: java.util.concurrent.RejectedExecutionException) {
                }
            }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        val requestId = intent?.getLongExtra(EXTRA_REQUEST, 0L) ?: 0L
        val request = requests[requestId]
        val hasPendingRequest = request != null
        val decision = AlwaysOnRecoveryPolicy.classifyStart(
            intentPresent = intent != null,
            action = action,
            hasPendingRequest = hasPendingRequest,
            isRunning = isRunning.get(),
            isDestroyed = destroyed.get(),
            startStickyValue = START_STICKY,
            startNotStickyValue = START_NOT_STICKY,
        )
        Log.i(
            TAG,
            "onStartCommand action=$action trigger=${decision.trigger.diagReason} intentNull=${intent == null} alwaysOn=${isSystemAlwaysOnSafe()} lockdown=${isSystemLockdownSafe()} running=${isRunning.get()}",
        )

        when (decision.command) {
            AlwaysOnRecoveryPolicy.StartCommand.STOP -> {
                explicitStopRequested.set(true)
                cancelAlwaysOnRetry()
                cancelActiveSessionOperations()
                worker.execute {
                    try {
                        stopTunnelInternal(explicitStop = true)
                        stopSelfResult(startId)
                    } finally {
                        request?.countDown()
                    }
                }
                return decision.stickyMode
            }
            AlwaysOnRecoveryPolicy.StartCommand.RELOAD_SMART -> {
                if (isRunning.get() && !destroyed.get()) {
                    val gen = sessionGen.get()
                    worker.execute {
                        if (!isSmartSessionAlive(gen)) return@execute
                        scheduleBackgroundSmartMonitor(gen)
                        val state = UmiraySmartEngine.getSmartState(applicationContext)
                        syncProgressWatcher(state.optBoolean("progress_watch_enabled", false))
                    }
                }
                UmiraySubUpdateJobService.syncSchedule(applicationContext)
                return decision.stickyMode
            }
            AlwaysOnRecoveryPolicy.StartCommand.START_TUNNEL -> {
                // Android 14+ требует вызвать startForeground сразу при старте foreground service.
                explicitStopRequested.set(false)
                lastStartTrigger = decision.trigger
                cancelAlwaysOnRetry()
                alwaysOnRetryAttempt.set(0)

                val alreadyRunning = isRunning.get() && !destroyed.get()
                promoteForeground(if (alreadyRunning) "Подключено · $activeNodeLabel" else "Подключение...")

                if (alreadyRunning && decision.trigger.isSystemOrAlwaysOn && !hasPendingRequest) {
                    request?.countDown()
                    return decision.stickyMode
                }

                val queuedGen = sessionGen.get()
                worker.execute {
                    try {
                        if (queuedGen == sessionGen.get() && !destroyed.get()) {
                            startOrReloadTunnelInternal(
                                isReload = isRunning.get(),
                                reloadReason = "service_request",
                                trigger = decision.trigger,
                                hasPendingUserRequest = hasPendingRequest,
                            )
                        }
                    } finally {
                        request?.countDown()
                    }
                }
                return decision.stickyMode
            }
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // При свайпе приложения из Recents фиксируем свежий чекпоинт трафика без фоновых таймеров.
        if (isRunning.get() && !destroyed.get()) {
            try {
                bgScheduler.execute {
                    UmiraySessionStore.flushCheckpoint(applicationContext, isRunning.get())
                    SmartDevDiagnostics.flush()
                }
            } catch (_: Exception) {
            }
        }
        SmartDevDiagnostics.flush()
        super.onTaskRemoved(rootIntent)
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by system/user")
        SmartDevDiagnostics.recordVpnState(applicationContext, sessionGen.get(), "revoked", currentActiveNodeId)
        explicitStopRequested.set(true)
        cancelActiveSessionOperations()
        try {
            worker.execute {
                stopTunnelInternal(explicitStop = true)
                stopSelf()
            }
        } catch (_: Exception) {
            // Если worker уже завершается, гарантируем очистку на отдельном потоке
            spawnGuaranteedCleanup(shutdownPools = false)
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        Log.i(TAG, "onDestroy")
        // НЕ блокируем главный поток и НЕ отбрасываем очистку через преждевременный shutdownNow():
        // мгновенно отменяем активные I/O (сокетов DNS/Smart) и запускаем гарантированный cleanup-поток.
        destroyed.set(true)
        if (activeServiceInstance === this) {
            activeServiceInstance = null
        }
        cancelActiveSessionOperations()
        UmiraySmartEngine.onProgressWatchChanged = null
        UmiraySmartEngine.onActiveNodeSwitched = null
        UmiraySmartEngine.onRecoveryFailed = null
        spawnGuaranteedCleanup(shutdownPools = true)
        super.onDestroy()
    }

    private fun spawnGuaranteedCleanup(shutdownPools: Boolean) {
        if (shutdownPools && !cleanupStarted.compareAndSet(false, true)) return
        val explicit = explicitStopRequested.get()
        Thread({
            try {
                // Постановка в worker гарантирует последовательность с любым идущим запуском;
                // при отказе worker (уже остановлен) выполняем stopTunnelInternal напрямую.
                val latch = CountDownLatch(1)
                val submitted = try {
                    worker.execute {
                        try {
                            stopTunnelInternal(explicitStop = explicit)
                        } finally {
                            latch.countDown()
                        }
                    }
                    true
                } catch (_: Exception) {
                    false
                }
                if (submitted) {
                    // Ждём завершения worker после немедленной отмены сокетов (не на главном потоке!)
                    if (!latch.await(4000, TimeUnit.MILLISECONDS)) {
                        Log.w(TAG, "worker cleanup timed out after 4s, forcing direct stopTunnelInternal")
                        stopTunnelInternal(explicitStop = explicit)
                    }
                } else {
                    stopTunnelInternal(explicitStop = explicit)
                }
            } catch (e: Exception) {
                Log.w(TAG, "cleanup thread warning: ${e.message}")
                try {
                    stopTunnelInternal(explicitStop = explicit)
                } catch (_: Exception) {
                }
            } finally {
                if (shutdownPools) {
                    bgScheduler.shutdownNow()
                    dnsExecutor.shutdownNow()
                    worker.shutdownNow()
                }
            }
        }, "umiray-vpn-cleanup").apply { isDaemon = true }.start()
    }

    private fun scheduleBackgroundSmartMonitor(gen: Long) {
        cancelBackgroundSmartMonitor()
        val settings = UmiraySmartEngine.loadSettings(applicationContext)
        if (!settings.autoCheckEnabled || settings.intervalMin <= 0) {
            cancelProgressWatcher()
            return
        }
        val periodMin = settings.intervalMin.toLong().coerceIn(1L, 60L)
        val uid = Process.myUid()
        val pm = getSystemService(PowerManager::class.java)
        var lastSent = TrafficStats.getUidTxBytes(uid)
        bgTask = bgScheduler.scheduleWithFixedDelay(
            {
                if (sessionGen.get() != gen || !isRunning.get()) return@scheduleWithFixedDelay
                try {
                    val sent = TrafficStats.getUidTxBytes(uid)
                    if (!SmartTrafficGate.allowScheduled(lastSent, sent, pm?.isDeviceIdleMode == true)) {
                        return@scheduleWithFixedDelay
                    }
                    // Начинаем следующее окно после запроса, чтобы не считать его собственные байты.
                    UmiraySmartEngine.runSmartSelection(
                        context = applicationContext,
                        trigger = "background-tick",
                        isSessionAlive = { sessionGen.get() == gen && isRunning.get() },
                        onSwitched = { newId, newName ->
                            if (sessionGen.get() == gen && isRunning.get()) {
                                handleLiveActiveNodeChanged(newId, newName, "smart_switch")
                            }
                        }
                    )
                } catch (_: Exception) {
                    Log.w(TAG, "Ошибка фоновой проверки Smart, повтор по расписанию")
                } finally {
                    lastSent = TrafficStats.getUidTxBytes(uid)
                }
            },
            periodMin,
            periodMin,
            TimeUnit.MINUTES
        )
        UmiraySmartEngine.appendLog(
            applicationContext,
            "smart",
            "фоновый монитор запланирован каждые ${periodMin} мин (глубина=${settings.checkDepth})"
        )
    }

    private fun syncProgressWatcher(enabled: Boolean) {
        if (!enabled || !isRunning.get()) {
            cancelProgressWatcher()
            return
        }
        if (progressWatchTask != null) return
        val gen = sessionGen.get()
        progressWatchTask = bgScheduler.scheduleWithFixedDelay(
            {
                if (sessionGen.get() != gen || !isRunning.get()) {
                    cancelProgressWatcher()
                    return@scheduleWithFixedDelay
                }
                try {
                    UmiraySmartEngine.feedTrafficSample(
                        context = applicationContext,
                        sessionGen = gen,
                        isSessionAlive = { sessionGen.get() == gen && isRunning.get() },
                        onSwitched = { newId, newName ->
                            if (sessionGen.get() == gen && isRunning.get()) {
                                handleLiveActiveNodeChanged(newId, newName, "smart_switch")
                            }
                        }
                    )
                } catch (_: Exception) {
                    Log.w(TAG, "Ошибка фоновой проверки Smart, повтор по расписанию")
                }
            },
            5L,
            5L,
            TimeUnit.SECONDS
        )
        UmiraySmartEngine.appendLog(applicationContext, "smart", "наблюдатель прогресса включён (усиленный режим)")
    }

    private fun cancelProgressWatcher() {
        try {
            progressWatchTask?.cancel(false)
        } catch (_: Exception) {
        }
        progressWatchTask = null
    }

    private fun cancelBackgroundSmartMonitor() {
        try {
            bgTask?.cancel(false)
        } catch (_: Exception) {
        }
        bgTask = null
    }

    private fun scheduleDirectDnsRefresh(
        gen: Long,
        network: Network,
        netKey: String,
        netKind: String,
        reason: String,
        force: Boolean = false,
    ) {
        if (netKey.isBlank()) return
        val cancelTok = activeCancelToken.get()
        dnsExecutor.execute {
            try {
                if (sessionGen.get() != gen || !isRunning.get() || destroyed.get() || cancelTok.isCancelled()) {
                    return@execute
                }
                if (lastNetworkKey != netKey) return@execute
                val beforeState = UmirayDnsEngine.loadState(applicationContext)
                if (!force && !UmirayDnsEngine.needsDirectRefresh(beforeState, netKey, netKind)) {
                    if (reason == "network_change") {
                        queueDirectDnsApply(gen, netKey, refreshProxyOnNetworkChange = true)
                    }
                    return@execute
                }
                UmirayDnsEngine.probeDirectDns(
                    context = applicationContext,
                    network = network,
                    networkKey = netKey,
                    reason = reason,
                    cancelToken = cancelTok,
                    networkKind = netKind,
                    isStillCurrentNetwork = {
                        sessionGen.get() == gen &&
                            lastNetworkKey == netKey &&
                            !destroyed.get()
                    },
                )
                queueDirectDnsApply(gen, netKey, refreshProxyOnNetworkChange = reason == "network_change")
            } catch (_: Exception) {
            }
        }
    }

    private fun queueDirectDnsApply(gen: Long, netKey: String, refreshProxyOnNetworkChange: Boolean = false) {
        if (netKey.isBlank() || !isPublishedSession(gen)) return
        try {
            worker.execute {
                if (!isPublishedSession(gen) || lastNetworkKey != netKey) return@execute
                val physical = UmirayNetworkHelper.findValidatedPhysicalNetwork(applicationContext) ?: return@execute
                if (physical.networkKey != netKey || !physical.isValidated) return@execute
                val state = UmirayDnsEngine.loadState(applicationContext)
                val winner = UmirayDnsEngine.validDirectWinner(state, netKey, physical.networkKind)
                val endpoint = DirectDnsEndpoint.from(winner)
                val applied = synchronized(statePublishLock) { lastGood } ?: return@execute
                if (!isPublishedSession(gen) || lastNetworkKey != netKey) return@execute

                // Compare with the running configuration. A fresh profile can select the same
                // endpoint already in use, or a cached profile can select a different one.
                if (endpoint != null && endpoint != applied.directDnsEndpoint) {
                    startOrReloadTunnelInternal(isReload = true, reloadReason = "apply_dns")
                } else if (refreshProxyOnNetworkChange && currentActiveNodeId.isNotBlank()) {
                    scheduleProxyDnsRefresh(gen, netKey, currentActiveNodeId, "network_change")
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            // The session was destroyed before the request could enter the worker.
        }
    }

    private fun scheduleDnsMaintenance(gen: Long) {
        cancelDnsMaintenance()
        dnsMaintenanceTask = bgScheduler.scheduleWithFixedDelay(
            {
                if (sessionGen.get() != gen || !isRunning.get() || destroyed.get()) return@scheduleWithFixedDelay
                if (UmiraySmartEngine.isSmartRunActive()) return@scheduleWithFixedDelay
                val phys = UmirayNetworkHelper.findValidatedPhysicalNetwork(applicationContext) ?: return@scheduleWithFixedDelay
                val curNetKey = phys.networkKey
                val curNetKind = phys.networkKind
                if (curNetKey.isBlank() || !phys.isValidated) return@scheduleWithFixedDelay
                val state = UmirayDnsEngine.loadState(applicationContext)
                if (UmirayDnsEngine.needsDirectRefresh(state, curNetKey, curNetKind)) {
                    scheduleDirectDnsRefresh(gen, phys.network, curNetKey, curNetKind, "periodic_maintenance")
                }
                val curNode = currentActiveNodeId
                if (curNode.isNotBlank() && UmirayDnsEngine.needsProxyRefresh(state, curNetKey, curNode)) {
                    scheduleProxyDnsRefresh(gen, curNetKey, curNode, "periodic_maintenance")
                }
            },
            30L,
            30L,
            TimeUnit.MINUTES,
        )
    }

    private fun cancelDnsMaintenance() {
        try {
            dnsMaintenanceTask?.cancel(false)
        } catch (_: Exception) {
        }
        dnsMaintenanceTask = null
    }

    private fun cancelNetDebounce() {
        try {
            netDebounceTask?.cancel(false)
        } catch (_: Exception) {
        }
        netDebounceTask = null
    }

    private fun ensureLibboxSetup() {
        if (libboxInitialized) return
        synchronized(UmirayVpnService::class.java) {
            if (libboxInitialized) return
            val baseDir = File(filesDir, "libbox").apply { mkdirs() }
            val workDir = File(filesDir, "libbox/work").apply { mkdirs() }
            val tmpDir = File(cacheDir, "libbox/tmp").apply { mkdirs() }
            val opts = io.nekohasekai.libbox.SetupOptions().apply {
                basePath = baseDir.absolutePath
                workingPath = workDir.absolutePath
                tempPath = tmpDir.absolutePath
                fixAndroidStack = true
                logMaxLines = 200
                oomKillerEnabled = true
                debug = BuildConfig.DEBUG
            }
            Libbox.setup(opts)
            libboxInitialized = true
            Log.i(TAG, "libbox initialized: version=${Libbox.version()}")
        }
    }

    private fun readAppsJson(fileName: String): List<String> {
        val f = File(filesDir, fileName)
        if (!f.isFile) return emptyList()
        val arr = JSONArray(f.readText())
        val out = mutableListOf<String>()
        for (i in 0 until arr.length()) {
            val pkg = arr.optString(i, "").trim()
            if (pkg.isNotEmpty() && pkg != packageName) out.add(pkg)
        }
        return out
    }

    private fun awaitClashApiReady(creds: SessionCredentials, timeoutMs: Long = 2500L): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (UmiraySmartEngine.isClashApiAlive(creds)) return true
            try {
                Thread.sleep(80)
            } catch (_: InterruptedException) {
                return false
            }
        }
        return false
    }

    private fun rollbackToLastGood(prev: LastGoodSession, expectedGen: Long, reason: String) {
        if (sessionGen.get() != expectedGen || destroyed.get()) {
            Log.i(TAG, "Skip rollback: session cancelled or service destroyed")
            return
        }
        Log.w(TAG, "Rolling back to last good config: $reason")
        UmiraySmartEngine.appendLog(applicationContext, "vpn", "откат к последней рабочей конфигурации: $reason")
        try {
            isInvertedDirectMode = prev.isInvertedDirectMode
            isInvertedDirectActive = prev.isInvertedDirectMode
            activeAdblockEnabled = prev.adblockEnabled
            activeMixedPort = prev.mixedPort
            useConnectionOwnerLookup = prev.useConnectionOwnerLookup
            val restoredCreds = prev.creds.copy(generation = expectedGen)
            relayCredsRef.set(restoredCreds)
            UmiraySessionAuth.setActive(restoredCreds)

            val prevDnsState = UmirayDnsEngine.loadState(applicationContext)
            val prevChain = UmirayDnsEngine.buildProxyRelayChain(
                prevDnsState,
                lastNetworkKey,
                prev.activeNodeId,
                prev.adblockEnabled,
            )
            ensureProxyDnsRelay(prevChain)

            val server = commandServer ?: CommandServer(this, this).also { commandServer = it }
            server.startOrReloadService(prev.configJson, OverrideOptions())

            if (tunPfd == null) {
                throw IllegalStateException("TUN не восстановлен при откате")
            }
            if (!awaitClashApiReady(restoredCreds, 2500L)) {
                throw IllegalStateException("clash_api не ответил после отката")
            }

            // КРИТИЧНО (P1): после отката сверяем фактический выход smart_auto И реальную передачу 64 КиБ ДО Connected!
            if (prev.activeNodeId.isNotBlank()) {
                val expectedTag = "node_${prev.activeNodeId}"
                val actualNow = UmiraySmartEngine.getSelectedClashOutbound("smart_auto", restoredCreds)
                if (actualNow != expectedTag) {
                    val fixed = UmiraySmartEngine.switchActiveProxy(applicationContext, prev.activeNodeId)
                    val recheck = UmiraySmartEngine.getSelectedClashOutbound("smart_auto", restoredCreds)
                    if (!fixed || recheck != expectedTag) {
                        throw IllegalStateException("после отката smart_auto=$recheck вместо $expectedTag")
                    }
                }
                val verify = UmiraySmartEngine.verifyActiveTransfer64KiB(
                    context = applicationContext,
                    targetTag = expectedTag,
                    credsOverride = restoredCreds,
                    isCancelled = { sessionGen.get() != expectedGen || destroyed.get() },
                )
                if (!verify.ok) {
                    throw IllegalStateException("после отката не прошла проверка передачи 64 КиБ: ${verify.error}")
                }
            }

            if (sessionGen.get() != expectedGen || destroyed.get()) {
                stopTunnelInternal()
                return
            }

            val actualTarget = JSONObject(UmirayNative.invoke("initial_snapshot", "{}"))
                .getJSONObject("data").optJSONObject("active_target")?.optString("node_id").orEmpty()
            check(actualTarget.isBlank() || actualTarget == prev.activeNodeId) {
                "Сохранённый выбор изменился во время отката"
            }
            lastGood = prev.copy(creds = restoredCreds, networkKey = lastNetworkKey)
            activeNodeLabel = prev.activeNodeLabel
            currentActiveNodeId = prev.activeNodeId
            lastAppliedProxyDnsLabel = prev.appliedProxyDnsLabel
            lastAppliedDirectDnsLabel = prev.appliedDirectDnsLabel
            isRunning.set(true)
            connectedSinceMs = UmiraySessionStore.onTunnelConnected(
                applicationContext,
                prev.activeNodeId,
                prev.activeNodeLabel,
            )
            if (!publishConnectedStateIfCurrent(
                    expectedGen = expectedGen,
                    mixedPort = prev.mixedPort,
                    configSha = prev.configSha,
                    rulesetsMat = prev.rulesetsMaterialized,
                    creds = restoredCreds,
                )
            ) {
                stopTunnelInternal()
                return
            }
            promoteForeground("Подключено · $activeNodeLabel")
            UmirayTileService.requestSync(applicationContext)

            // Восстанавливаем фоновый мониторинг Smart и наблюдатель прогресса после отката!
            val connectedRev = JSONObject(UmirayNative.invoke("initial_snapshot", "{}"))
                .optJSONObject("data")?.optLong("revision", 1L) ?: 1L
            val smartState = UmiraySmartEngine.notifyVpnConnected(
                applicationContext,
                expectedGen,
                prev.activeNodeId,
                connectedRev
            )
            publishedGeneration = expectedGen
            scheduleProxyDnsRefresh(expectedGen, lastNetworkKey, prev.activeNodeId, "rollback")
            scheduleBackgroundSmartMonitor(expectedGen)
            syncProgressWatcher(smartState.optBoolean("progress_watch_enabled", false))
            UmiraySmartEngine.appendLog(
                applicationContext,
                "vpn",
                "откат подтверждён (64 КиБ OK, sha=${prev.configSha.take(12)}): $activeNodeLabel"
            )
        } catch (rbErr: Exception) {
            Log.e(TAG, "Rollback failed", rbErr)
            val rbReason = "Сбой перезагрузки и отката: ${rbErr.message ?: reason}"
            val trigger = lastStartTrigger
            if (shouldRetryColdStart(trigger, hasPendingUserRequest = false, reason = rbReason)) {
                stopTunnelInternal(explicitStop = false, keepForeground = true)
                publishErrorState("Повторное подключение: $rbReason")
                scheduleAlwaysOnRetry(trigger, rbReason)
            } else {
                stopTunnelInternal()
                publishErrorState(rbReason)
                stopForegroundCompat()
                stopSelf()
            }
        }
    }

    private fun updateConfigDefaultSelector(configJson: String, newTag: String): String {
        return try {
            val root = JSONObject(configJson)
            val outs = root.optJSONArray("outbounds") ?: return configJson
            for (i in 0 until outs.length()) {
                val o = outs.optJSONObject(i) ?: continue
                val tag = o.optString("tag", "")
                if (tag == "smart_auto" || tag == "probe_sel") {
                    o.put("default", newTag)
                }
            }
            root.toString()
        } catch (_: Exception) {
            configJson
        }
    }

    private fun sha256Hex(text: String): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) sb.append(String.format("%02x", b.toInt() and 0xFF))
        return sb.toString()
    }

    private fun startOrReloadTunnelInternal(
        isReload: Boolean,
        reloadReason: String = "service_request",
        trigger: AlwaysOnRecoveryPolicy.TunnelStartTrigger = lastStartTrigger,
        hasPendingUserRequest: Boolean = false,
    ) {
        if (destroyed.get()) return
        val (prevGood, gen) = UmiraySmartEngine.withSwitchLock {
            val prev = if (isReload && isRunning.get()) lastGood else null
            prev to advanceGeneration()
        }
        if (isReload) {
            SmartDevDiagnostics.recordTunnelReload(
                applicationContext,
                sessionGen = gen,
                netGen = UmiraySmartEngine.currentNetworkGeneration(),
                reason = reloadReason,
            )
        }
        cancelProgressWatcher()
        cancelBackgroundSmartMonitor()
        cancelDnsMaintenance()
        val cancelTok = DnsCancelToken()
        activeCancelToken.getAndSet(cancelTok).cancel()
        UmiraySmartEngine.resetCancelBarrier()
        val prevInverted = isInvertedDirectMode
        val prevLookup = useConnectionOwnerLookup
        val prevAdblock = activeAdblockEnabled

        try {
            UmirayNative.ensureInitialized(applicationContext)
            if (isReload) UmiraySmartEngine.notifyVpnDisconnected(applicationContext)
            ensureLibboxSetup()
            UmiraySmartEngine.rotateBoxLogIfNeeded(applicationContext)
            UmiraySubUpdateJobService.syncSchedule(applicationContext)

            if (!isReload) {
                publishConnectingState()
            }

            check(UmirayNative.rulesetsVerified) { "Не удалось проверить встроенные правила и резервную копию" }
            val compiledRaw = UmirayNative.invoke("compile_singbox_config", "{}")
            val compiledEnv = JSONObject(compiledRaw)
            if (!compiledEnv.optBoolean("ok", false)) {
                val errMsg = compiledEnv.optString("error", "Не удалось собрать конфиг sing-box")
                if (prevGood != null) {
                    rollbackToLastGood(prevGood, gen, errMsg)
                } else if (shouldRetryColdStart(trigger, hasPendingUserRequest, errMsg)) {
                    publishErrorState("Повторное подключение: $errMsg")
                    scheduleAlwaysOnRetry(trigger, errMsg)
                } else {
                    publishErrorState(errMsg)
                    stopForegroundCompat()
                    stopSelf()
                }
                return
            }

            val data = compiledEnv.getJSONObject("data")
            val baseConfigJson = data.getString("config_json")
            val mixedPort = data.optInt("mixed_port", 2080)
            val rulesetsMat = data.optBoolean("rulesets_materialized", false)
            val adblockEnabled = data.optBoolean("adblock_enabled", false)
            val defaultDirect = data.optBoolean("default_direct", false)
            val targetNodeLabel = data.optString("active_node_label", "sing-box")
            val targetNodeId = data.optString("active_node_id", "").takeUnless { it == "null" } ?: ""
            val targetNodeTag = data.optString("active_node_tag", "").takeUnless { it == "null" } ?: ""

            // 1) Каноническая подтверждённая физическая сеть и Direct/Bootstrap DNS до старта ядра
            val physInfo = UmirayNetworkHelper.findValidatedPhysicalNetwork(applicationContext)
            defaultNetwork = physInfo?.network
            val curNetKey = physInfo?.networkKey ?: ""
            val curNetKind = physInfo?.networkKind ?: ""
            lastNetworkKey = curNetKey
            lastNetworkKind = curNetKind
            UmiraySmartEngine.syncNetworkState(applicationContext, physInfo)

            if (physInfo == null && !isReload && prevGood == null &&
                shouldRetryColdStart(trigger, hasPendingUserRequest, "no_physical_network")
            ) {
                publishErrorState("Ожидание сети для восстановления Always-on VPN")
                scheduleAlwaysOnRetry(trigger, "no_physical_network")
                return
            }

            // Не блокируем подключение на гонке Direct DNS: сразу используем свежий профиль либо local bootstrap,
            // а обновление выполняем асинхронно после поднятия туннеля.
            val dnsState = UmirayDnsEngine.loadState(applicationContext)

            if (sessionGen.get() != gen || destroyed.get() || cancelTok.isCancelled()) return

            // 2) Запускаем/обновляем локальный отказоустойчивый релей Proxy DNS (D-020) строго по актуальному ключу!
            val creds = UmiraySessionAuth.generate(gen)
            relayCredsRef.set(creds)
            val relayChain = UmirayDnsEngine.buildProxyRelayChain(
                state = dnsState,
                networkKey = curNetKey,
                activeNodeId = targetNodeId,
                adblockEnabled = adblockEnabled,
            )
            val relayPort = ensureProxyDnsRelay(relayChain)
            val validDirect = UmirayDnsEngine.validDirectWinner(dnsState, curNetKey, curNetKind)
            val proxyFresh = UmirayDnsEngine.isProxyFresh(dnsState, curNetKey, targetNodeId)

            // 3) Собираем итоговую конфигурацию в одном месте (UmirayConfigPatcher) БЕЗ глотания ошибок!
            val boxLog = File(filesDir, "libbox/work/box.log").apply { parentFile?.mkdirs() }
            val vpnPkgs = if (defaultDirect) readAppsJson("vpn_apps.json") else emptyList()

            val patched = UmirayConfigPatcher.patchConfig(
                AndroidConfigPatchInput(
                    baseConfigJson = baseConfigJson,
                    adblockEnabled = adblockEnabled,
                    defaultDirect = defaultDirect,
                    vpnPackages = vpnPkgs,
                    selfPackageName = packageName,
                    directWinner = validDirect,
                    proxyWinnerGeneral = if (proxyFresh) dnsState.proxyBest?.candidate else null,
                    proxyWinnerAdblock = if (proxyFresh) dnsState.proxyAdblockBest?.candidate else null,
                    boxLogPath = boxLog.absolutePath,
                    clashSecret = creds.clashSecret,
                    proxyUser = creds.proxyUser,
                    proxyPass = creds.proxyPass,
                    proxyDnsRelayPort = relayPort,
                    dnsInPort = creds.dnsInPort,
                    verifyPort = creds.verifyPort,
                )
            )

            // 4) Обязательная валидация итогового JSON в libbox ДО старта/перезагрузки!
            Libbox.parseConfig(patched.configJson)

            if (patched.adblockDnsDegraded && adblockEnabled) {
                UmiraySmartEngine.appendLog(
                    applicationContext,
                    "dns",
                    "AdBlock: свежий фильтрующий Proxy DNS ещё не подтверждён; локальные правила (.srs) активны, релей проверит фильтр через VPN"
                )
            }
            if (defaultDirect && vpnPkgs.isNotEmpty()) {
                UmiraySmartEngine.appendLog(
                    applicationContext,
                    "vpn",
                    "режим Direct: приложений через VPN = ${vpnPkgs.size}, AdBlock раньше правил пакетов"
                )
            }

            // 5) Запускаем/перезагружаем libbox
            isInvertedDirectMode = defaultDirect
            isInvertedDirectActive = defaultDirect
            activeAdblockEnabled = adblockEnabled
            activeMixedPort = mixedPort
            useConnectionOwnerLookup = patched.useConnectionOwnerLookup
            val server = commandServer ?: CommandServer(this, this).also { commandServer = it }
            server.startOrReloadService(patched.configJson, OverrideOptions())

            if (tunPfd == null) {
                throw IllegalStateException("TUN-интерфейс не был создан (openTun не завершился)")
            }

            // 6) Проверяем живой авторизованный clash_api и выбранный выход smart_auto
            if (!awaitClashApiReady(creds, 2500L)) {
                throw IllegalStateException("Локальный контроллер sing-box не ответил после запуска")
            }

            // Для начального failover учётные данные нужны до публикации Connected.
            UmiraySessionAuth.setActive(creds)
            var effectiveNodeId = targetNodeId
            var effectiveNodeLabel = targetNodeLabel
            var effectiveConfigJson = patched.configJson
            var effectiveConfigSha = patched.patchedConfigSha256

            if (targetNodeTag.isNotBlank()) {
                val actualNow = UmiraySmartEngine.getSelectedClashOutbound("smart_auto", creds)
                if (actualNow != targetNodeTag) {
                    throw IllegalStateException("Выбранный выход smart_auto ($actualNow) не совпал с ожидаемым ($targetNodeTag)")
                }
            }

            // 7) Реальная проверка передачи 64 КиБ через выбранный узел (исключает ложное Connected!)
            if (targetNodeTag.isNotBlank()) {
                val verify = UmiraySmartEngine.verifyActiveTransfer64KiB(
                    context = applicationContext,
                    targetTag = targetNodeTag,
                    credsOverride = creds,
                    startupRevision = if (!isReload && (physInfo?.networkKind == "cellular" || physInfo?.networkKind == "wifi"))
                        data.optString("active_node_revision", "").takeIf { it.toULongOrNull() != null }
                    else null,
                    isCancelled = { sessionGen.get() != gen || destroyed.get() || cancelTok.isCancelled() },
                )
                if (!verify.ok && prevGood == null && sessionGen.get() == gen && !destroyed.get()) {
                    // На первичном запуске делегируем восстановление единому модулю Smart (T-027)
                    val smartSettings = UmiraySmartEngine.loadSettings(applicationContext)
                    if (smartSettings.autoSwitchEnabled) {
                        val snapRev = JSONObject(UmirayNative.invoke("initial_snapshot", "{}"))
                            .optJSONObject("data")?.optLong("revision", 1L) ?: 1L
                        UmiraySmartEngine.notifyVpnConnected(applicationContext, gen, targetNodeId, snapRev)
                        // Оставляем время завершить восстановление и сообщить итог вызывающему плагину.
                        val recoveryDeadline = android.os.SystemClock.elapsedRealtime() + 180_000L
                        var switchedInfo: Pair<String, String>? = null
                        val result = UmiraySmartEngine.runSmartSelection(
                            context = applicationContext,
                            trigger = "initial-verify-failed",
                            isSessionAlive = {
                                sessionGen.get() == gen && !destroyed.get() &&
                                    android.os.SystemClock.elapsedRealtime() < recoveryDeadline
                            },
                            credsOverride = creds,
                            onSwitched = { newId, newLbl -> switchedInfo = newId to newLbl },
                        )
                        if (result.optJSONObject("last_decision")?.optString("kind") == "switched" &&
                            switchedInfo != null && isSmartSessionAlive(gen)) {
                            val candId = switchedInfo!!.first
                            val candLbl = switchedInfo!!.second
                            val candTag = "node_$candId"
                            // Сверяем согласованность селектора smart_auto И SQLite active_target!
                            val selNow = UmiraySmartEngine.getSelectedClashOutbound("smart_auto", creds)
                            val savedTargetId = JSONObject(UmirayNative.invoke("initial_snapshot", "{}"))
                                .optJSONObject("data")
                                ?.optJSONObject("active_target")
                                ?.takeIf { it.optString("kind") == "node" }
                                ?.optString("node_id", "") ?: ""
                            if (selNow == candTag && savedTargetId == candId) {
                                effectiveNodeId = candId
                                effectiveNodeLabel = candLbl
                                effectiveConfigJson = updateConfigDefaultSelector(patched.configJson, candTag)
                                effectiveConfigSha = sha256Hex(effectiveConfigJson)
                                // VerifyActiveRoute уже подтвердил передачу до записи в БД.
                                refreshRelayForVerifiedNode(curNetKey, candId, adblockEnabled)
                            } else {
                                throw IllegalStateException(
                                    "рассогласование при автовходе Smart: smart_auto=$selNow, sqlite=$savedTargetId, ожидалось $candTag"
                                )
                            }
                        }
                    }
                }
                if (!verify.ok && effectiveNodeId == targetNodeId) {
                    throw IllegalStateException(
                        "Узел «$effectiveNodeLabel» не прошёл проверку передачи (64 КиБ): ${verify.error ?: "таймаут"}"
                    )
                }
                UmiraySmartEngine.appendLog(
                    applicationContext,
                    "vpn",
                    if (verify.ok) "проверка передачи OK: ${verify.bytesRead} Б за ${verify.latencyMs} мс через $effectiveNodeLabel"
                    else "рабочий маршрут подтверждён Smart через $effectiveNodeLabel"
                )
                if (verify.ok) {
                    SmartDevDiagnostics.recordRecoveryVerified(
                        applicationContext,
                        sessionGen = gen,
                        netGen = UmiraySmartEngine.currentNetworkGeneration(),
                        runId = 0L,
                        nodeId = effectiveNodeId,
                        bytesRead = verify.bytesRead,
                        elapsedMs = verify.latencyMs,
                    )
                }
            }

            if (sessionGen.get() != gen || destroyed.get() || cancelTok.isCancelled()) {
                stopTunnelInternal()
                return
            }

            // 8) Публикуем подтверждённое состояние Connected с хешем ИТОГОВОГО JSON после Kotlin и сохраняем lastGood
            UmiraySessionAuth.setActive(creds)
            activeNodeLabel = effectiveNodeLabel
            currentActiveNodeId = effectiveNodeId
            lastAppliedProxyDnsLabel = patched.appliedProxyDnsLabel
            lastAppliedDirectDnsLabel = patched.appliedDirectDnsLabel
            isRunning.set(true)
            connectedSinceMs = UmiraySessionStore.onTunnelConnected(
                applicationContext,
                effectiveNodeId,
                effectiveNodeLabel,
            )
            UmiraySessionStore.updateCachedActiveNode(applicationContext, effectiveNodeId)

            synchronized(statePublishLock) {
                lastGood = LastGoodSession(
                    configJson = effectiveConfigJson,
                    configSha = effectiveConfigSha,
                    mixedPort = mixedPort,
                    rulesetsMaterialized = rulesetsMat,
                    activeNodeLabel = effectiveNodeLabel,
                    activeNodeId = effectiveNodeId,
                    creds = creds,
                    adblockEnabled = adblockEnabled,
                    isInvertedDirectMode = defaultDirect,
                    useConnectionOwnerLookup = patched.useConnectionOwnerLookup,
                    appliedProxyDnsLabel = patched.appliedProxyDnsLabel,
                    appliedDirectDnsLabel = patched.appliedDirectDnsLabel,
                    directDnsEndpoint = patched.directDnsEndpoint,
                    networkKey = curNetKey,
                )
            }

            if (!publishConnectedStateIfCurrent(
                    expectedGen = gen,
                    mixedPort = mixedPort,
                    configSha = effectiveConfigSha,
                    rulesetsMat = rulesetsMat,
                    creds = creds,
                )
            ) {
                stopTunnelInternal()
                return
            }
            promoteForeground("Подключено · $activeNodeLabel")
            UmirayTileService.requestSync(applicationContext)
            val connectedRev = JSONObject(UmirayNative.invoke("initial_snapshot", "{}"))
                .optJSONObject("data")?.optLong("revision", 1L) ?: 1L
            val smartState = UmiraySmartEngine.notifyVpnConnected(
                applicationContext,
                gen,
                effectiveNodeId,
                connectedRev
            )
            publishedGeneration = gen
            alwaysOnRetryAttempt.set(0)
            cancelAlwaysOnRetry()
            scheduleBackgroundSmartMonitor(gen)
            syncProgressWatcher(smartState.optBoolean("progress_watch_enabled", false))
            UmiraySmartEngine.appendLog(
                applicationContext,
                "vpn",
                "туннель активен: $activeNodeLabel (sha=${effectiveConfigSha.take(12)}, ProxyDNS=${patched.appliedProxyDnsLabel}, DirectDNS=${patched.appliedDirectDnsLabel}, AdBlock=$adblockEnabled, relay=127.0.0.1:$relayPort)"
            )
            Log.i(TAG, "VPN verified & started via libbox (node=$activeNodeLabel, port=$mixedPort, relay=$relayPort)")

            // 9) Фоново обновляем Direct/Proxy DNS без блокировки запуска и включаем 30-мин обслуживание.
            if (physInfo != null && UmirayDnsEngine.needsDirectRefresh(dnsState, curNetKey, curNetKind)) {
                scheduleDirectDnsRefresh(
                    gen = gen,
                    network = physInfo.network,
                    netKey = curNetKey,
                    netKind = curNetKind,
                    reason = if (isReload) "reload" else "connect",
                )
            }
            scheduleProxyDnsRefresh(gen, curNetKey, effectiveNodeId, reason = "connect")
            scheduleDnsMaintenance(gen)
        } catch (e: Exception) {
            isInvertedDirectMode = prevInverted
            isInvertedDirectActive = prevInverted
            activeAdblockEnabled = prevAdblock
            useConnectionOwnerLookup = prevLookup
            val reason = e.message ?: e.javaClass.simpleName
            Log.e(TAG, "startOrReloadTunnelInternal failed: $reason", e)
            UmiraySmartEngine.appendLog(applicationContext, "error", "ошибка запуска/проверки sing-box: $reason")
            if (prevGood != null && sessionGen.get() == gen && !destroyed.get()) {
                rollbackToLastGood(prevGood, gen, reason)
            } else if (sessionGen.get() == gen && !destroyed.get() &&
                shouldRetryColdStart(trigger, hasPendingUserRequest, reason)
            ) {
                stopTunnelInternal(explicitStop = false, keepForeground = true)
                publishErrorState("Повторное подключение: $reason")
                scheduleAlwaysOnRetry(trigger, reason)
            } else if (sessionGen.get() == gen || explicitStopRequested.get() || destroyed.get()) {
                stopTunnelInternal()
                if (!destroyed.get()) {
                    publishErrorState("Ошибка подключения: $reason")
                }
                stopForegroundCompat()
                stopSelf()
            }
        }
    }

    private fun refreshRelayForVerifiedNode(networkKey: String, nodeId: String, adblock: Boolean) {
        val state = UmirayDnsEngine.loadState(applicationContext)
        ensureProxyDnsRelay(UmirayDnsEngine.buildProxyRelayChain(state, networkKey, nodeId, adblock))
    }

    private fun stopTunnelInternal(explicitStop: Boolean = true, keepForeground: Boolean = false) {
        cancelBackgroundSmartMonitor()
        cancelProgressWatcher()
        cancelNetDebounce()
        cancelDnsMaintenance()
        if (explicitStop) {
            cancelAlwaysOnRetry()
        }
        activeCancelToken.getAndSet(DnsCancelToken()).cancel()
        UmiraySmartEngine.cancelAllActiveProbes()
        runCatching { UmiraySmartEngine.notifyVpnDisconnected(applicationContext) }
            .onFailure { Log.w(TAG, "Smart недоступен при остановке") }
        runCatching { UmiraySessionStore.onTunnelStopped(applicationContext, explicitStop) }
            .onFailure { Log.w(TAG, "SessionStore недоступен при остановке") }
        relayCredsRef.set(null)
        UmiraySessionAuth.setActive(null)
        try {
            proxyDnsRelay?.close()
        } catch (_: Exception) {
        }
        proxyDnsRelay = null
        try {
            commandServer?.closeService()
        } catch (e: Exception) {
            Log.w(TAG, "closeService warning: ${e.message}")
        }
        try {
            commandServer?.close()
        } catch (_: Exception) {
        }
        commandServer = null

        try {
            tunPfd?.close()
        } catch (_: Exception) {
        }
        tunPfd = null
        unregisterDefaultNetworkCallback()
        synchronized(statePublishLock) {
            lastGood = null
        }
        isRunning.set(false)
        activeAdblockDnsDegraded = false
        connectedSinceMs = 0L
        currentActiveNodeId = ""

        try {
            UmirayNative.ensureInitialized(applicationContext)
            val disconn = JSONObject().put(
                "connection",
                JSONObject().put("state", "disconnected")
            )
            UmirayNative.invoke("set_connection_state", disconn.toString())
        } catch (_: Exception) {
        }

        if (!keepForeground) {
            stopForegroundCompat()
        }
        UmirayTileService.requestSync(applicationContext)
        SmartDevDiagnostics.recordVpnState(applicationContext, sessionGen.get(), "disconnected")
        SmartDevDiagnostics.flush()
        UmiraySmartEngine.appendLog(applicationContext, "vpn", "туннель остановлен")
        Log.i(TAG, "VPN stopped cleanly")

    }

    private fun publishConnectingState() {
        synchronized(statePublishLock) {
            if (destroyed.get()) return
            try {
                val obj = JSONObject().put(
                    "connection",
                    JSONObject()
                        .put("state", "connecting")
                        .put("engine", "sing-box")
                )
                UmirayNative.invoke("set_connection_state", obj.toString())
                SmartDevDiagnostics.recordVpnState(applicationContext, sessionGen.get(), "starting")
            } catch (_: Exception) {
            }
        }
    }

    private fun publishConnectedStateIfCurrent(
        expectedGen: Long,
        mixedPort: Int,
        configSha: String,
        rulesetsMat: Boolean,
        creds: SessionCredentials,
    ): Boolean {
        synchronized(statePublishLock) {
            if (sessionGen.get() != expectedGen || destroyed.get()) {
                Log.w(TAG, "Suppressed late Connected publication (gen=$expectedGen, cur=${sessionGen.get()}, destroyed=${destroyed.get()})")
                return false
            }
            val connState = JSONObject()
                .put(
                    "connection",
                    JSONObject()
                        .put("state", "connected")
                        .put("engine", "sing-box")
                        .put("pid", Process.myPid())
                        .put("mixed_port", mixedPort)
                        .put("config_sha256", configSha)
                        .put("rulesets_materialized", rulesetsMat)
                )
                .put("proxy_user", creds.proxyUser)
                .put("proxy_pass", creds.proxyPass)
            UmirayNative.invoke("set_connection_state", connState.toString())
            SmartDevDiagnostics.recordVpnState(applicationContext, expectedGen, "connected", currentActiveNodeId)
            return true
        }
    }

    private fun publishErrorState(message: String) {
        try {
            val errObj = JSONObject().put(
                "connection",
                JSONObject()
                    .put("state", "error")
                    .put("message", message)
            )
            UmirayNative.invoke("set_connection_state", errObj.toString())
            SmartDevDiagnostics.recordVpnState(applicationContext, sessionGen.get(), "error", currentActiveNodeId, message)
        } catch (_: Exception) {
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Umiray VPN",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Постоянное уведомление активного туннеля Umiray"
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun promoteForeground(statusText: String) {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, UmirayVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_qs_umiray)
            .setContentTitle("Umiray VPN")
            .setContentText(statusText)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(
                Notification.Action.Builder(null, "Отключить", stopIntent).build()
            )
            .build()

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: RuntimeException) {
            val msg = "startForeground failed (${e.javaClass.simpleName}): ${e.message} trigger=${lastStartTrigger.diagReason} alwaysOn=${isSystemAlwaysOnSafe()} lockdown=${isSystemLockdownSafe()}"
            Log.e(TAG, msg, e)
            UmiraySmartEngine.appendLog(applicationContext, "error", msg)
            throw e
        }
    }

    private fun stopForegroundCompat() {
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
    }

    // =========================================================================
    // libbox CommandServerHandler
    // =========================================================================

    override fun serviceStop() {
        explicitStopRequested.set(true)
        cancelActiveSessionOperations()
        worker.execute {
            stopTunnelInternal(explicitStop = true)
            stopSelf()
        }
    }

    override fun serviceReload() {
        worker.execute { startOrReloadTunnelInternal(isReload = isRunning.get(), reloadReason = "core_request") }
    }

    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
    override fun setSystemProxyEnabled(isEnabled: Boolean) {}
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String?) {
        if (!message.isNullOrBlank()) Log.d(TAG, "[libbox] ${UmiraySmartEngine.scrub(message)}")
    }
    override fun connectSSHAgent(): Int = -1

    // =========================================================================
    // libbox PlatformInterface
    // =========================================================================

    private val androidLocalDns = object : LocalDNSTransport {
        override fun raw(): Boolean = true

        override fun exchange(ctx: ExchangeContext, message: ByteArray) {
            val network = defaultNetwork
                ?: UmirayNetworkHelper.findValidatedPhysicalNetwork(applicationContext)?.network
                ?: throw IllegalStateException("нет активной физической сети для local DNS")

            val reqToken = DnsCancelToken()
            val sessionToken = activeCancelToken.get()
            val unlinkSession = sessionToken.register { reqToken.cancel() }
            ctx.onCancel { reqToken.cancel() }

            val answer = try {
                UmirayDnsEngine.resolveDirectWithFallback(
                    context = applicationContext,
                    query = message,
                    network = network,
                    cancelToken = reqToken,
                    networkKey = lastNetworkKey,
                    networkKind = lastNetworkKind,
                )
            } finally {
                unlinkSession()
            }
            if (reqToken.isCancelled()) return
            if (answer != null && answer.isNotEmpty()) {
                ctx.rawSuccess(answer)
            } else {
                ctx.errorCode(2) // SERVFAIL
            }
        }

        override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
            // При raw() == true libbox всегда использует exchange()
        }
    }

    override fun localDNSTransport(): LocalDNSTransport = androidLocalDns

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        if (!protect(fd)) {
            val now = System.currentTimeMillis()
            if (now - lastProtectWarnMs.get() > 5000L) {
                lastProtectWarnMs.set(now)
                UmiraySmartEngine.appendLog(applicationContext, "error", "VpnService.protect(fd) вернул false")
            }
            throw IllegalStateException("VpnService.protect(fd=$fd) failed")
        }
    }

    override fun openTun(options: TunOptions): Int {
        if (prepare(this) != null) {
            throw IllegalStateException("Нет системного разрешения Android VPN (VpnService.prepare)")
        }

        val effectiveMtu = if (options.mtu > 0) options.mtu else 1500
        val builder = Builder()
            .setSession("Umiray")
            .setMtu(effectiveMtu)

        var hasV4 = false
        val v4Addrs = options.inet4Address
        while (v4Addrs.hasNext()) {
            val p = v4Addrs.next()
            builder.addAddress(p.address(), p.prefix())
            hasV4 = true
        }
        var hasV6 = false
        val v6Addrs = options.inet6Address
        while (v6Addrs.hasNext()) {
            val p = v6Addrs.next()
            builder.addAddress(p.address(), p.prefix())
            hasV6 = true
        }

        if (options.autoRoute) {
            var addedV4Route = false
            val v4Routes = options.inet4RouteRange
            while (v4Routes.hasNext()) {
                val r = v4Routes.next()
                builder.addRoute(r.address(), r.prefix())
                addedV4Route = true
            }
            if (hasV4 && !addedV4Route) {
                builder.addRoute("0.0.0.0", 0)
            }
            if (hasV6) {
                var addedV6Route = false
                val v6Routes = options.inet6RouteRange
                while (v6Routes.hasNext()) {
                    val r = v6Routes.next()
                    builder.addRoute(r.address(), r.prefix())
                    addedV6Route = true
                }
                if (!addedV6Route) {
                    builder.addRoute("::", 0)
                }
            }
        }

        var dnsCount = 0
        try {
            val dnsIter = options.dnsServerAddress
            while (dnsIter.hasNext()) {
                val dns = dnsIter.next()
                if (!dns.isNullOrBlank()) {
                    builder.addDnsServer(dns)
                    dnsCount++
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "dnsServerAddress fallback: ${e.message}")
        }
        if (dnsCount == 0) {
            builder.addDnsServer("172.19.0.2")
        }

        try {
            builder.addDisallowedApplication(packageName)
            if (!isInvertedDirectMode) {
                for (pkg in readAppsJson("excluded_apps.json")) {
                    try {
                        builder.addDisallowedApplication(pkg)
                    } catch (e: Exception) {
                        Log.w(TAG, "skip excluded pkg $pkg: ${e.message}")
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "addDisallowedApplication warning: ${e.message}")
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Сначала создаём новый TUN и ТОЛЬКО после успеха закрываем старый PFD (без окна разрыва при отказе)
        val oldPfd = tunPfd
        val newPfd = builder.establish()
            ?: throw IllegalStateException("VpnService.Builder.establish() вернул null")
        tunPfd = newPfd
        if (oldPfd != null && oldPfd !== newPfd) {
            try {
                oldPfd.close()
            } catch (_: Exception) {
            }
        }
        Log.i(TAG, "TUN established fd=${newPfd.fd} mtu=$effectiveMtu hasV4=$hasV4 hasV6=$hasV6 dnsCount=$dnsCount")
        return newPfd.fd
    }

    override fun registerMyInterface(name: String?) {
        myTunName = name ?: ""
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        unregisterDefaultNetworkCallback()
        val monitorGen = sessionGen.get()

        fun applyPhysicalNetwork() {
            if (sessionGen.get() != monitorGen || destroyed.get()) return
            val chosen = UmirayNetworkHelper.findValidatedPhysicalNetwork(applicationContext)
            if (sessionGen.get() != monitorGen || destroyed.get()) return
            defaultNetwork = chosen?.network
            // Обновляем тип активной физической сети в модуле Smart без перезапуска туннеля (D-019)
            UmiraySmartEngine.syncNetworkState(applicationContext, chosen)
            val diagKey = chosen?.networkKey.orEmpty()
            val diagKind = chosen?.networkKind ?: "none"
            val diagValidated = chosen?.isValidated ?: false
            val diagMetered = chosen?.isMetered ?: false
            val diagMeta = "$diagKind|$diagValidated|$diagMetered"
            if (diagKey != lastDiagNetKey || diagMeta != lastDiagNetMeta) {
                val routeChanged = diagKey != lastDiagNetKey
                lastDiagNetKey = diagKey
                lastDiagNetMeta = diagMeta
                SmartDevDiagnostics.recordNetworkChange(
                    applicationContext,
                    netGen = UmiraySmartEngine.currentNetworkGeneration(),
                    netKind = diagKind,
                    networkKey = diagKey,
                    validated = diagValidated,
                    metered = diagMetered,
                    routeChanged = routeChanged,
                )
            }
            if (chosen == null || !chosen.isValidated) {
                if (lastNetworkKey.isNotEmpty()) {
                    lastNetworkKey = ""
                    cancelNetDebounce()
                    refreshRelayFromSavedDnsState()
                }
            }
            if (chosen == null) {
                listener.updateDefaultInterface("", -1, false, false)
                return
            }

            val ifaceName = chosen.interfaceName
            val ifaceIndex = if (ifaceName.isNotEmpty()) {
                try {
                    JavaNetIf.getByName(ifaceName)?.index ?: -1
                } catch (_: Exception) {
                    -1
                }
            } else {
                -1
            }
            listener.updateDefaultInterface(ifaceName, ifaceIndex, chosen.isMetered, false)

            // Дебаунс и дедупликация смены физической сети (различаем разные Wi-Fi точки и LTE!).
            // Даже если победитель Direct DNS остался прежним (например, Wi-Fi -> LTE с тем же 77.88.8.8),
            // обязательно переподбираем Proxy DNS для новой сети и обновляем релей!
            val newKey = chosen.networkKey
            val newKind = chosen.networkKind
            if (newKey.isNotEmpty() && newKey != lastNetworkKey && chosen.isValidated) {
                lastNetworkKey = newKey
                lastNetworkKind = newKind
                refreshRelayFromSavedDnsState()
                cancelNetDebounce()
                netDebounceTask = bgScheduler.schedule({
                    if (sessionGen.get() != monitorGen || lastNetworkKey != newKey || destroyed.get()) return@schedule
                    val savedDns = UmirayDnsEngine.loadState(applicationContext)
                    if (!UmirayDnsEngine.needsDirectRefresh(savedDns, newKey, newKind)) {
                        // Применяем сохранённый профиль без новой гонки Direct DNS.
                        queueDirectDnsApply(monitorGen, newKey, refreshProxyOnNetworkChange = true)
                        return@schedule
                    }
                    scheduleDirectDnsRefresh(monitorGen, chosen.network, newKey, newKind, "network_change")
                }, 600L, TimeUnit.MILLISECONDS)
            }
        }

        val cb = object : ConnectivityManager.NetworkCallback() {
            // Сеть по умолчанию для процесса может оставаться VPN при смене
            // Wi-Fi ↔ LTE. Сигнал от резервной сети сам по себе не меняет выбор.
            private fun refresh() {
                if (defaultNetworkCallback === this) applyPhysicalNetwork()
            }
            override fun onAvailable(network: Network) = refresh()
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = refresh()
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = refresh()
            override fun onLost(network: Network) = refresh()
        }
        defaultNetworkCallback = cb
        try {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(request, cb)
            applyPhysicalNetwork()
        } catch (e: Exception) {
            Log.w(TAG, "registerNetworkCallback warning: ${e.message}")
        }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        unregisterDefaultNetworkCallback()
    }

    private fun unregisterDefaultNetworkCallback() {
        cancelNetDebounce()
        val cb = defaultNetworkCallback ?: return
        defaultNetworkCallback = null
        try {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val cm = getSystemService(ConnectivityManager::class.java)
        val dnsByIface = mutableMapOf<String, List<String>>()
        val typeByIface = mutableMapOf<String, Int>()
        val meteredByIface = mutableMapOf<String, Boolean>()

        if (cm != null) {
            for (net in cm.allNetworks) {
                val lp = cm.getLinkProperties(net) ?: continue
                val name = lp.interfaceName ?: continue
                val caps = cm.getNetworkCapabilities(net)
                if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) continue
                dnsByIface[name] = lp.dnsServers.mapNotNull { it.hostAddress }
                typeByIface[name] = when {
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> Libbox.InterfaceTypeWIFI
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> Libbox.InterfaceTypeCellular
                    caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                meteredByIface[name] =
                    caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
            }
        }

        val iffUp = 0x1
        val iffBroadcast = 0x2
        val iffLoopback = 0x8
        val iffPointToPoint = 0x10
        val iffRunning = 0x40
        val iffMulticast = 0x1000

        val list = mutableListOf<NetworkInterface>()
        val enumIfs = JavaNetIf.getNetworkInterfaces()
        while (enumIfs != null && enumIfs.hasMoreElements()) {
            val jniIf = enumIfs.nextElement()
            val name = jniIf.name ?: continue
            if (name == myTunName || name.startsWith("tun")) continue
            val isUp = try { jniIf.isUp } catch (_: Exception) { false }
            if (!isUp) continue
            val addrs = jniIf.interfaceAddresses.mapNotNull { ia ->
                val host = ia.address?.hostAddress?.substringBefore('%') ?: return@mapNotNull null
                if (ia.address is Inet4Address || ia.address is Inet6Address) {
                    "$host/${ia.networkPrefixLength}"
                } else null
            }
            if (addrs.isEmpty()) continue

            var rawFlags = iffUp or iffRunning
            if (try { jniIf.isLoopback } catch (_: Exception) { false }) rawFlags = rawFlags or iffLoopback
            if (try { jniIf.isPointToPoint } catch (_: Exception) { false }) rawFlags = rawFlags or iffPointToPoint
            if (try { jniIf.supportsMulticast() } catch (_: Exception) { false }) rawFlags = rawFlags or iffMulticast
            if ((rawFlags and iffLoopback) == 0 && (rawFlags and iffPointToPoint) == 0) {
                rawFlags = rawFlags or iffBroadcast
            }

            val nif = NetworkInterface().apply {
                index = jniIf.index
                mtu = if (jniIf.mtu > 0) jniIf.mtu else 1500
                this.name = name
                addresses = SimpleStringIterator(addrs)
                flags = rawFlags
                type = typeByIface[name] ?: Libbox.InterfaceTypeOther
                dnsServer = SimpleStringIterator(dnsByIface[name] ?: emptyList())
                gateway = SimpleStringIterator(emptyList())
                metered = meteredByIface[name] ?: false
            }
            list.add(nif)
        }
        return SimpleNetworkInterfaceIterator(list)
    }

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String?,
        sourcePort: Int,
        destinationAddress: String?,
        destinationPort: Int
    ): ConnectionOwner {
        val owner = ConnectionOwner()
        if (!useConnectionOwnerLookup ||
            Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
            sourceAddress.isNullOrBlank() ||
            destinationAddress.isNullOrBlank()
        ) {
            owner.userId = -1
            return owner
        }
        return try {
            val cm = getSystemService(ConnectivityManager::class.java)
            val uid = cm?.getConnectionOwnerUid(
                ipProtocol,
                InetSocketAddress(sourceAddress, sourcePort),
                InetSocketAddress(destinationAddress, destinationPort)
            ) ?: Process.INVALID_UID
            if (uid != Process.INVALID_UID && uid >= 0) {
                owner.userId = uid
                val pkgs = packageManager.getPackagesForUid(uid)?.toList().orEmpty()
                if (pkgs.isNotEmpty()) {
                    owner.setAndroidPackageNames(SimpleStringIterator(pkgs))
                }
            } else {
                owner.userId = -1
            }
            owner
        } catch (_: Exception) {
            owner.userId = -1
            owner
        }
    }

    override fun underNetworkExtension(): Boolean = false
    override fun underAppStore(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun readWIFIState(): WIFIState? = null
    override fun clearDNSCache() {}
    override fun sendNotification(notification: io.nekohasekai.libbox.Notification?) {}
    override fun cancelNotification(identifier: String?, typeID: Int) {}
    override fun startNeighborMonitor(listener: NeighborUpdateListener?) {}
    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) {}
    override fun usePlatformShell(): Boolean = false
    override fun checkPlatformShell() {}
    override fun openShellSession(
        user: PlatformUser?,
        command: String?,
        environ: StringIterator?,
        term: String?,
        rows: Int,
        cols: Int
    ): ShellSession = throw UnsupportedOperationException("shell unsupported on Android")
    override fun lookupUser(username: String?): PlatformUser =
        throw UnsupportedOperationException("lookupUser unsupported on Android")
    override fun lookupSFTPServer(): String = ""
    override fun readSystemSSHHostKey(): String = ""
    override fun tailscaleHostname(): String = ""
    override fun usePlatformBridge(): Boolean = false
    override fun createBridge(options: BridgeOptions?): BridgeSession =
        throw UnsupportedOperationException("bridge unsupported on Android")
}

private class SimpleStringIterator(private val items: List<String>) : StringIterator {
    private var idx = 0
    override fun len(): Int = items.size
    override fun hasNext(): Boolean = idx < items.size
    override fun next(): String = items[idx++]
}

private class SimpleNetworkInterfaceIterator(
    private val items: List<NetworkInterface>
) : NetworkInterfaceIterator {
    private var idx = 0
    override fun hasNext(): Boolean = idx < items.size
    override fun next(): NetworkInterface = items[idx++]
}
