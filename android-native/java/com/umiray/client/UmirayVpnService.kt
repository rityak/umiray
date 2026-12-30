package com.umiray.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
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
import android.system.OsConstants
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Поколение остаётся доступным для очистки после отмены его операций. */
internal class VpnStopGeneration {
    private val active = AtomicLong(0L)

    fun current(): Long = active.get()

    fun begin(generation: Long) {
        active.set(generation)
    }

    fun claim(generation: Long): Boolean =
        generation != 0L && active.compareAndSet(generation, 0L)
}

internal class VpnCommandRequest(val action: String?) {
    private sealed interface Result {
        data object Pending : Result
        data object Complete : Result
        data object Cancelled : Result
        data class Failed(val message: String) : Result
    }

    private val result = AtomicReference<Result>(Result.Pending)
    private val latch = CountDownLatch(1)
    @Volatile var owner: UmirayVpnService? = null
    val cancelled: Boolean get() = result.get() == Result.Cancelled

    private fun finish(outcome: Result) {
        if (result.compareAndSet(Result.Pending, outcome)) latch.countDown()
    }

    fun complete() = finish(Result.Complete)
    fun cancel() = finish(Result.Cancelled)
    fun fail(message: String) = finish(Result.Failed(message))

    fun await(timeoutMs: Long) {
        check(latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
            "Служба VPN не завершила операцию в срок"
        }
        when (val outcome = result.get()) {
            Result.Cancelled -> error("Подключение VPN отменено")
            is Result.Failed -> error(outcome.message)
            else -> Unit
        }
    }
}

internal class VpnCommandRequests {
    private val requestDispatchLock = Any()
    private val nextAttemptId = AtomicLong()
    private val cancelledUpToAttemptId = AtomicLong()
    private val nextRequest = AtomicLong()
    private val requests = ConcurrentHashMap<Long, VpnCommandRequest>()

    fun beginConnectAttempt(): Long = nextAttemptId.incrementAndGet()

    fun isConnectAttemptCurrent(attemptId: Long): Boolean = attemptId > cancelledUpToAttemptId.get()

    operator fun get(id: Long): VpnCommandRequest? = requests[id]

    fun cancelPendingConnections(sendStop: () -> Unit) = synchronized(requestDispatchLock) {
        cancelledUpToAttemptId.set(nextAttemptId.get())
        cancelConnectRequests()
        sendStop()
    }

    fun cancelConnectRequests(owner: UmirayVpnService? = null) {
        for (request in requests.values) {
            if (request.action == UmirayVpnService.ACTION_START && (owner == null || request.owner === owner)) {
                request.cancel()
            }
        }
    }

    fun requestAndAwait(action: String?, timeoutMs: Long, attemptId: Long?, send: (Long) -> Unit) {
        val id = nextRequest.incrementAndGet()
        val request = VpnCommandRequest(action)
        try {
            synchronized(requestDispatchLock) {
                check(attemptId == null || isConnectAttemptCurrent(attemptId)) { "Подключение VPN отменено" }
                requests[id] = request
                send(id)
            }
            request.await(timeoutMs)
        } finally {
            request.cancel()
            requests.remove(id)
        }
    }
}

/** Состояние подтверждённого сеанса сохраняется между поколениями TUN. */
internal class VpnSessionLifecycle {
    val tunnelGeneration = VpnStopGeneration()
    @Volatile var recoveringConfirmedSession = false
        private set
    private var statsOpen = false
    private var statsCheckpointed = false

    fun onStatsConnected() {
        statsOpen = true
        statsCheckpointed = false
    }

    fun onConnected(recheckPhysicalNetwork: () -> Unit = {}) {
        recoveringConfirmedSession = false
        recheckPhysicalNetwork()
    }

    fun beginRecovery() {
        recoveringConfirmedSession = statsOpen
    }

    fun shouldRetryConfirmedSession(reason: String): Boolean =
        recoveringConfirmedSession && !AlwaysOnRecoveryPolicy.isNonRetryableError(reason)

    fun stop(
        generation: Long,
        explicitStop: Boolean,
        keepForeground: Boolean,
        permissionRevoked: Boolean,
        closeTunnel: () -> Unit,
        stopStats: (explicit: Boolean) -> Unit,
        unregisterObservers: () -> Unit,
    ): Boolean {
        val claimed = tunnelGeneration.claim(generation)
        if (!claimed && tunnelGeneration.current() != 0L) return false
        val finalizeStats = explicitStop || permissionRevoked
        if (finalizeStats) recoveringConfirmedSession = false
        if (claimed) closeTunnel()
        if (statsOpen && (finalizeStats || !statsCheckpointed)) {
            statsCheckpointed = true
            if (finalizeStats) statsOpen = false
            stopStats(finalizeStats)
        }
        if (!keepForeground) unregisterObservers()
        return claimed
    }
}

internal fun canUseTunnelPlan(
    @Suppress("UNUSED_PARAMETER") fullProfile: Boolean,
    nodeId: String,
    networkKind: String,
    automatic: Boolean,
    allowed: (String, String, Boolean?) -> Boolean,
): Boolean = nodeId.isNotBlank() &&
    allowed(nodeId, networkKind, if (automatic) false else null)

internal data class TunnelProbeBinding(val generation: Long, val networkKey: String, val networkKind: String) {
    fun matches(generation: Long, networkKey: String?, networkKind: String?): Boolean =
        this.generation == generation && this.networkKey == networkKey && this.networkKind == networkKind
}

internal inline fun <T : Any> recheckPublishedPhysicalNetwork(
    isCurrent: () -> Boolean,
    findPhysicalNetwork: () -> T?,
    isTunnelNetwork: (T) -> Boolean,
    onNetworkLost: () -> Unit,
    onNetworkChanged: (T) -> Unit,
) {
    if (!isCurrent()) return
    val physical = findPhysicalNetwork()
    if (!isCurrent()) return
    if (physical == null) {
        onNetworkLost()
    } else if (!isTunnelNetwork(physical)) {
        onNetworkChanged(physical)
    }
}

/** Управляет одним экземпляром Xray и одним владельцем Android TUN. */
class UmirayVpnService : VpnService() {

    companion object {
        private const val TAG = "UmirayVpnService"
        private const val CHANNEL_ID = "umiray_vpn_channel"
        private const val NOTIFICATION_ID = 1042
        private const val VERIFY_URL = "https://speed.cloudflare.com/__down?bytes=65536"
        private val worker = Executors.newSingleThreadExecutor { task ->
            Thread(task, "umiray-vpn-lifecycle").apply { isDaemon = true }
        }
        // Резервный поток очистки тоже входит сюда, прежде чем менять TUN и состояние.
        private val lifecycleLock = Any()
        @Volatile private var sessionOwner: UmirayVpnService? = null

        private fun executeLifecycle(action: () -> Unit) {
            worker.execute { synchronized(lifecycleLock, action) }
        }

        // Владение Xray меняется только под lifecycleLock.
        private var engineOwner: UmirayVpnService? = null

        const val ACTION_START = "com.umiray.client.action.START_VPN"
        const val ACTION_STOP = "com.umiray.client.action.STOP_VPN"
        const val ACTION_RELOAD_SMART = "com.umiray.client.action.RELOAD_SMART"
        const val EXTRA_EXPECTED_GENERATION = "expected_generation"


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

        private val nextGeneration = AtomicLong()
        private val requests = VpnCommandRequests()
        private const val EXTRA_REQUEST = "request_id"

        @Volatile
        private var activeServiceInstance: UmirayVpnService? = null

        internal fun currentPhysicalNetwork(context: Context): UmirayNetworkHelper.PhysicalNetworkInfo? {
            val service = activeServiceInstance?.takeUnless { it.destroyed.get() }
            return if (service != null) service.findPhysicalNetwork()
            else UmirayNetworkHelper.findValidatedPhysicalNetwork(context)
        }

        internal fun isTunnelProbeNetworkCurrent(
            generation: Long,
            physical: UmirayNetworkHelper.PhysicalNetworkInfo? = activeServiceInstance?.findPhysicalNetwork(),
        ): Boolean = currentTunnelProbeBinding(generation, physical) != null

        internal fun currentTunnelProbeBinding(
            generation: Long,
            physical: UmirayNetworkHelper.PhysicalNetworkInfo?,
        ): TunnelProbeBinding? {
            val service = activeServiceInstance ?: return null
            val tunnel = service.tunnel ?: return null
            return tunnel.probeBinding.takeIf {
                it.matches(generation, physical?.networkKey, physical?.networkKind) &&
                service.sessionGen.get() == generation && !tunnel.token.isCancelled() &&
                !service.explicitStopRequested.get() && !service.destroyed.get() && !service.revoked.get()
            }
        }

        internal fun reloadSmartPolicy() {
            activeServiceInstance?.queueSmartPolicyReload()
        }

        // Android exposes Always-on for the live service, without access to secure settings.
        fun systemAlwaysOn(): Boolean? =
            activeServiceInstance?.takeUnless { it.destroyed.get() }?.isAlwaysOn()

        fun systemLockdown(): Boolean? =
            activeServiceInstance?.takeUnless { it.destroyed.get() }?.let {
                runCatching { it.isLockdownEnabled }.getOrNull()
            }

        internal fun tileState(): VpnTileState =
            activeServiceInstance?.tileState ?: VpnTileState.DISCONNECTED

        internal fun reportedState(): VpnTileState =
            if (activeServiceInstance?.waitingForAllowedNode == true) VpnTileState.DISCONNECTED else tileState()

        @Volatile
        internal var onTileStateChanged: ((VpnTileState) -> Unit)? = null

        fun beginConnectAttempt(): Long = requests.beginConnectAttempt()

        fun isConnectAttemptCurrent(attemptId: Long): Boolean = requests.isConnectAttemptCurrent(attemptId)

        fun cancelPendingConnections(sendStop: () -> Unit) = requests.cancelPendingConnections {
            sendStop()
            activeServiceInstance?.explicitStopRequested?.set(true)
        }

        fun refreshRelayChainFromCache() {
            activeServiceInstance?.refreshRelayFromSavedDnsState()
        }

        fun applyDirectDnsFromCache(generation: Long, networkKey: String) {
            activeServiceInstance?.queueDirectDnsApply(generation, networkKey)
        }

        fun onManualNodeSwitched(generation: Long, nodeId: String, label: String) {
            val service = activeServiceInstance ?: return
            if (service.publishedGeneration == generation && isPublishedSession(generation)) {
                service.handleLiveActiveNodeChanged(nodeId, label, reason = "manual")
            }
        }

        fun isSmartSessionAlive(generation: Long): Boolean {
            val service = activeServiceInstance ?: return false
            return !service.destroyed.get() && !service.explicitStopRequested.get() &&
                !service.revoked.get() && service.sessionGen.get() == generation &&
                UmiraySessionAuth.current()?.generation == generation &&
                XrayBridge.running(generation)
        }

        internal fun usesFullProfile(generation: Long): Boolean =
            activeServiceInstance?.let { it.sessionGen.get() == generation && it.activeFullProfile } == true

        fun isPublishedSession(generation: Long): Boolean =
            isRunning.get() && activeServiceInstance?.publishedGeneration == generation &&
                isSmartSessionAlive(generation)

        internal fun isPublishedSessionStopping(generation: Long): Boolean =
            activeServiceInstance?.let {
                it.publishedGeneration == generation && it.explicitStopRequested.get()
            } == true

        /** Каждый вызов ждёт именно свою команду, включая восстановление после ошибки запуска. */
        fun requestAndAwait(intent: Intent, timeoutMs: Long, attemptId: Long? = null, send: (Intent) -> Unit) =
            requests.requestAndAwait(intent.action, timeoutMs, attemptId) { id ->
                send(intent.putExtra(EXTRA_REQUEST, id))
            }
    }

    private data class TunnelPlan(
        val baseJson: String,
        val mixedPort: Int,
        val rulesetsMaterialized: Boolean,
        val nodeId: String,
        val nodeLabel: String,
        val nodeTag: String,
        val nodeRevision: String?,
        val ipv6: Boolean,
        val mtu: Int,
        val fullProfile: Boolean,
        val profileTarget: JSONObject?,
        val adblockEnabled: Boolean,
        val defaultDirect: Boolean,
        val vpnPackages: List<String>,
        val excludedPackages: List<String>,
        val bootstrapExpectedRevision: Long? = null,
    )

    private data class LastGoodSession(
        val plan: TunnelPlan,
        val configSha: String,
        val creds: SessionCredentials,
        val pinnedRulesets: PinnedRulesetGeneration,
    )

    private data class PreparedTunnel(
        val plan: TunnelPlan,
        val physical: UmirayNetworkHelper.PhysicalNetworkInfo,
        val creds: SessionCredentials,
        val config: AndroidConfigPatchOutput,
        val relay: XrayDnsRelay,
        val proxyDns: ProxyDnsFailoverRelay,
        val token: DnsCancelToken,
        val pinnedRulesets: PinnedRulesetGeneration,
    ) {
        val probeBinding = TunnelProbeBinding(creds.generation, physical.networkKey, physical.networkKind)

        fun close() {
            token.cancel()
            relay.close()
            proxyDns.close()
        }
    }

    private class TunnelFailure(val code: String, val display: String) : IllegalStateException(code)

    private fun daemonFactory(prefix: String): ThreadFactory {
        val idx = AtomicInteger(0)
        return ThreadFactory { r ->
            Thread(r, "$prefix-${idx.incrementAndGet()}").apply { isDaemon = true }
        }
    }

    private val dnsExecutor = Executors.newFixedThreadPool(4, daemonFactory("umiray-vpn-dns"))
    private val networkScheduler = Executors.newSingleThreadScheduledExecutor(daemonFactory("umiray-vpn-network"))
    private val smartScheduler = Executors.newSingleThreadScheduledExecutor(daemonFactory("umiray-vpn-smart"))

    private val sessionGen = AtomicLong(0L)
    @Volatile private var publishedGeneration = 0L
    @Volatile private var waitingForAllowedNodeOn: String? = null
    private val waitingForAllowedNode: Boolean get() = waitingForAllowedNodeOn != null
    @Volatile private var lastDiagNetKey: String = ""
    @Volatile private var lastDiagNetMeta: String = ""

    private val lifecycle = VpnSessionLifecycle()
    private val stopGeneration = lifecycle.tunnelGeneration
    private val commandLock = Any()
    private val observersLock = Any()
    @Volatile private var tileState = VpnTileState.DISCONNECTED
    private val destroyed = AtomicBoolean(false)
    private val revoked = AtomicBoolean(false)
    private val cleanupStarted = AtomicBoolean(false)
    private val explicitStopRequested = AtomicBoolean(false)
    private val statePublishLock = Any()
    private val activeCancelToken = AtomicReference(DnsCancelToken())

    @Volatile private var proxyDnsRelay: ProxyDnsFailoverRelay? = null
    @Volatile private var activePinnedManifestSha256: String? = null
    private var bgTask: ScheduledFuture<*>? = null
    private var progressWatchTask: ScheduledFuture<*>? = null
    private var netDebounceTask: ScheduledFuture<*>? = null
    private var netDebounceGeneration: Long = 0L
    private var networkLossRecheckTask: ScheduledFuture<*>? = null
    private val physicalNetworkLosses = PhysicalNetworkLosses()
    private var dnsMaintenanceTask: ScheduledFuture<*>? = null
    private var alwaysOnRetryTask: ScheduledFuture<*>? = null
    private val alwaysOnRetryAttempt = AtomicInteger(0)
    @Volatile private var lastStartTrigger = AlwaysOnRecoveryPolicy.TunnelStartTrigger.USER_ACTION
    @Volatile private var lastDirectFallbackRefreshMs: Long = 0L
    @Volatile private var tunnel: PreparedTunnel? = null
    private var tunPfd: ParcelFileDescriptor? = null
    @Volatile private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null
    private var lastGood: LastGoodSession? = null

    @Volatile
    private var defaultNetwork: Network? = null

    @Volatile
    private var activeNodeLabel: String = "Umiray"

    @Volatile
    private var lastNetworkKey: String = ""

    @Volatile
    private var lastAppliedProxyDnsLabel: String = ""

    @Volatile
    private var lastAppliedDirectDnsLabel: String = ""

    @Volatile
    private var activeFullProfile: Boolean = false

    @Volatile
    private var packageReceiverRegistered = false

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val pkg = intent.data?.schemeSpecificPart ?: return
            val observation = synchronized(statePublishLock) { lastGood } ?: return
            if (pkg !in observation.plan.vpnPackages && pkg !in observation.plan.excludedPackages) return
            executeLifecycle {
                val current = synchronized(statePublishLock) { lastGood } ?: return@executeLifecycle
                if (isPublishedSession(current.creds.generation) &&
                    (pkg in current.plan.vpnPackages || pkg in current.plan.excludedPackages)
                ) {
                    startOrReloadTunnelInternal(isReload = true, reloadReason = "packages_changed", reuseConfirmedPlan = true)
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        activeServiceInstance = this
        SmartDevDiagnostics.initProcess(applicationContext, "service_create")
        ensureNotificationChannel()
        UmiraySmartEngine.onProgressWatchChanged = { enabled ->
            syncProgressWatcher(enabled)
        }
        UmiraySmartEngine.onRecoveryFailed = { generation, reason ->
            executeLifecycle {
                if (isPublishedSession(generation)) {
                    val physical = findPhysicalNetwork()
                    if (physical != null && physical.networkKey != lastNetworkKey) {
                        // Наблюдатель сети сам подготовит новый туннель.
                        return@executeLifecycle
                    }
                    val plan = synchronized(statePublishLock) { lastGood?.plan }
                    if (physical != null && plan != null && !planAllowed(plan, physical, rollback = true)) {
                        startOrReloadTunnelInternal(isReload = true, reloadReason = "lte_filter")
                        return@executeLifecycle
                    }
                    val trigger = lastStartTrigger
                    if (physical == null) {
                        lifecycle.beginRecovery()
                    }
                    if (lifecycle.shouldRetryConfirmedSession(reason) ||
                        shouldRetryColdStart(trigger, hasPendingUserRequest = false, reason = reason)
                    ) {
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
            if (activeServiceInstance === this && isPublishedSession(publishedGeneration)) {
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
    private fun cancelActiveSessionOperations(explicit: Boolean = false): Long = synchronized(commandLock) {
        if (explicit) explicitStopRequested.set(true)
        sessionGen.set(nextGeneration.incrementAndGet())
        activeCancelToken.getAndSet(DnsCancelToken()).cancel()
        val generation = stopGeneration.current()
        if (sessionOwner === this) {
            UmiraySessionAuth.current()?.takeIf { it.generation == generation }?.revoked?.cancel()
            UmiraySmartEngine.cancelAllActiveProbes()
        }
        cancelBackgroundSmartMonitor()
        cancelProgressWatcher()
        cancelNetDebounce()
        cancelDnsMaintenance()
        cancelAlwaysOnRetry()
        generation
    }

    private fun updateTileState(state: VpnTileState) {
        synchronized(commandLock) {
            if (state != VpnTileState.DISCONNECTED && (destroyed.get() || explicitStopRequested.get())) return
            if (tileState == state) return
            tileState = state
        }
        UmirayTileService.requestSync(applicationContext)
        runCatching { onTileStateChanged?.invoke(reportedState()) }
    }

    private fun handleLiveActiveNodeChanged(newId: String, newName: String, reason: String) {
        val prevId = currentActiveNodeId
        if (newId.isNotBlank()) currentActiveNodeId = newId
        if (newName.isNotBlank()) activeNodeLabel = newName
        synchronized(statePublishLock) {
            val prev = lastGood
            if (prev != null && !prev.plan.fullProfile && newId.isNotBlank() && prev.plan.nodeId != newId) {
                val plan = prev.plan.copy(nodeId = newId, nodeTag = "node_$newId", nodeLabel = activeNodeLabel, nodeRevision = null)
                lastGood = prev.copy(plan = plan)
                runCatching {
                    publishConnectedStateIfCurrent(prev.creds.generation, plan.mixedPort,
                        prev.configSha, plan.rulesetsMaterialized, prev.creds)
                }.onFailure { Log.w(TAG, "Не удалось опубликовать смену выхода Xray") }
            }
        }
        if (newId.isNotBlank()) {
            UmiraySessionStore.onNodeSwitched(applicationContext, newId, activeNodeLabel, reason)
            UmiraySessionStore.updateCachedActiveNode(applicationContext, newId)
        }
        if (isRunning.get() && !destroyed.get()) {
            runCatching { promoteForeground("Подключено · $activeNodeLabel") }
        }
        if (newId.isNotBlank() && newId != prevId && isRunning.get() && !destroyed.get()) {
            val gen = sessionGen.get()
            refreshRelayFromSavedDnsState()
            scheduleProxyDnsRefresh(gen, lastNetworkKey, newId, reason)
        }
    }

    fun refreshRelayFromSavedDnsState() {
        val relay = proxyDnsRelay ?: return
        val chain = UmirayDnsEngine.buildProxyRelayChain(
            UmirayDnsEngine.loadState(applicationContext), lastNetworkKey, currentActiveNodeId, activeAdblockEnabled,
        )
        relay.updateChain(chain)
        val status = relay.currentStatus()
        activeAdblockDnsDegraded = status.adblockDegraded
        lastAppliedProxyDnsLabel = status.activeServerLabel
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
                        "AdBlock: фильтрующие Proxy DNS не ответили на ($netKey / $nodeId) — сохранены локальные правила и обычный Proxy DNS через VPN"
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
        val observed = sessionGen.get()
        cancelAlwaysOnRetry()
        val attempt = alwaysOnRetryAttempt.getAndIncrement()
        val delayMs = AlwaysOnRecoveryPolicy.retryDelayMs(attempt)
        val statusText = if (reason == "no_physical_network") {
            "Ожидание сети..."
        } else {
            "Повторное подключение..."
        }
        updateTileState(VpnTileState.RECOVERING)
        runCatching { promoteForeground(statusText) }
        Log.w(TAG, "Always-on/STICKY retry #${attempt + 1} in ${delayMs}ms (trigger=${trigger.diagReason}, alwaysOn=${isSystemAlwaysOnSafe()}, lockdown=${isSystemLockdownSafe()}, reason=$reason)")
        UmiraySmartEngine.appendLog(
            applicationContext,
            "vpn",
            "повтор запуска #${attempt + 1} через ${delayMs / 1000} с (${trigger.diagReason}): $reason",
        )
        try {
            alwaysOnRetryTask = networkScheduler.schedule({
                if (destroyed.get() || explicitStopRequested.get() || isRunning.get()) return@schedule
                try {
                    executeLifecycle { retryTunnelIfCurrent(observed, trigger) }
                } catch (_: java.util.concurrent.RejectedExecutionException) {
                }
            }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: java.util.concurrent.RejectedExecutionException) {
        }
    }

    private fun retryTunnelIfCurrent(observed: Long, trigger: AlwaysOnRecoveryPolicy.TunnelStartTrigger) {
        if (destroyed.get() || explicitStopRequested.get() || isRunning.get() || sessionGen.get() != observed) return
        startOrReloadTunnelInternal(
            isReload = false,
            trigger = trigger,
            reuseConfirmedPlan = lifecycle.recoveringConfirmedSession && !waitingForAllowedNode,
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        val requestId = intent?.getLongExtra(EXTRA_REQUEST, 0L) ?: 0L
        val request = requests[requestId]
        request?.owner = this
        val hasPendingRequest = request != null && !request.cancelled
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
                requests.cancelConnectRequests(this)
                val generation = cancelActiveSessionOperations(explicit = true)
                spawnGuaranteedCleanup(generation, explicitStop = true) {
                    stopSelfResult(startId)
                    request?.complete()
                }
                return decision.stickyMode
            }
            AlwaysOnRecoveryPolicy.StartCommand.RELOAD_SMART -> {
                queueSmartPolicyReload()
                UmiraySubUpdateJobService.syncSchedule(applicationContext)
                return if (waitingForAllowedNode) START_STICKY else decision.stickyMode
            }
            AlwaysOnRecoveryPolicy.StartCommand.START_TUNNEL -> {
                val expectedGen = intent?.getLongExtra(EXTRA_EXPECTED_GENERATION, 0L) ?: 0L
                // Android 14+ требует вызвать startForeground сразу при старте foreground service.
                val queuedGen = synchronized(commandLock) {
                    val staleReload = expectedGen > 0L &&
                        (explicitStopRequested.get() || !isPublishedSession(expectedGen))
                    if (destroyed.get() || revoked.get() || staleReload ||
                        (requestId != 0L && (request == null || request.cancelled))
                    ) null
                    else {
                        explicitStopRequested.set(false)
                        sessionGen.get()
                    }
                }
                val alreadyRunning = sessionOwner === this && isRunning.get() && !destroyed.get()
                if (queuedGen != null) {
                    lastStartTrigger = decision.trigger
                    cancelAlwaysOnRetry()
                    alwaysOnRetryAttempt.set(0)
                }
                try {
                    promoteForeground(if (alreadyRunning) "Подключено · $activeNodeLabel" else "Подключение...")
                } catch (_: RuntimeException) {
                    val generation = cancelActiveSessionOperations(explicit = true)
                    val message = "Android не разрешил запустить службу VPN"
                    request?.fail(message)
                    updateTileState(VpnTileState.DISCONNECTED)
                    spawnGuaranteedCleanup(generation, explicitStop = true) { publishErrorState(message) }
                    stopSelfResult(startId)
                    return START_NOT_STICKY
                }

                if (queuedGen == null) {
                    if (expectedGen > 0L) request?.cancel() else request?.complete()
                    if (stopGeneration.current() == 0L) stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                if (alreadyRunning && decision.trigger.isSystemOrAlwaysOn && !hasPendingRequest) {
                    request?.complete()
                    return decision.stickyMode
                }
                if (!alreadyRunning) updateTileState(VpnTileState.CONNECTING)

                executeLifecycle {
                    try {
                        val reloadStillValid = expectedGen <= 0L ||
                            (!explicitStopRequested.get() && isPublishedSession(expectedGen))
                        if (queuedGen == sessionGen.get() && reloadStillValid &&
                            request?.cancelled != true && !destroyed.get()
                        ) {
                            startOrReloadTunnelInternal(
                                isReload = sessionOwner === this && isRunning.get(),
                                reloadReason = "service_request",
                                trigger = decision.trigger,
                                hasPendingUserRequest = hasPendingRequest,
                            )
                        } else if (!reloadStillValid) {
                            request?.cancel()
                        }
                    } finally {
                        request?.complete()
                    }
                }
                return decision.stickyMode
            }
        }
    }

    private fun queueSmartPolicyReload() {
        executeLifecycle {
            if (activeServiceInstance !== this || destroyed.get() || explicitStopRequested.get()) return@executeLifecycle
            val generation = sessionGen.get()
            if (waitingForAllowedNode) {
                retryTunnelIfCurrent(generation, lastStartTrigger)
                return@executeLifecycle
            }
            if (!isPublishedSession(generation)) return@executeLifecycle
            val needsReload = UmiraySmartEngine.withSwitchLock {
                val physical = findPhysicalNetwork()
                val activeTunnel = tunnel?.takeIf { it.creds.generation == generation } ?: return@executeLifecycle
                val plan = synchronized(statePublishLock) { lastGood?.plan } ?: return@executeLifecycle
                val allowed = planAllowed(plan, activeTunnel.physical) &&
                    (physical == null || planAllowed(plan, physical))
                if (!allowed) activeTunnel.token.cancel()
                !allowed
            }
            if (needsReload) {
                startOrReloadTunnelInternal(isReload = true, reloadReason = "lte_filter")
                return@executeLifecycle
            }
            scheduleBackgroundSmartMonitor(generation)
            val state = UmiraySmartEngine.getSmartState(applicationContext)
            syncProgressWatcher(state.optBoolean("progress_watch_enabled", false))
        }
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // При свайпе приложения из Recents фиксируем свежий чекпоинт трафика без фоновых таймеров.
        if (isRunning.get() && !destroyed.get()) {
            try {
                networkScheduler.execute {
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
        revoked.set(true)
        val generation = cancelActiveSessionOperations(explicit = true)
        requests.cancelConnectRequests(this)
        unregisterNetworkObservers()
        runCatching {
            SmartDevDiagnostics.recordVpnState(applicationContext, sessionGen.get(), "revoked", currentActiveNodeId)
        }
        spawnGuaranteedCleanup(generation, explicitStop = true) { stopSelf() }
        super.onRevoke()
    }

    override fun onDestroy() {
        Log.i(TAG, "onDestroy")
        destroyed.set(true)
        unregisterNetworkObservers()
        requests.cancelConnectRequests(this)
        val generation = cancelActiveSessionOperations()
        if (activeServiceInstance === this) {
            activeServiceInstance = null
            UmiraySmartEngine.onProgressWatchChanged = null
            UmiraySmartEngine.onActiveNodeSwitched = null
            UmiraySmartEngine.onRecoveryFailed = null
            UmirayDnsEngine.onDirectFallbackOccurred = null
        }
        spawnGuaranteedCleanup(generation, shutdownPools = true) {
            updateTileState(VpnTileState.DISCONNECTED)
        }
        super.onDestroy()
    }

    private fun spawnGuaranteedCleanup(
        generation: Long,
        explicitStop: Boolean = false,
        shutdownPools: Boolean = false,
        afterCleanup: () -> Unit = {},
    ) {
        if (shutdownPools && !cleanupStarted.compareAndSet(false, true)) return
        val cleanup = {
            try {
                val permissionRevoked = shutdownPools &&
                    runCatching { prepare(this) != null }.getOrDefault(false)
                stopTunnelInternal(
                    generation,
                    explicitStop = explicitStop || explicitStopRequested.get(),
                    permissionRevoked = permissionRevoked,
                )
            } finally {
                if (shutdownPools) {
                    networkScheduler.shutdownNow()
                    smartScheduler.shutdownNow()
                    dnsExecutor.shutdownNow()
                }
                afterCleanup()
            }
        }
        try {
            executeLifecycle(cleanup)
        } catch (_: RejectedExecutionException) {
            daemonFactory("umiray-vpn-cleanup").newThread {
                synchronized(lifecycleLock, cleanup)
            }.start()
        }
    }

    private fun scheduleBackgroundSmartMonitor(gen: Long) {
        cancelBackgroundSmartMonitor()
        if (activeFullProfile) return
        val settings = UmiraySmartEngine.loadSettings(applicationContext)
        if (!settings.autoCheckEnabled || settings.intervalMin <= 0) {
            cancelProgressWatcher()
            return
        }
        val periodMin = settings.intervalMin.toLong().coerceIn(1L, 60L)
        val uid = Process.myUid()
        val pm = getSystemService(PowerManager::class.java)
        var lastSent = TrafficStats.getUidTxBytes(uid)
        bgTask = smartScheduler.scheduleWithFixedDelay(
            {
                UmiraySmartEngine.healthExecutor.execute {
                    if (sessionGen.get() != gen || !isRunning.get()) return@execute
                    try {
                        val sent = TrafficStats.getUidTxBytes(uid)
                        if (!SmartTrafficGate.allowScheduled(lastSent, sent, pm?.isDeviceIdleMode == true)) {
                            return@execute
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
        if (!UmiraySmartEngine.PASSIVE_STALL_WATCHER_ENABLED ||
            destroyed.get() || activeFullProfile || !enabled || !isRunning.get()
        ) {
            cancelProgressWatcher()
            return
        }
        if (progressWatchTask != null) return
        val gen = sessionGen.get()
        progressWatchTask = smartScheduler.scheduleWithFixedDelay(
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
            executeLifecycle {
                if (!isPublishedSession(gen) || lastNetworkKey != netKey) return@executeLifecycle
                val physical = findPhysicalNetwork() ?: return@executeLifecycle
                if (physical.networkKey != netKey || !physical.isValidated) return@executeLifecycle
                val state = UmirayDnsEngine.loadState(applicationContext)
                val current = UmirayDnsEngine.validDirectWinner(state, netKey, physical.networkKind)
                lastAppliedDirectDnsLabel = current?.label ?: "Системный DNS"
                if (refreshProxyOnNetworkChange && currentActiveNodeId.isNotBlank()) {
                    scheduleProxyDnsRefresh(gen, netKey, currentActiveNodeId, "network_change")
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            // The session was destroyed before the request could enter the worker.
        }
    }

    private fun scheduleDnsMaintenance(gen: Long) {
        cancelDnsMaintenance()
        dnsMaintenanceTask = networkScheduler.scheduleWithFixedDelay(
            {
                if (sessionGen.get() != gen || !isRunning.get() || destroyed.get()) return@scheduleWithFixedDelay
                val phys = findPhysicalNetwork() ?: return@scheduleWithFixedDelay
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

    private fun cancelNetDebounce() = synchronized(observersLock) {
        try {
            netDebounceTask?.cancel(false)
        } catch (_: Exception) {
        }
        netDebounceTask = null
        netDebounceGeneration = 0L
    }

    private fun planAllowed(
        plan: TunnelPlan,
        physical: UmirayNetworkHelper.PhysicalNetworkInfo,
        rollback: Boolean = false,
    ): Boolean = canUseTunnelPlan(plan.fullProfile, plan.nodeId, physical.networkKind, rollback) { id, kind, manual ->
        smartNodeAllowed(id, kind, manual)
    }

    private fun compileTunnelPlan(physical: UmirayNetworkHelper.PhysicalNetworkInfo): TunnelPlan {
        val request = JSONObject().put("network_kind", physical.networkKind)
        val response = JSONObject(UmirayNative.invoke("internal_smart_bootstrap_target", request.toString()))
        if (!response.optBoolean("ok")) {
            val error = response.optString("error", "Не удалось собрать конфигурацию Xray")
            throw when (error) {
                "no_eligible_nodes" -> TunnelFailure(error, "Ожидание сети с доступными серверами")
                "node_selection_required" -> TunnelFailure(error, "Требуется выбор сервера")
                else -> TunnelFailure("config_compile", error)
            }
        }
        val data = response.getJSONObject("data")
        val inverted = data.optBoolean("default_direct")
        return TunnelPlan(
            baseJson = data.getString("config_json"),
            mixedPort = data.optInt("mixed_port", 2080),
            rulesetsMaterialized = data.optBoolean("rulesets_materialized"),
            nodeId = data.optString("active_node_id").takeUnless { it == "null" }.orEmpty(),
            nodeLabel = data.optString("active_node_label", "Xray"),
            nodeTag = data.optString("active_node_tag").takeUnless { it == "null" }.orEmpty(),
            nodeRevision = data.optString("active_node_revision").takeIf { it.toULongOrNull() != null },
            ipv6 = data.optBoolean("ipv6"),
            mtu = data.optInt("mtu", 1500),
            fullProfile = data.optBoolean("full_profile"),
            profileTarget = data.optJSONObject("profile_target"),
            adblockEnabled = data.optBoolean("adblock_enabled"),
            defaultDirect = inverted,
            vpnPackages = if (inverted) readAppsJson("vpn_apps.json") else emptyList(),
            excludedPackages = if (inverted) emptyList() else readAppsJson("excluded_apps.json"),
            bootstrapExpectedRevision = data.optLong("bootstrap_expected_revision", -1L).takeIf { it >= 0L },
        )
    }

    private fun readAppsJson(name: String): List<String> {
        val file = File(filesDir, name)
        if (!file.isFile) return emptyList()
        return JSONArray(file.readText()).strings().map(String::trim).filter(String::isNotEmpty).distinct()
    }

    private fun appUid(pkg: String): Int? =
        try {
            packageManager.getPackageUid(pkg, PackageManager.PackageInfoFlags.of(0))
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }

    private fun prepareTunnel(
        plan: TunnelPlan,
        physical: UmirayNetworkHelper.PhysicalNetworkInfo,
        pinnedOverride: PinnedRulesetGeneration? = null,
    ): PreparedTunnel {
        val generation = nextGeneration.incrementAndGet()
        val creds = UmiraySessionAuth.generate(generation, fullProfile = plan.fullProfile)
        val token = DnsCancelToken()
        val dnsState = UmirayDnsEngine.loadState(applicationContext)
        val proxyDns = ProxyDnsFailoverRelay(
            initialChain = UmirayDnsEngine.buildProxyRelayChain(
                dnsState, physical.networkKey, plan.nodeId, plan.adblockEnabled,
            ),
            transport = { candidate, query, timeout, cancel ->
                if (!XrayBridge.running(generation)) null else UmirayDnsEngine.exchangeDoHViaProxyPort(
                    candidate, query, timeout, creds.dnsInPort, creds, cancel,
                )
            },
            onStatusChanged = { status ->
                if (sessionGen.get() == generation) {
                    activeAdblockDnsDegraded = status.adblockDegraded
                    lastAppliedProxyDnsLabel = status.activeServerLabel
                    if (status.lastEvent.isNotBlank()) {
                        UmiraySmartEngine.appendLog(applicationContext, "dns", status.lastEvent)
                    }
                }
            },
        )
        lateinit var config: AndroidConfigPatchOutput
        var pendingRelay: XrayDnsRelay? = null
        try {
            val relay = XrayDnsRelay(creds.proxyUser, creds.proxyPass, token) { path, query, request ->
                if (path == XrayDnsRelay.BOOTSTRAP_TARGET) {
                    UmirayDnsEngine.resolveBootstrap(query, physical.network, request)
                } else {
                    val domain = DnsPacketCodec.queryName(query)
                    if (domain == null) null else when (if (path == XrayDnsRelay.PROXY_TARGET) {
                        XrayDnsPath.PROXY
                    } else {
                        config.dnsPolicy.path(domain)
                    }) {
                        XrayDnsPath.BLOCK -> DnsPacketCodec.buildError(query, 3)
                        XrayDnsPath.PROXY -> proxyDns.resolveQuery(query, request)
                        XrayDnsPath.DIRECT -> UmirayDnsEngine.resolveDirectWithFallback(
                            applicationContext, query, physical.network, request,
                            physical.networkKey, physical.networkKind,
                        )
                    }
                }
            }
            pendingRelay = relay
            val lastGoodPinnedSha = synchronized(statePublishLock) { lastGood?.pinnedRulesets?.manifestSha256 }
            val keepPinned = setOfNotNull(activePinnedManifestSha256, lastGoodPinnedSha)
            val pinned = if (pinnedOverride != null && RulesetStore.verifyPinnedGeneration(pinnedOverride)) {
                pinnedOverride
            } else {
                try {
                    RulesetStore.pinActiveGeneration(rulesetsDir(), rulesetSessionsRoot(), keepPinned)
                } catch (_: Exception) {
                    throw TunnelFailure("rulesets", "Не удалось закрепить проверенные правила")
                }
            }
            val geoSiteIndex = runCatching {
                val snapshot = GeoSiteCache.load(pinned.dir)
                check(snapshot.manifestSha256 == pinned.manifestSha256) {
                    "Pinned ruleset generation mismatch"
                }
                snapshot.index
            }.onFailure {
                Log.w(TAG, "Не удалось загрузить кэш geosite.dat: ${it.message}")
            }.getOrNull()
            val geoSiteResolver: (String) -> List<String>? = { tag -> geoSiteIndex?.get(tag) }
            val vpnUids = plan.vpnPackages.asSequence().filter { it != packageName }.mapNotNull(::appUid).toSortedSet()
            config = try {
                UmirayConfigPatcher.patchConfig(AndroidConfigPatchInput(
                    baseConfigJson = plan.baseJson,
                    generation = generation,
                    activeNodeTag = plan.nodeTag,
                    mtu = plan.mtu,
                    fullProfile = plan.fullProfile,
                    profileTarget = plan.profileTarget,
                    adblockEnabled = plan.adblockEnabled,
                    defaultDirect = plan.defaultDirect,
                    vpnUids = vpnUids,
                    mixedPort = plan.mixedPort,
                    proxyUser = creds.proxyUser,
                    proxyPass = creds.proxyPass,
                    dnsRelayPort = relay.port,
                    probePort = creds.probePort,
                    dnsInPort = creds.dnsInPort,
                    verifyPort = creds.verifyPort,
                    geoSiteResolver = geoSiteResolver,
                ))
            } catch (e: IllegalArgumentException) {
                throw TunnelFailure("config_policy", e.message ?: "Не удалось применить правила Xray")
            }
            try {
                XrayBridge.validate(config.configJson, pinned.dir.absolutePath)
            } catch (_: Exception) {
                throw TunnelFailure("config_validation", "Xray отклонил конфигурацию")
            }
            return PreparedTunnel(plan, physical, creds, config, relay, proxyDns, token, pinned)
        } catch (e: Exception) {
            pendingRelay?.close()
            proxyDns.close()
            token.cancel()
            throw e
        }
    }

    private fun rulesetsDir() = File(applicationContext.filesDir, "rulesets").apply { mkdirs() }

    private fun rulesetSessionsRoot() = File(applicationContext.filesDir, "rulesets.sessions")

    private fun establish(plan: TunnelPlan, physical: Network): ParcelFileDescriptor {
        if (prepare(this) != null) {
            throw TunnelFailure("permission", "Нет системного разрешения Android VPN (VpnService.prepare)")
        }
        val builder = Builder()
            .setSession("Umiray")
            .setMtu(plan.mtu)
            .setBlocking(false)
            .setMetered(false)
            .setUnderlyingNetworks(arrayOf(physical))
            .addAddress(UmirayConfigPatcher.TUN_V4, 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer(UmirayConfigPatcher.DNS_V4)
        if (plan.ipv6) {
            builder.addAddress(UmirayConfigPatcher.TUN_V6, 126)
                .addRoute("::", 0)
                .addDnsServer(UmirayConfigPatcher.DNS_V6)
        }
        builder.addDisallowedApplication(packageName)

        val excluded = plan.excludedPackages.toSet()
        for (pkg in excluded) {
            if (pkg == packageName) continue
            val uid = appUid(pkg) ?: continue
            val shared = packageManager.getPackagesForUid(uid)?.toSet().orEmpty()
            if (shared.isEmpty() || !excluded.containsAll(shared)) {
                throw TunnelFailure("shared_uid", "Исключение VPN затрагивает другое приложение с общим UID")
            }
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                // Удалённое после чтения UID приложение остаётся под VPN при переустановке.
            }
        }
        return builder.establish() ?: throw TunnelFailure("tun_establish", "Android не создал TUN")
    }

    private fun protectAndBind(fd: Int, physical: Network): Boolean {
        if (!protect(fd)) return false
        // Android привязывает сам сокет. Дубликат нужен только для доступа к FileDescriptor.
        return runCatching { ParcelFileDescriptor.fromFd(fd).use { physical.bindSocket(it.fileDescriptor) } }.isSuccess
    }

    private fun connectionOwner(network: String, src: String, srcPort: Int, dst: String, dstPort: Int): Int {
        val protocol = when (network) {
            "tcp" -> OsConstants.IPPROTO_TCP
            "udp" -> OsConstants.IPPROTO_UDP
            else -> return UmirayConfigPatcher.UNKNOWN_UID
        }
        val local = runCatching { android.net.InetAddresses.parseNumericAddress(src) }.getOrNull()
            ?: return UmirayConfigPatcher.UNKNOWN_UID
        val remote = runCatching { android.net.InetAddresses.parseNumericAddress(dst) }.getOrNull()
            ?: return UmirayConfigPatcher.UNKNOWN_UID
        return runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            cm.getConnectionOwnerUid(protocol, InetSocketAddress(local, srcPort), InetSocketAddress(remote, dstPort))
        }.getOrDefault(UmirayConfigPatcher.UNKNOWN_UID).takeIf { it >= 0 } ?: UmirayConfigPatcher.UNKNOWN_UID
    }

    private fun stopCore() {
        if (engineOwner === this) {
            runCatching { XrayBridge.stop() }.onFailure { Log.w(TAG, "Xray stop failed") }
            engineOwner = null
        }
        tunnel?.let {
            if (UmiraySessionAuth.current()?.generation == it.creds.generation) UmiraySessionAuth.setActive(null)
            runCatching { it.close() }.onFailure { Log.w(TAG, "DNS relay close failed") }
        }
        tunnel = null
        proxyDnsRelay = null
        activePinnedManifestSha256 = null
    }

    private fun closeTun() {
        runCatching { tunPfd?.close() }
        tunPfd = null
    }

    private fun networkChanged(physical: UmirayNetworkHelper.PhysicalNetworkInfo): Boolean =
        findPhysicalNetwork()?.networkKey != physical.networkKey

    private fun verifyFullProfile(creds: SessionCredentials, cancelled: () -> Boolean): Boolean {
        val probe = UmiraySessionAuth.httpsDetailedProbeViaProxy(
            urlStr = VERIFY_URL,
            targetBytes = 65_536,
            expectedStatuses = 200..200,
            totalTimeoutMs = 15_000,
            maxIdleTimeoutMs = 5_000,
            proxyPortOverride = creds.verifyPort,
            credsOverride = creds,
            isCancelled = cancelled,
        )
        return probe.verified && probe.bytesRead == 65_536 && !cancelled()
    }

    private fun activateTunnel(
        prepared: PreparedTunnel, allowStartupSmart: Boolean, rollback: Boolean = false,
    ): TunnelPlan {
        val plan = prepared.plan
        val physical = prepared.physical
        val creds = prepared.creds
        val generation = creds.generation
        val token = prepared.token
        val wasCancelled = { destroyed.get() || explicitStopRequested.get() ||
            sessionGen.get() != generation || token.isCancelled() || networkChanged(physical) }

        if (wasCancelled()) throw TunnelFailure("network_changed", "Физическая сеть изменилась")
        if (!planAllowed(plan, physical, rollback)) {
            throw TunnelFailure("node_selection_required", "Требуется выбор сервера")
        }
        stopCore()
        tunnel = prepared
        activePinnedManifestSha256 = prepared.pinnedRulesets.manifestSha256
        proxyDnsRelay = prepared.proxyDns
        defaultNetwork = physical.network
        lastNetworkKey = physical.networkKey
        activeFullProfile = plan.fullProfile
        UmiraySmartEngine.syncNetworkState(applicationContext, physical)
        prepared.relay.start()

        val descriptor = establish(plan, physical.network)
        val previousDescriptor = tunPfd
        tunPfd = descriptor
        runCatching { previousDescriptor?.close() }
        val protectFailed = AtomicBoolean(false)
        engineOwner = this
        try {
            XrayBridge.start(prepared.config.configJson, prepared.pinnedRulesets.dir.absolutePath, descriptor.fd, generation,
                { fd ->
                    val allowed = sessionGen.get() == generation && !token.isCancelled() &&
                        protectAndBind(fd, physical.network)
                    if (!allowed) protectFailed.set(true)
                    allowed
                },
                ::connectionOwner,
            )
        } catch (_: Exception) {
            throw TunnelFailure(if (protectFailed.get()) "socket_protect" else "xray_start", "Не удалось запустить Xray")
        }
        if (!XrayBridge.running(generation) || protectFailed.get()) {
            throw TunnelFailure("xray_ready", "Xray не готов или исходящий сокет не защищён")
        }
        if (wasCancelled()) throw TunnelFailure("network_changed", "Физическая сеть изменилась")
        synchronized(commandLock) {
            if (sessionGen.get() != generation || destroyed.get() || token.isCancelled()) {
                throw TunnelFailure("cancelled", "Подключение VPN отменено")
            }
            UmiraySessionAuth.setActive(creds)
        }

        if (plan.fullProfile) {
            if (!verifyFullProfile(creds, wasCancelled) || protectFailed.get()) {
                throw TunnelFailure("profile_verify", "Полный профиль Xray не прошёл проверку передачи 64 КиБ")
            }
            return plan
        }

        for (group in listOf("live", "probe")) {
            val initial = XrayBridge.selection(generation, group, "", "")
            if (XrayBridge.selection(generation, group, initial, plan.nodeTag) != plan.nodeTag) {
                throw TunnelFailure("initial_selection", "Xray не подтвердил выбранный выход")
            }
        }

        val verify = UmiraySmartEngine.verifyActiveTransfer64KiB(
            context = applicationContext,
            targetTag = plan.nodeTag,
            credsOverride = creds,
            startupRevision = plan.nodeRevision.takeIf { allowStartupSmart },
            isCancelled = wasCancelled,
        )
        if (verify.ok && !protectFailed.get() && !wasCancelled()) {
            SmartDevDiagnostics.recordRecoveryVerified(
                applicationContext, generation, UmiraySmartEngine.currentNetworkGeneration(),
                0L, plan.nodeId, verify.bytesRead, verify.latencyMs,
            )
            return plan
        }
        if (allowStartupSmart && !wasCancelled() && !protectFailed.get() &&
            !UmiraySmartEngine.getSmartState(applicationContext).optBoolean("manual_mode") &&
            UmiraySmartEngine.loadSettings(applicationContext).autoSwitchEnabled
        ) {
            UmiraySmartEngine.notifyVpnConnected(applicationContext, generation, plan.nodeId, currentRevision())
            val deadline = android.os.SystemClock.elapsedRealtime() + 180_000L
            var candidate: Pair<String, String>? = null
            val result = UmiraySmartEngine.runSmartSelection(
                context = applicationContext,
                trigger = "initial-verify-failed",
                isSessionAlive = { !wasCancelled() && android.os.SystemClock.elapsedRealtime() < deadline },
                credsOverride = creds,
                onSwitched = { id, label -> candidate = id to label },
            )
            val selected = candidate
            if (selected != null && !wasCancelled() && !protectFailed.get() &&
                result.optJSONObject("last_decision")?.optString("kind") == "switched" &&
                XrayBridge.selection(generation, "live", "", "") == "node_${selected.first}" &&
                currentSnapshot()?.optJSONObject("active_target")?.optString("node_id") == selected.first
            ) {
                return plan.copy(nodeId = selected.first, nodeLabel = selected.second,
                    nodeTag = "node_${selected.first}", nodeRevision = null, bootstrapExpectedRevision = null)
            }
        }

        throw if (wasCancelled()) TunnelFailure("network_changed", "Физическая сеть изменилась")
        else TunnelFailure("transfer_verify", "Выход Xray не прошёл проверку передачи 64 КиБ")
    }

    private fun currentSnapshot() = JSONObject(UmirayNative.invoke("initial_snapshot", "{}")).optJSONObject("data")

    private fun currentRevision() = currentSnapshot()?.optLong("revision", 1L) ?: 1L

    /** Вызывается под withSwitchLock. Установка поколения атомарна относительно отмены. */
    private fun beginAttempt(prepared: PreparedTunnel, observed: Long): Boolean {
        synchronized(commandLock) {
            if (sessionGen.get() != observed || destroyed.get() || revoked.get() || explicitStopRequested.get()) return false
            cancelBackgroundSmartMonitor()
            cancelProgressWatcher()
            cancelDnsMaintenance()
            publishedGeneration = 0L
            isRunning.set(false)
            activeCancelToken.getAndSet(prepared.token).cancel()
            UmiraySmartEngine.cancelAllActiveProbes()
            sessionGen.set(prepared.creds.generation)
            stopGeneration.begin(prepared.creds.generation)
            UmiraySmartEngine.resetCancelBarrier()
        }
        return true
    }

    private fun notifyPreviousTunnelDisconnected() {
        if (tunnel != null) {
            runCatching { UmiraySmartEngine.notifyVpnDisconnected(applicationContext) }
                .onFailure { Log.w(TAG, "Smart недоступен при замене туннеля") }
        }
    }

    private fun publishSuccess(prepared: PreparedTunnel, verifiedPlan: TunnelPlan) {
        val generation = prepared.creds.generation
        val physical = prepared.physical
        check(!destroyed.get() && !explicitStopRequested.get() && !prepared.token.isCancelled())
        if (networkChanged(physical)) throw TunnelFailure("network_changed", "Физическая сеть изменилась")
        if (!planAllowed(verifiedPlan, physical)) {
            throw TunnelFailure("node_selection_required", "Требуется выбор сервера")
        }
        verifiedPlan.bootstrapExpectedRevision?.let { revision ->
            val request = JSONObject().put("expected_revision", revision)
                .put("node_id", verifiedPlan.nodeId).put("network_kind", physical.networkKind)
            val result = JSONObject(UmirayNative.invoke("internal_smart_confirm_bootstrap_target", request.toString()))
            if (!result.optBoolean("ok")) {
                throw TunnelFailure("bootstrap_conflict", "Выбранный сервер изменился во время подключения")
            }
        }
        if (prepared.plan.nodeId != verifiedPlan.nodeId) {
            prepared.proxyDns.updateChain(UmirayDnsEngine.buildProxyRelayChain(
                UmirayDnsEngine.loadState(applicationContext), physical.networkKey,
                verifiedPlan.nodeId, verifiedPlan.adblockEnabled,
            ))
        }

        currentActiveNodeId = verifiedPlan.nodeId
        activeNodeLabel = verifiedPlan.nodeLabel
        isInvertedDirectActive = verifiedPlan.defaultDirect
        activeAdblockEnabled = verifiedPlan.adblockEnabled
        activeMixedPort = verifiedPlan.mixedPort
        val dnsStatus = prepared.proxyDns.currentStatus()
        activeAdblockDnsDegraded = dnsStatus.adblockDegraded
        lastAppliedProxyDnsLabel = dnsStatus.activeServerLabel
        val dns = UmirayDnsEngine.loadState(applicationContext)
        lastAppliedDirectDnsLabel = UmirayDnsEngine.validDirectWinner(dns, physical.networkKey, physical.networkKind)
            ?.label ?: "Системный DNS"

        check(publishConnectedStateIfCurrent(
            generation, verifiedPlan.mixedPort, prepared.config.patchedConfigSha256, verifiedPlan.rulesetsMaterialized,
            prepared.creds,
        )) { "state_publish" }
        synchronized(statePublishLock) {
            lastGood = LastGoodSession(
                verifiedPlan.copy(bootstrapExpectedRevision = null),
                prepared.config.patchedConfigSha256,
                prepared.creds,
                prepared.pinnedRulesets,
            )
        }
        waitingForAllowedNodeOn = null
        isRunning.set(true)
        publishedGeneration = generation
        connectedSinceMs = UmiraySessionStore.onTunnelConnected(applicationContext, verifiedPlan.nodeId, verifiedPlan.nodeLabel)
        lifecycle.onStatsConnected()
        UmiraySessionStore.updateCachedActiveNode(applicationContext, verifiedPlan.nodeId)
        if (!verifiedPlan.fullProfile) {
            val smart = UmiraySmartEngine.notifyVpnConnected(applicationContext, generation, verifiedPlan.nodeId, currentRevision())
            scheduleBackgroundSmartMonitor(generation)
            syncProgressWatcher(smart.optBoolean("progress_watch_enabled"))
            if (!smart.optBoolean("manual_mode")) {
                UmiraySmartEngine.discoveryExecutor.execute {
                    val alive = { isPublishedSession(generation) && !prepared.token.isCancelled() }
                    if (alive()) runCatching {
                        UmiraySmartEngine.runSmartSelection(applicationContext, "startup", alive)
                    }.onFailure { Log.w(TAG, "Ошибка стартового подбора Smart") }
                }
            }
        }
        alwaysOnRetryAttempt.set(0)
        cancelAlwaysOnRetry()
        promoteForeground("Подключено · $activeNodeLabel")
        if (isPublishedSession(generation)) updateTileState(VpnTileState.CONNECTED)
        registerNetworkObservers()
        if (UmirayDnsEngine.needsDirectRefresh(dns, physical.networkKey, physical.networkKind)) {
            scheduleDirectDnsRefresh(generation, physical.network, physical.networkKey, physical.networkKind, "connect")
        }
        scheduleProxyDnsRefresh(generation, physical.networkKey, verifiedPlan.nodeId, "connect")
        scheduleDnsMaintenance(generation)
        lifecycle.onConnected {
            // Сеть могла смениться между проверкой туннеля и завершением публикации.
            defaultNetworkCallback?.let { schedulePhysicalNetworkCheck(it) }
        }
        runCatching {
            RulesetStore.prunePinnedGenerations(
                rulesetSessionsRoot(),
                setOf(prepared.pinnedRulesets.manifestSha256),
            )
        }
        Log.i(TAG, "Xray generation $generation verified")
    }

    private fun startOrReloadTunnelInternal(
        isReload: Boolean,
        reloadReason: String = "service_request",
        trigger: AlwaysOnRecoveryPolicy.TunnelStartTrigger = lastStartTrigger,
        hasPendingUserRequest: Boolean = false,
        reuseConfirmedPlan: Boolean = false,
    ) {
        if (destroyed.get() || explicitStopRequested.get()) return
        sessionOwner?.takeUnless { it === this }?.let { previous ->
            val generation = previous.cancelActiveSessionOperations()
            previous.stopTunnelInternal(generation, explicitStop = previous.explicitStopRequested.get())
        }
        val observed = synchronized(commandLock) {
            if (destroyed.get() || explicitStopRequested.get()) return
            sessionOwner = this
            if (stopGeneration.current() == 0L) stopGeneration.begin(nextGeneration.incrementAndGet())
            sessionGen.get()
        }
        var attempt = observed
        var lastVerified: LastGoodSession? = null
        var attemptedNodeId: String? = null
        var attemptedRevision: Long? = null
        var attemptedNetworkKey = ""
        var replaced = false
        var failure: TunnelFailure
        try {
            UmirayNative.ensureInitialized(applicationContext)
            UmiraySubUpdateJobService.syncSchedule(applicationContext)
            if (!isReload) {
                if (tileState == VpnTileState.DISCONNECTED) promoteForeground("Подключение...")
                if (tileState != VpnTileState.RECOVERING) updateTileState(VpnTileState.CONNECTING)
                publishConnectingState()
            }
            if (!UmirayNative.rulesetsVerified) {
                throw TunnelFailure("rulesets", "Не удалось проверить встроенные правила и резервную копию")
            }
            while (sessionGen.get() == observed && !destroyed.get() && !explicitStopRequested.get()) {
                // Каждая подтверждённая смена выхода заменяет снимок lastGood.
                val planVersion = synchronized(statePublishLock) { lastGood }
                lastVerified = planVersion
                val physical = findPhysicalNetwork()
                    ?: throw TunnelFailure("no_physical_network", "Ожидание физической сети")
                attemptedNetworkKey = physical.networkKey
                val snapBeforeCompile = runCatching {
                    JSONObject(UmirayNative.invoke("initial_snapshot", "{}")).optJSONObject("data")
                }.getOrNull()
                attemptedRevision = snapBeforeCompile?.optLong("revision", -1L)?.takeIf { it > 0L }
                attemptedNodeId = snapBeforeCompile?.optJSONObject("active_target")
                    ?.optString("node_id")?.takeIf { it.isNotBlank() }
                UmiraySmartEngine.syncNetworkState(applicationContext, physical)
                val plan = planVersion?.plan?.takeIf { reuseConfirmedPlan && planAllowed(it, physical) }
                    ?: compileTunnelPlan(physical)
                attemptedNodeId = plan.nodeId.takeIf { it.isNotBlank() } ?: attemptedNodeId
                val prepared = prepareTunnel(plan, physical)
                try {
                    UmiraySmartEngine.withSwitchLock {
                        lastVerified = synchronized(statePublishLock) { lastGood }
                        if (lastVerified !== planVersion) return@withSwitchLock
                        if (!beginAttempt(prepared, observed)) return
                        replaced = true
                        attempt = prepared.creds.generation
                        notifyPreviousTunnelDisconnected()
                    }
                    if (!replaced) continue
                    if (isReload) {
                        SmartDevDiagnostics.recordTunnelReload(
                            applicationContext, attempt,
                            UmiraySmartEngine.currentNetworkGeneration(), reloadReason,
                        )
                        updateTileState(VpnTileState.RECOVERING)
                    }
                    val allowRecovery = !isReload || reloadReason in setOf("network_change", "lte_filter")
                    val verified = activateTunnel(prepared, allowStartupSmart = allowRecovery)
                    UmiraySmartEngine.withSwitchLock { publishSuccess(prepared, verified) }
                    return
                } finally {
                    if (tunnel !== prepared) prepared.close()
                }
            }
            return
        } catch (e: Exception) {
            failure = e as? TunnelFailure ?: TunnelFailure("xray_lifecycle", "Ошибка подготовки или состояния Xray")
            Log.w(TAG, "Xray lifecycle failed (${failure.code})")
            UmiraySmartEngine.appendLog(applicationContext, "error", "Xray: ${failure.code}")
        }

        if (destroyed.get() || explicitStopRequested.get() || sessionGen.get() != attempt) return
        val waiting = failure.code in setOf("no_eligible_nodes", "node_selection_required")
        if (!replaced && isRunning.get() && !waiting && failure.code != "no_physical_network") {
            // До установки TUN предыдущий план ещё действует, если его выход разрешён.
            val activePlan = synchronized(statePublishLock) { lastGood?.plan }
            val physical = findPhysicalNetwork()
            if (activePlan != null && physical != null && physical.networkKey == lastNetworkKey &&
                !activeCancelToken.get().isCancelled() && planAllowed(activePlan, physical, rollback = true)
            ) {
                restorePersistedActiveTarget(activePlan.nodeId, attemptedNodeId, attemptedRevision)
                runCatching { promoteForeground("Подключено · $activeNodeLabel") }
                return
            }
        }
        val previous = lastVerified
        var rollbackNoNetwork = false
        if (previous != null && !waiting) {
            val restored = runCatching {
                val physical = findPhysicalNetwork()
                    ?: run {
                        rollbackNoNetwork = true
                        throw TunnelFailure("no_physical_network", "Ожидание физической сети")
                    }
                if (!planAllowed(previous.plan, physical, rollback = true)) return@runCatching false
                val rollback = prepareTunnel(previous.plan, physical, pinnedOverride = previous.pinnedRulesets)
                try {
                    UmiraySmartEngine.withSwitchLock {
                        if (!beginAttempt(rollback, attempt)) return
                        attempt = rollback.creds.generation
                        notifyPreviousTunnelDisconnected()
                    }
                    val verified = activateTunnel(rollback, allowStartupSmart = false, rollback = true)
                    UmiraySmartEngine.withSwitchLock {
                        if (!planAllowed(verified, physical, rollback = true)) return@withSwitchLock false
                        publishSuccess(rollback, verified)
                        restorePersistedActiveTarget(previous.plan.nodeId, attemptedNodeId, attemptedRevision)
                        true
                    }
                } finally {
                    if (tunnel !== rollback) rollback.close()
                }
            }.getOrDefault(false)
            if (restored) {
                UmiraySmartEngine.appendLog(applicationContext, "vpn", "Восстановлен предыдущий выход Xray")
                return
            }
        }

        if (destroyed.get() || explicitStopRequested.get() || sessionGen.get() != attempt) return
        if (reloadReason == "network_change" || failure.code == "no_physical_network" || rollbackNoNetwork ||
            (previous != null && findPhysicalNetwork() == null)
        ) lifecycle.beginRecovery()
        val retry = !waiting && failure.code !in setOf("config_policy", "config_validation") &&
            (lifecycle.shouldRetryConfirmedSession(failure.display) ||
                shouldRetryColdStart(trigger, hasPendingUserRequest, failure.display))
        val keepForeground = retry || waiting
        val generation = synchronized(commandLock) {
            if (destroyed.get() || explicitStopRequested.get() || sessionGen.get() != attempt) return
            waitingForAllowedNodeOn = attemptedNetworkKey.takeIf { waiting }
            cancelActiveSessionOperations(explicit = !keepForeground)
        }
        stopTunnelInternal(generation, explicitStop = !keepForeground, keepForeground = keepForeground)
        publishErrorState(failure.display)
        if (waiting) {
            runCatching { onTileStateChanged?.invoke(VpnTileState.DISCONNECTED) }
            runCatching { promoteForeground(failure.display) }
            registerNetworkObservers()
            defaultNetworkCallback?.let { schedulePhysicalNetworkCheck(it) }
        } else if (retry) {
            scheduleAlwaysOnRetry(trigger, failure.code)
        } else {
            stopSelf()
        }
    }

    private fun restorePersistedActiveTarget(
        previousNodeId: String?,
        expectedNodeId: String?,
        expectedRevision: Long?,
    ) {
        if (previousNodeId.isNullOrBlank() || expectedRevision == null || expectedRevision <= 0L) return
        runCatching {
            UmiraySmartEngine.withSwitchLock {
                val physical = findPhysicalNetwork() ?: return@withSwitchLock
                if (!smartNodeAllowed(previousNodeId, physical.networkKind, manualMode = false)) return@withSwitchLock
                val snap = JSONObject(UmirayNative.invoke("initial_snapshot", "{}")).optJSONObject("data")
                    ?: return@withSwitchLock
                val currentRev = snap.optLong("revision", -1L)
                val currentTarget = snap.optJSONObject("active_target")?.optString("node_id")
                val targetMatches = expectedNodeId == null || currentTarget == expectedNodeId
                if (currentRev == expectedRevision && currentTarget != null &&
                    currentTarget != previousNodeId && targetMatches
                ) {
                    UmirayNative.invoke(
                        "select_target",
                        JSONObject()
                            .put("expected_revision", currentRev)
                            .put("target", JSONObject().put("kind", "node").put("node_id", previousNodeId))
                            .toString(),
                    )
                }
            }
        }
    }

    private fun registerNetworkObservers() = synchronized(observersLock) {
        if (destroyed.get() || explicitStopRequested.get()) return
        if (!packageReceiverRegistered) {
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_REMOVED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addDataScheme("package")
            }
            registerReceiver(packageReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            packageReceiverRegistered = true
        }
        if (defaultNetworkCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java)
        val callback = object : ConnectivityManager.NetworkCallback() {
            private fun refresh(lostNetwork: Network? = null, availableNetwork: Network? = null) {
                val callback = this
                synchronized(observersLock) {
                    if (!isNetworkObserverCurrent(callback)) return
                    // Снимки ConnectivityManager могут всё ещё содержать сеть после onLost.
                    lostNetwork?.let { physicalNetworkLosses.onLost(it.networkHandle) }
                    availableNetwork?.let { physicalNetworkLosses.onAvailable(it.networkHandle) }
                    schedulePhysicalNetworkCheck(callback, lostNetwork)
                }
            }

            override fun onAvailable(network: Network) = refresh(availableNetwork = network)
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = refresh()
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = refresh()
            override fun onLost(network: Network) = refresh(lostNetwork = network)
        }
        defaultNetworkCallback = callback
        val request = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
        cm.registerNetworkCallback(request, callback)
    }

    private fun isNetworkObserverCurrent(callback: ConnectivityManager.NetworkCallback): Boolean =
        defaultNetworkCallback === callback && activeServiceInstance === this &&
            !destroyed.get() && !explicitStopRequested.get()

    private fun findPhysicalNetwork(): UmirayNetworkHelper.PhysicalNetworkInfo? =
        UmirayNetworkHelper.findValidatedPhysicalNetwork(applicationContext, physicalNetworkLosses)

    private fun schedulePhysicalNetworkCheck(
        callback: ConnectivityManager.NetworkCallback,
        lostNetwork: Network? = null,
    ) {
        if (!isNetworkObserverCurrent(callback)) return
        try {
            networkScheduler.execute { onPhysicalNetworkSignal(callback, lostNetwork) }
        } catch (_: RejectedExecutionException) {
            // Служба уничтожена между проверкой и постановкой задачи.
        }
    }

    private fun onPhysicalNetworkSignal(
        callback: ConnectivityManager.NetworkCallback,
        lostNetwork: Network? = null,
    ) {
        if (!isNetworkObserverCurrent(callback)) return
        if (lostNetwork != null) {
            synchronized(observersLock) {
                if (!isNetworkObserverCurrent(callback)) return
                networkLossRecheckTask?.cancel(false)
                // Второй транспорт тоже может исчезать, пока первый уже прислал onLost.
                networkLossRecheckTask = networkScheduler.schedule({
                    synchronized(observersLock) { networkLossRecheckTask = null }
                    onPhysicalNetworkSignal(callback)
                }, 275, TimeUnit.MILLISECONDS)
            }
        }
        val physical = findPhysicalNetwork()
        if (!isNetworkObserverCurrent(callback)) return
        val netKey = physical?.networkKey.orEmpty()
        val kind = physical?.networkKind ?: "none"
        val validated = physical?.isValidated ?: false
        val metered = physical?.isMetered ?: false
        val meta = "$kind|$validated|$metered"
        val routeChanged = netKey != lastDiagNetKey
        val previous = synchronized(statePublishLock) { lastGood }
        val activeTunnel = tunnel?.takeIf { it.creds === previous?.creds }
        if (routeChanged && physical != null && previous != null && activeTunnel != null &&
            ((activeTunnel.physical.networkKind == "cellular" && kind == "wifi") ||
                !planAllowed(previous.plan, physical))
        ) {
            // Отменяем старое поколение до синхронизации Smart и ожидания debounce.
            activeTunnel.token.cancel()
        }
        if (routeChanged || meta != lastDiagNetMeta) {
            lastDiagNetKey = netKey
            lastDiagNetMeta = meta
            runCatching {
                UmiraySmartEngine.syncNetworkState(applicationContext, physical)
                SmartDevDiagnostics.recordNetworkChange(
                    applicationContext, UmiraySmartEngine.currentNetworkGeneration(),
                    kind, netKey, validated, metered, routeChanged,
                )
            }.onFailure { Log.w(TAG, "Не удалось опубликовать изменение сети") }
        }
        val waitingNetwork = waitingForAllowedNodeOn
        if ((lifecycle.recoveringConfirmedSession || waitingNetwork != null) && !isRunning.get()) {
            val changedWhileWaiting = if (waitingNetwork != null) netKey != waitingNetwork else routeChanged
            if (changedWhileWaiting && physical != null) {
                val observed = sessionGen.get()
                executeLifecycle {
                    if (isNetworkObserverCurrent(callback) && findPhysicalNetwork() != null) {
                        retryTunnelIfCurrent(observed, lastStartTrigger)
                    }
                }
            }
            return
        }
        val current = synchronized(statePublishLock) { lastGood } ?: return
        if (netKey == lastNetworkKey && !activeCancelToken.get().isCancelled()) return
        synchronized(observersLock) {
            if (!isNetworkObserverCurrent(callback)) return
            // Повторная проверка той же сети не отодвигает уже запланированную реакцию
            // того же поколения, но смена поколения обязательно заменяет устаревший debounce.
            if (shouldKeepPendingNetDebounce(
                    routeChanged = routeChanged,
                    pendingTaskActive = netDebounceTask?.isDone == false,
                    pendingGeneration = netDebounceGeneration,
                    currentGeneration = current.creds.generation,
                )
            ) return
            cancelNetDebounce()
            netDebounceGeneration = current.creds.generation
            netDebounceTask = networkScheduler.schedule({
                executeLifecycle {
                    recheckPublishedPhysicalNetwork(
                        isCurrent = {
                            isNetworkObserverCurrent(callback) && isPublishedSession(current.creds.generation)
                        },
                        findPhysicalNetwork = ::findPhysicalNetwork,
                        isTunnelNetwork = { it.networkKey == lastNetworkKey && !activeCancelToken.get().isCancelled() },
                        onNetworkLost = {
                            val generation = UmiraySmartEngine.withSwitchLock {
                                synchronized(commandLock) {
                                    if (!isNetworkObserverCurrent(callback) ||
                                        !isPublishedSession(current.creds.generation)
                                    ) return@executeLifecycle
                                    lifecycle.beginRecovery()
                                    cancelActiveSessionOperations()
                                }
                            }
                            stopTunnelInternal(generation, explicitStop = false, keepForeground = true)
                            publishErrorState("Ожидание физической сети")
                            scheduleAlwaysOnRetry(lastStartTrigger, "no_physical_network")
                        },
                        onNetworkChanged = {
                            startOrReloadTunnelInternal(
                                isReload = true, reloadReason = "network_change", reuseConfirmedPlan = true,
                            )
                        },
                    )
                }
            }, 600, TimeUnit.MILLISECONDS)
        }
    }

    private fun unregisterNetworkObservers() = synchronized(observersLock) {
        cancelNetDebounce()
        networkLossRecheckTask?.cancel(false)
        networkLossRecheckTask = null
        physicalNetworkLosses.clear()
        val callback = defaultNetworkCallback
        defaultNetworkCallback = null
        if (callback != null) runCatching {
            getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(callback)
        }
        if (packageReceiverRegistered) {
            runCatching { unregisterReceiver(packageReceiver) }
            packageReceiverRegistered = false
        }
    }

    private fun stopTunnelInternal(
        generation: Long = stopGeneration.current(),
        explicitStop: Boolean = true,
        keepForeground: Boolean = false,
        permissionRevoked: Boolean = false,
    ) {
        val ownedSession = sessionOwner === this
        val stopped = lifecycle.stop(
            generation,
            explicitStop,
            keepForeground,
            permissionRevoked,
            closeTunnel = ::releaseTunnel,
            stopStats = { explicit ->
                if (ownedSession || sessionOwner == null) {
                    runCatching { UmiraySessionStore.onTunnelStopped(applicationContext, explicit) }
                        .onFailure { Log.w(TAG, "SessionStore недоступен при остановке") }
                }
            },
            unregisterObservers = ::unregisterNetworkObservers,
        )
        if (!stopped && stopGeneration.current() != 0L) return
        if (!keepForeground) {
            waitingForAllowedNodeOn = null
            cancelAlwaysOnRetry()
            synchronized(statePublishLock) { lastGood = null }
            stopForegroundCompat()
            if (ownedSession) sessionOwner = null
        }
        if ((stopped || ownedSession) && (sessionOwner == null || sessionOwner === this)) {
            runCatching {
                UmirayNative.ensureInitialized(applicationContext)
                val disconn = JSONObject().put("connection", JSONObject().put("state", "disconnected"))
                UmirayNative.invoke("set_connection_state", disconn.toString())
            }
        }
        updateTileState(if (keepForeground) VpnTileState.RECOVERING else VpnTileState.DISCONNECTED)
        if (!stopped && !ownedSession) return
        if (stopped) {
            SmartDevDiagnostics.recordVpnState(applicationContext, generation, "disconnected")
            SmartDevDiagnostics.flush()
            UmiraySmartEngine.appendLog(applicationContext, "vpn", "туннель остановлен")
            Log.i(TAG, "VPN stopped cleanly")
        }
    }

    private fun releaseTunnel() {
        cancelBackgroundSmartMonitor()
        cancelProgressWatcher()
        cancelNetDebounce()
        cancelDnsMaintenance()
        activeCancelToken.getAndSet(DnsCancelToken()).cancel()
        UmiraySmartEngine.withSwitchLock {
            isRunning.set(false)
            publishedGeneration = 0L
            activeFullProfile = false
            activeAdblockEnabled = false
            isInvertedDirectActive = false
            activeAdblockDnsDegraded = false
            connectedSinceMs = 0L
            currentActiveNodeId = ""
            UmiraySmartEngine.cancelAllActiveProbes()
            runCatching { UmiraySmartEngine.notifyVpnDisconnected(applicationContext) }
                .onFailure { Log.w(TAG, "Smart недоступен при остановке") }
        }
        stopCore()
        closeTun()
    }

    private fun publishConnectingState() {
        synchronized(statePublishLock) {
            if (destroyed.get() || explicitStopRequested.get()) return
            try {
                val obj = JSONObject().put(
                    "connection",
                    JSONObject()
                        .put("state", "connecting")
                        .put("engine", "xray")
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
            if (sessionGen.get() != expectedGen || destroyed.get() || explicitStopRequested.get()) {
                Log.w(TAG, "Suppressed late Connected publication (gen=$expectedGen, cur=${sessionGen.get()}, destroyed=${destroyed.get()})")
                return false
            }
            val connState = JSONObject()
                .put(
                    "connection",
                    JSONObject()
                        .put("state", "connected")
                        .put("engine", "xray")
                        .put("pid", Process.myPid())
                        .put("mixed_port", mixedPort)
                        .put("config_sha256", configSha)
                        .put("rulesets_materialized", rulesetsMat)
                )
                .put("proxy_user", creds.proxyUser)
                .put("proxy_pass", creds.proxyPass)
            if (!JSONObject(UmirayNative.invoke("set_connection_state", connState.toString())).optBoolean("ok")) return false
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
}
