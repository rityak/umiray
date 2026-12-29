package com.umiray.client

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import java.security.MessageDigest

/** Исключает потерянные сети, пока Android ещё возвращает их в системном снимке. */
internal class PhysicalNetworkLosses {
    private val lostHandles = mutableMapOf<Long, Long>()
    private var sequence = 0L
    private var activeReads = 0

    @Synchronized
    fun onLost(handle: Long) {
        lostHandles[handle] = ++sequence
    }

    @Synchronized
    fun onAvailable(handle: Long) {
        lostHandles.remove(handle)
    }

    @Synchronized
    fun snapshot(): Set<Long> = lostHandles.keys.toSet()

    @Synchronized
    fun clear() {
        lostHandles.clear()
    }

    fun <T : Any> candidates(
        readSystemNetworks: () -> Pair<T?, Iterable<T>>,
        networkHandle: (T) -> Long,
    ): List<T> {
        val (snapshotSequence, excludedAtStart) = synchronized(this) {
            activeReads++
            sequence to snapshot()
        }
        var succeeded = false
        var active: T? = null
        var all: Iterable<T> = emptyList()
        try {
            // Если чтение прервётся исключением, снимок нельзя использовать для очистки.
            val result = readSystemNetworks()
            active = result.first
            all = result.second
            succeeded = true
        } finally {
            if (!succeeded) {
                synchronized(this) { activeReads-- }
            }
        }
        val presentHandles = all.mapTo(mutableSetOf(), networkHandle)
        active?.let { presentHandles.add(networkHandle(it)) }
        return synchronized(this) {
            // Очищаем отсутствующие handle только если нет других параллельных чтений,
            // которые могли начать чтение до onLost и ещё не отфильтровали устаревший снимок.
            if (activeReads == 1) {
                lostHandles.entries.removeAll { (handle, lostSequence) ->
                    lostSequence <= snapshotSequence && handle !in presentHandles
                }
            }
            activeReads--
            // Параллельное чтение не очищало исключение, но учитываем и текущие, и стартовые потери.
            physicalNetworkCandidates(active, all, excludedAtStart + lostHandles.keys, networkHandle)
        }
    }
}

internal fun shouldKeepPendingNetDebounce(
    routeChanged: Boolean,
    pendingTaskActive: Boolean,
    pendingGeneration: Long,
    currentGeneration: Long,
): Boolean = !routeChanged && pendingTaskActive && pendingGeneration == currentGeneration

internal fun <T : Any> physicalNetworkCandidates(
    activeNetwork: T?,
    allNetworks: Iterable<T>,
    excludedNetworkHandles: Set<Long>,
    networkHandle: (T) -> Long,
): List<T> = buildList {
    if (activeNetwork != null) add(activeNetwork)
    addAll(allNetworks)
}.distinct().filterNot { networkHandle(it) in excludedNetworkHandles }

/**
 * Единый канонический выбор подтверждённой физической (не-VPN) сети и построение её отпечатка
 * для [UmirayVpnService] и [UmirayAndroidPlugin].
 *
 * Отпечаток сети различает разные Wi-Fi точки и подсети (`transport:iface:handle:addrs:dns`),
 * вместо одинакового `wifi:wlan0`.
 */
object UmirayNetworkHelper {

    data class PhysicalNetworkInfo(
        val network: Network,
        val capabilities: NetworkCapabilities,
        val linkProperties: LinkProperties?,
        val networkKey: String,
        val networkKind: String,
        val interfaceName: String,
        val isMetered: Boolean,
        val isValidated: Boolean,
    )

    fun classifyNetworkKind(caps: NetworkCapabilities?): String {
        if (caps == null || !isUsablePhysicalNetwork(caps)) return "none"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            else -> "unknown"
        }
    }

    fun buildNetworkKey(
        network: Network?,
        caps: NetworkCapabilities?,
        lp: LinkProperties?,
    ): String {
        if (network == null || caps == null) return ""
        val kind = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cell"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "eth"
            else -> "net"
        }
        val iface = lp?.interfaceName ?: "default"
        val addrs = lp?.linkAddresses
            ?.mapNotNull { it.address?.hostAddress?.substringBefore('%') }
            ?.sorted()
            ?.joinToString(",")
            .orEmpty()
        val dns = lp?.dnsServers
            ?.mapNotNull { it.hostAddress?.substringBefore('%') }
            ?.sorted()
            ?.joinToString(",")
            .orEmpty()
        val sig = shortHash("${network.networkHandle}|$addrs|$dns")
        return "$kind:$iface:$sig"
    }

    fun isUsablePhysicalNetwork(caps: NetworkCapabilities?): Boolean {
        if (caps == null) return false
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    /**
     * Выбирает одну лучшую физическую сеть:
     * 1) Приоритет — подтверждённая (`NET_CAPABILITY_VALIDATED`) не-VPN сеть (сначала activeNetwork,
     *    затем Wi-Fi / Ethernet / Cellular).
     * 2) Запасной вариант — не-VPN сеть с `NET_CAPABILITY_INTERNET`, если валидация ОС ещё не завершена.
     */
    fun findValidatedPhysicalNetwork(context: Context): PhysicalNetworkInfo? =
        findValidatedPhysicalNetwork(context, losses = null)

    internal fun findValidatedPhysicalNetwork(
        context: Context,
        losses: PhysicalNetworkLosses?,
    ): PhysicalNetworkInfo? {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val candidates = losses?.candidates(
            { cm.activeNetwork to cm.allNetworks.asIterable() }, Network::getNetworkHandle,
        ) ?: physicalNetworkCandidates(
            cm.activeNetwork, cm.allNetworks.asIterable(), emptySet(), Network::getNetworkHandle,
        )

        var bestValidated: PhysicalNetworkInfo? = null
        var bestFallback: PhysicalNetworkInfo? = null

        for (net in candidates) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (!isUsablePhysicalNetwork(caps)) continue
            val lp = cm.getLinkProperties(net)
            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            val info = PhysicalNetworkInfo(
                network = net,
                capabilities = caps,
                linkProperties = lp,
                networkKey = buildNetworkKey(net, caps, lp),
                networkKind = classifyNetworkKind(caps),
                interfaceName = lp?.interfaceName ?: "",
                isMetered = metered,
                isValidated = validated,
            )
            if (validated) {
                if (bestValidated == null || rankTransport(caps) > rankTransport(bestValidated.capabilities)) {
                    bestValidated = info
                }
            } else if (bestFallback == null || rankTransport(caps) > rankTransport(bestFallback.capabilities)) {
                bestFallback = info
            }
        }
        return bestValidated ?: bestFallback
    }

    private fun rankTransport(caps: NetworkCapabilities): Int = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 3
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 2
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 1
        else -> 0
    }

    private fun shortHash(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return buildString(12) {
            for (i in 0 until 6) {
                append(String.format("%02x", digest[i].toInt() and 0xFF))
            }
        }
    }
}
