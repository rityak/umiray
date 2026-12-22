package com.umiray.client

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import java.security.MessageDigest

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
    fun findValidatedPhysicalNetwork(context: Context): PhysicalNetworkInfo? {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val candidates = LinkedHashSet<Network>()
        cm.activeNetwork?.let { candidates.add(it) }
        for (net in cm.allNetworks) candidates.add(net)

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
