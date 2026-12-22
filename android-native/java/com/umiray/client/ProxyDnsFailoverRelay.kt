package com.umiray.client

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Транспортный слой одного upstream DoH-запроса через активный VPN-выход (`dns-in -> smart_auto`).
 * Вынесен в интерфейс для чистых JVM-тестов отказов и восстановления (T-025 / D-020).
 */
fun interface ProxyDnsUpstreamTransport {
    fun exchange(
        candidate: DnsCandidate,
        query: ByteArray,
        timeoutMs: Int,
        cancelToken: DnsCancelToken,
    ): ByteArray?
}

data class ProxyDnsRelayChain(
    val adblockEnabled: Boolean,
    val filteringCandidates: List<DnsCandidate>,
    val generalCandidates: List<DnsCandidate>,
    val networkKey: String = "",
    val nodeId: String = "",
)

data class ProxyDnsRelayStatus(
    val activeServerLabel: String,
    val activeServerId: String,
    val adblockEnabled: Boolean,
    val adblockDegraded: Boolean,
    val lastEvent: String = "",
)

/**
 * Локальный loopback-релей Proxy DNS с реальным отказоустойчивым переключением во время работы (D-020, T-025).
 *
 * Гарантии:
 * - Слушает строго на `127.0.0.1:<ephemeralPort>` и принимает пакеты только от loopback.
 * - Все upstream DoH-запросы идут строго через выделенный авторизованный `dns-in` (`smart_auto`),
 *   никогда не используя Direct, bootstrap и не конкурируя с `probe_sel`/Smart.
 * - При `adblockEnabled = true`:
 *   1) пробует фильтрующие серверы по порядку (основной -> резервный фильтр);
 *   2) при отказе всех фильтрующих серверов помечает частичную защиту (`adblockDegraded = true`),
 *      сохраняет локальные `.srs`-правила в `sing-box` и использует обычный Proxy DNS через тот же выход;
 *   3) после окна восстановления ([filterRecoveryCooldownMs]) вновь проверяет фильтр и снимает деградацию.
 * - При `adblockEnabled = false`: использует строго нефильтрующие серверы (`!isAdblock`).
 * - Валидный `NXDOMAIN` (RCODE 3) возвращается сразу и НЕ считается отказом фильтра (D-020).
 * - При недоступности всех Proxy DNS возвращает `SERVFAIL` (RCODE 2) без утечки в Direct/bootstrap.
 * - Соблюдает жёсткий общий бюджет [totalBudgetMs] (4500 мс) и мгновенную отмену.
 */
class ProxyDnsFailoverRelay(
    initialChain: ProxyDnsRelayChain,
    private val transport: ProxyDnsUpstreamTransport,
    private val totalBudgetMs: Long = 4500L,
    private val filterRecoveryCooldownMs: Long = 60_000L,
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val onStatusChanged: ((ProxyDnsRelayStatus) -> Unit)? = null,
) {
    private val chainRef = AtomicReference(sanitizeChain(initialChain))
    private val statusRef = AtomicReference(initialStatus(sanitizeChain(initialChain)))
    private val running = AtomicBoolean(false)
    private val activeToken = AtomicReference(DnsCancelToken())
    private val stateLock = Any()

    @Volatile
    private var filterCooldownUntilMs: Long = 0L

    @Volatile
    private var preferredFilterIdx: Int = 0

    @Volatile
    private var preferredGeneralIdx: Int = 0

    @Volatile
    private var socket: DatagramSocket? = null

    private val workerPool = Executors.newFixedThreadPool(
        6,
        object : ThreadFactory {
            private val n = AtomicInteger(0)
            override fun newThread(r: Runnable): Thread =
                Thread(r, "umiray-proxy-dns-relay-${n.incrementAndGet()}").apply { isDaemon = true }
        }
    )

    val localPort: Int
        get() = socket?.localPort ?: -1

    fun currentStatus(): ProxyDnsRelayStatus = statusRef.get()

    fun start(): Int {
        if (!running.compareAndSet(false, true)) {
            return localPort
        }
        val loopback = InetAddress.getByName("127.0.0.1")
        val sock = DatagramSocket(0, loopback)
        socket = sock
        val port = sock.localPort
        val loopThread = Thread({
            val buf = ByteArray(2048)
            while (running.get() && !sock.isClosed) {
                try {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    if (!pkt.address.isLoopbackAddress) continue
                    val query = buf.copyOf(pkt.length)
                    val clientAddr = pkt.address
                    val clientPort = pkt.port
                    val reqToken = activeToken.get()
                    val deadline = clockMs() + totalBudgetMs
                    workerPool.execute {
                        if (!running.get() || reqToken.isCancelled()) return@execute
                        val resp = resolveQuery(query, reqToken, deadline)
                            ?: DnsPacketCodec.buildServfail(query)
                        synchronized(stateLock) {
                            if (resp == null || !running.get() || reqToken !== activeToken.get()) return@execute
                            try {
                                sock.send(DatagramPacket(resp, resp.size, clientAddr, clientPort))
                            } catch (_: Exception) {
                            }
                        }
                    }
                } catch (_: Exception) {
                    if (!running.get() || sock.isClosed) break
                }
            }
        }, "umiray-proxy-dns-accept-$port").apply { isDaemon = true }
        loopThread.start()
        return port
    }

    /** Обновляет цепочку кандидатов на лету (после подбора DNS, смены узла или сети) без перезапуска sing-box. */
    fun updateChain(newChain: ProxyDnsRelayChain) {
        val clean = sanitizeChain(newChain)
        val obsolete = synchronized(stateLock) {
            val old = activeToken.getAndSet(DnsCancelToken())
            chainRef.set(clean)
            preferredFilterIdx = 0
            preferredGeneralIdx = 0
            filterCooldownUntilMs = 0L
            publishStatus(initialStatus(clean))
            old
        }
        obsolete.cancel()
    }

    /** Время ожидания в очереди входит в общий бюджет. Смена цепочки отменяет её запросы. */
    fun resolveQuery(query: ByteArray, cancelToken: DnsCancelToken = DnsCancelToken()): ByteArray? =
        resolveQuery(query, cancelToken, clockMs() + totalBudgetMs)

    private fun resolveQuery(query: ByteArray, caller: DnsCancelToken, deadline: Long): ByteArray? {
        val (chain, generation) = synchronized(stateLock) { chainRef.get() to activeToken.get() }
        val token = DnsCancelToken()
        val unlinkCaller = caller.register { token.cancel() }
        val unlinkGeneration = generation.register { token.cancel() }
        fun current() = generation === activeToken.get() && !token.isCancelled() && clockMs() < deadline

        fun attempt(candidates: List<DnsCandidate>, filtering: Boolean): ByteArray? {
            if (candidates.isEmpty()) return null
            val start = synchronized(stateLock) {
                if (!current()) return null
                if (filtering) preferredFilterIdx else preferredGeneralIdx
            }
            for (offset in candidates.indices) {
                val remaining = deadline - clockMs()
                if (!current() || remaining < 200) break
                val index = (start + offset) % candidates.size
                val candidate = candidates[index]
                val answer = transport.exchange(candidate, query, minOf(1500L, remaining).toInt(), token)
                    ?: continue
                if (!DnsPacketCodec.validateResponse(query, answer).isUsableLiveResponse()) continue
                synchronized(stateLock) {
                    if (!current()) return null
                    if (filtering) {
                        preferredFilterIdx = index
                        filterCooldownUntilMs = 0L
                    } else {
                        preferredGeneralIdx = index
                    }
                    val degraded = chain.adblockEnabled && !filtering
                    val event = when {
                        degraded -> "частичная защита AdBlock: используется ${candidate.label} через VPN"
                        filtering && statusRef.get().adblockDegraded -> "фильтрующий Proxy DNS восстановлен: ${candidate.label}"
                        offset > 0 -> "резервный Proxy DNS: ${candidate.label}"
                        else -> ""
                    }
                    publishStatus(ProxyDnsRelayStatus(candidate.label, candidate.id, chain.adblockEnabled, degraded, event))
                    return answer
                }
            }
            return null
        }

        try {
            if (chain.adblockEnabled && clockMs() >= filterCooldownUntilMs) {
                attempt(chain.filteringCandidates, true)?.let { return it }
                synchronized(stateLock) {
                    if (!current()) return null
                    filterCooldownUntilMs = clockMs() + filterRecoveryCooldownMs
                }
            }
            return attempt(chain.generalCandidates, false)
        } finally {
            unlinkGeneration()
            unlinkCaller()
        }
    }

    fun close() {
        running.set(false)
        synchronized(stateLock) { activeToken.get() }.cancel()
        try {
            socket?.close()
        } catch (_: Exception) {
        }
        socket = null
        workerPool.shutdownNow()
    }

    private fun publishStatus(next: ProxyDnsRelayStatus) {
        val prev = statusRef.getAndSet(next)
        if (prev.activeServerId != next.activeServerId ||
            prev.adblockDegraded != next.adblockDegraded ||
            prev.adblockEnabled != next.adblockEnabled
        ) {
            onStatusChanged?.invoke(next)
        }
    }

    companion object {
        private fun sanitizeChain(raw: ProxyDnsRelayChain): ProxyDnsRelayChain {
            val filters = raw.filteringCandidates
                .filter { it.isAdblock && it.type == "https" && it.host.isNotBlank() }
                .distinctBy { it.id }
            val generals = raw.generalCandidates
                .filter { !it.isAdblock && it.type == "https" && it.host.isNotBlank() }
                .distinctBy { it.id }
            return raw.copy(
                filteringCandidates = filters,
                generalCandidates = generals,
            )
        }

        private fun initialStatus(chain: ProxyDnsRelayChain): ProxyDnsRelayStatus {
            val degraded = chain.adblockEnabled && chain.filteringCandidates.isEmpty()
            val first = if (chain.adblockEnabled && !degraded) {
                chain.filteringCandidates.firstOrNull()
            } else {
                chain.generalCandidates.firstOrNull()
            }
            return ProxyDnsRelayStatus(
                activeServerLabel = first?.label ?: "1.1.1.1",
                activeServerId = first?.id ?: "default",
                adblockEnabled = chain.adblockEnabled,
                adblockDegraded = degraded,
            )
        }
    }
}
