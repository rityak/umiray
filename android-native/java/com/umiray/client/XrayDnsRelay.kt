package com.umiray.client

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.ThreadPoolExecutor

/** Adapts the authenticated Xray HTTP outbound to DNS wire messages. Each CONNECT
 * authority selects one fixed DNS path and can never dial an arbitrary destination. */
internal class XrayDnsRelay(
    user: String,
    password: String,
    private val sessionToken: DnsCancelToken,
    private val resolve: (String, ByteArray, DnsCancelToken) -> ByteArray?,
) : AutoCloseable {
    private val key = ("Basic " + Base64.getEncoder().encodeToString("$user:$password".toByteArray())).toByteArray()
    private val listener = ServerSocket().apply { bind(InetSocketAddress(InetAddress.getByName(LOOPBACK), 0), 16) }
    val port: Int get() = listener.localPort
    private val sockets = ConcurrentHashMap.newKeySet<Socket>()
    private val workers = ThreadPoolExecutor(8, 24, 10, TimeUnit.SECONDS, ArrayBlockingQueue(24)) { task ->
        Thread(task, "umiray-xray-dns").apply { isDaemon = true }
    }
    private val detach = sessionToken.register { closeSockets() }

    fun start() {
        Thread({
            while (!listener.isClosed) {
                val socket = try {
                    listener.accept()
                } catch (_: IOException) {
                    break
                }
                sockets.add(socket)
                if (sessionToken.isCancelled() || listener.isClosed ||
                    runCatching { workers.execute { handle(socket) } }.isFailure
                ) {
                    sockets.remove(socket)
                    runCatching { socket.close() }
                }
            }
        }, "umiray-xray-dns-accept").apply { isDaemon = true }.start()
    }

    private fun handle(socket: Socket) {
        try {
            socket.use {
                val token = DnsCancelToken()
                val unlink = sessionToken.register { token.cancel() }
                try {
                    socket.soTimeout = 2_500
                    val input = DataInputStream(BufferedInputStream(socket.getInputStream()))
                    val output = DataOutputStream(BufferedOutputStream(socket.getOutputStream()))
                    val path = readConnect(input) ?: return
                    output.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                    output.flush()
                    socket.soTimeout = 6_000
                    while (!token.isCancelled()) {
                        val size = input.readUnsignedShort()
                        if (size < 12) return
                        val query = ByteArray(size).also { input.readFully(it) }
                        val answer = resolve(path, query, token) ?: DnsPacketCodec.buildServfail(query) ?: return
                        if (token.isCancelled()) return
                        output.writeShort(answer.size)
                        output.write(answer)
                        output.flush()
                    }
                } finally {
                    token.cancel()
                    unlink()
                }
            }
        } catch (_: IOException) {
        } finally {
            sockets.remove(socket)
        }
    }

    private fun readConnect(input: DataInputStream): String? {
        val header = StringBuilder()
        while (header.length < 4096 && !header.endsWith("\r\n\r\n")) {
            val value = input.read()
            if (value !in 0..127) return null
            header.append(value.toChar())
        }
        if (!header.endsWith("\r\n\r\n")) return null
        val lines = header.toString().dropLast(4).split("\r\n")
        val request = lines.first().split(' ')
        if (request.size != 3 || request[0] != "CONNECT" || request[2] != "HTTP/1.1") return null
        val path = request[1]
        if (path !in authorities) return null
        val auth = lines.drop(1).filter { it.substringBefore(':').equals("Proxy-Authorization", ignoreCase = true) }
        if (auth.size != 1 || !MessageDigest.isEqual(key, auth.single().substringAfter(':').trim().toByteArray())) {
            return null
        }
        return path
    }

    private fun closeSockets() {
        runCatching { listener.close() }
        sockets.forEach { runCatching { it.close() } }
        workers.shutdownNow()
    }

    override fun close() {
        detach()
        closeSockets()
    }

    companion object {
        const val LOOPBACK = "127.0.0.1"
        const val POLICY_HOST = "policy.dns.umiray.invalid"
        const val PROXY_HOST = "proxy.dns.umiray.invalid"
        const val BOOTSTRAP_HOST = "bootstrap.dns.umiray.invalid"
        const val POLICY_TARGET = "$POLICY_HOST:53"
        const val PROXY_TARGET = "$PROXY_HOST:53"
        const val BOOTSTRAP_TARGET = "$BOOTSTRAP_HOST:53"
        private val authorities = setOf(POLICY_TARGET, PROXY_TARGET, BOOTSTRAP_TARGET)
    }
}
