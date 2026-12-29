package com.umiray.client

import umirayxray.Callbacks
import umirayxray.Umirayxray

/**
 * In-process Xray control for the service and Smart. The service owns the TUN
 * descriptor and serializes its operations, including selection and rollback.
 * Callbacks run on native threads and must not call back into this bridge.
 */
internal object XrayBridge {
    fun validate(config: String, dir: String) = Umirayxray.validate(config, dir)

    fun start(
        config: String,
        dir: String,
        fd: Int,
        generation: Long,
        protect: (Int) -> Boolean,
        owner: (String, String, Int, String, Int) -> Int,
    ) {
        Umirayxray.start(config, dir, fd, generation, object : Callbacks {
            override fun protect(fd: Int): Boolean =
                runCatching { protect.invoke(fd) }.getOrDefault(false)

            override fun owner(
                network: String,
                sourceIp: String,
                sourcePort: Int,
                destinationIp: String,
                destinationPort: Int,
            ): Int = runCatching {
                owner.invoke(network, sourceIp, sourcePort, destinationIp, destinationPort)
            }.getOrDefault(-1)
        })
    }

    fun stop() = Umirayxray.stop()

    fun running(generation: Long): Boolean = Umirayxray.running(generation)

    fun selection(generation: Long, group: String, expected: String, target: String): String =
        Umirayxray.selection(generation, group, expected, target)
}
