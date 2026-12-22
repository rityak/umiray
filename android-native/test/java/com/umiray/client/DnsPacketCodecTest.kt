package com.umiray.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.InetAddress

class DnsPacketCodecTest {

    private fun buildReply(
        query: ByteArray,
        txIdOverride: Int? = null,
        flags: Int = 0x8180,
        answers: List<Pair<Int, ByteArray>> = listOf(1 to byteArrayOf(93, 184.toByte(), 216.toByte(), 34)),
    ): ByteArray {
        val baos = ByteArrayOutputStream()
        val dos = DataOutputStream(baos)
        val qTx = ((query[0].toInt() and 0xFF) shl 8) or (query[1].toInt() and 0xFF)
        dos.writeShort(txIdOverride ?: qTx)
        dos.writeShort(flags)
        dos.writeShort(1) // QDCOUNT
        dos.writeShort(answers.size) // ANCOUNT
        dos.writeShort(0) // NSCOUNT
        dos.writeShort(0) // ARCOUNT
        dos.write(query, 12, query.size - 12)
        for ((rtype, rdata) in answers) {
            dos.writeShort(0xC00C) // compression pointer to QNAME at offset 12
            dos.writeShort(rtype)
            dos.writeShort(1) // IN
            dos.writeInt(60) // TTL
            dos.writeShort(rdata.size)
            dos.write(rdata)
        }
        return baos.toByteArray()
    }

    @Test
    fun validatesCleanAResponseAndRejectsSpoofing() {
        val q = DnsPacketCodec.buildQuery("example.com", 0x4242, 1)
        val good = buildReply(q)
        val src = InetAddress.getByName("77.88.8.8")

        val ok = DnsPacketCodec.validateResponse(q, good, src, 53, src, 53)
        assertTrue(ok.validPacket)
        assertTrue(ok.isUsableLiveResponse())
        assertTrue(ok.isValidProbeAnswer())
        assertEquals(1, ok.ipv4Answers.size)

        // Wrong source IP
        val wrongIp = DnsPacketCodec.validateResponse(q, good, src, 53, InetAddress.getByName("1.1.1.1"), 53)
        assertFalse(wrongIp.validPacket)
        assertEquals("source_ip_mismatch", wrongIp.failureReason)

        // Wrong source port
        val wrongPort = DnsPacketCodec.validateResponse(q, good, src, 53, src, 5353)
        assertFalse(wrongPort.validPacket)
        assertEquals("source_port_mismatch", wrongPort.failureReason)

        // Wrong TXID
        val wrongTx = DnsPacketCodec.validateResponse(q, buildReply(q, txIdOverride = 0x1111))
        assertFalse(wrongTx.validPacket)
        assertEquals("txid_mismatch", wrongTx.failureReason)

        // Wrong Question
        val otherQ = DnsPacketCodec.buildQuery("evil.com", 0x4242, 1)
        val wrongQ = DnsPacketCodec.validateResponse(q, buildReply(otherQ))
        assertFalse(wrongQ.validPacket)
        assertEquals("question_mismatch", wrongQ.failureReason)
    }

    @Test
    fun distinguishesNxdomainTruncatedServfailAndStubIps() {
        val q = DnsPacketCodec.buildQuery("nonexistent.invalid", 0x1234, 1)

        // NXDOMAIN (RCODE 3): usable for live resolution, NOT valid for probe
        val nx = DnsPacketCodec.validateResponse(q, buildReply(q, flags = 0x8183, answers = emptyList()))
        assertTrue(nx.validPacket)
        assertEquals(3, nx.rcode)
        assertTrue(nx.isUsableLiveResponse())
        assertFalse(nx.isValidProbeAnswer())

        // Truncated (TC=1): rejected for both live and probe
        val tc = DnsPacketCodec.validateResponse(q, buildReply(q, flags = 0x8380))
        assertTrue(tc.truncated)
        assertFalse(tc.isUsableLiveResponse())
        assertFalse(tc.isValidProbeAnswer())

        // SERVFAIL (RCODE 2): rejected
        val sf = DnsPacketCodec.validateResponse(q, buildReply(q, flags = 0x8182, answers = emptyList()))
        assertFalse(sf.isUsableLiveResponse())
        assertFalse(sf.isValidProbeAnswer())

        // ISP stub 0.0.0.0 and 127.0.0.1: rejected by probe validation even if trailing RR differs
        val stub0 = DnsPacketCodec.validateResponse(
            q,
            buildReply(q, answers = listOf(1 to byteArrayOf(0, 0, 0, 0), 1 to byteArrayOf(93, 184.toByte(), 216.toByte(), 34)))
        )
        assertFalse(stub0.isValidProbeAnswer())

        val stub127 = DnsPacketCodec.validateResponse(
            q,
            buildReply(q, answers = listOf(1 to byteArrayOf(127, 0, 0, 1)))
        )
        assertFalse(stub127.isValidProbeAnswer())
    }

    @Test
    fun resistsCyclicCompressionPointers() {
        val q = DnsPacketCodec.buildQuery("loop.example.com", 0x7777, 1)
        val baos = ByteArrayOutputStream()
        val dos = DataOutputStream(baos)
        dos.writeShort(0x7777)
        dos.writeShort(0x8180)
        dos.writeShort(1)
        dos.writeShort(1)
        dos.writeShort(0)
        dos.writeShort(0)
        dos.write(q, 12, q.size - 12)
        val loopOffset = baos.size()
        dos.writeShort(0xC000 or loopOffset) // self-referencing pointer!
        dos.writeShort(1)
        dos.writeShort(1)
        dos.writeInt(60)
        dos.writeShort(4)
        dos.write(byteArrayOf(1, 2, 3, 4))

        val res = DnsPacketCodec.validateResponse(q, baos.toByteArray())
        assertFalse(res.validPacket)
        assertEquals("bad_rr_name", res.failureReason)
    }
}
