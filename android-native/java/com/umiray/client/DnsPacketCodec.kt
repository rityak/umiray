package com.umiray.client

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.InetAddress

/**
 * Результат строгой проверки DNS-ответа по RFC 1035 и RFC 5452 §9.1.
 */
data class DnsValidationResult(
    val validPacket: Boolean,
    val rcode: Int = -1,
    val truncated: Boolean = false,
    val ipv4Answers: List<ByteArray> = emptyList(),
    val ipv6Answers: List<ByteArray> = emptyList(),
    val failureReason: String? = null,
) {
    /** Годный ответ для рабочего пути (`NOERROR` или `NXDOMAIN`, не обрезанный). */
    fun isUsableLiveResponse(): Boolean =
        validPacket && !truncated && (rcode == 0 || rcode == 3)

    /** Годный ответ для пробы DNS-кандидата (`NOERROR`, не обрезанный, есть реальный не-заглушечный A-адрес). */
    fun isValidProbeAnswer(): Boolean {
        if (!validPacket || truncated || rcode != 0 || ipv4Answers.isEmpty()) return false
        return ipv4Answers.all { ip -> !isStubIpv4(ip) }
    }

    companion object {
        fun invalid(reason: String): DnsValidationResult =
            DnsValidationResult(validPacket = false, failureReason = reason)

        fun isStubIpv4(ip: ByteArray): Boolean {
            if (ip.size != 4) return true
            val b0 = ip[0].toInt() and 0xFF
            val b1 = ip[1].toInt() and 0xFF
            val b2 = ip[2].toInt() and 0xFF
            val b3 = ip[3].toInt() and 0xFF
            // 0.0.0.0/8 и 127.0.0.0/8 часто используются провайдерами как DNS-заглушки
            return b0 == 0 || b0 == 127 || (b0 == 10 && b1 == 10 && b2 == 10 && b3 == 10)
        }
    }
}

/**
 * Чистый JVM-кодек и валидатор DNS-сообщений (RFC 1035 / RFC 5452 §9.1).
 * Не зависит от Android SDK и покрывается модульными тестами JUnit.
 */
object DnsPacketCodec {
    private const val MAX_POINTER_JUMPS = 16

    /** Собирает минимальный RFC 1035 DNS-запрос типа A (или заданного qtype) для домена. */
    fun buildQuery(domain: String, txId: Int, qtype: Int = 1): ByteArray {
        val baos = ByteArrayOutputStream()
        val dos = DataOutputStream(baos)
        dos.writeShort(txId and 0xFFFF)
        dos.writeShort(0x0100) // Standard query, Recursion Desired
        dos.writeShort(1) // QDCOUNT
        dos.writeShort(0) // ANCOUNT
        dos.writeShort(0) // NSCOUNT
        dos.writeShort(0) // ARCOUNT
        val clean = domain.trim().trim('.')
        if (clean.isNotEmpty()) {
            for (label in clean.split('.')) {
                val bytes = label.toByteArray(Charsets.UTF_8)
                require(bytes.size in 1..63) { "invalid DNS label length: ${bytes.size}" }
                dos.writeByte(bytes.size)
                dos.write(bytes)
            }
        }
        dos.writeByte(0)
        dos.writeShort(qtype and 0xFFFF)
        dos.writeShort(1) // QCLASS = IN
        return baos.toByteArray()
    }

    fun queryName(query: ByteArray): String? {
        if (query.size < 12 || readU16(query, 2) and 0xf800 != 0 || readU16(query, 4) != 1) return null
        val (name, end) = readName(query, 12) ?: return null
        return name.takeIf { end + 4 <= query.size }
    }

    /** Возвращает исходный TXID и Question без запроса к другому резолверу. */
    fun buildServfail(query: ByteArray): ByteArray? = buildError(query, 2)

    fun buildError(query: ByteArray, rcode: Int): ByteArray? {
        require(rcode in 0..15)
        if (queryName(query) == null) return null
        val qParsed = readName(query, 12) ?: return null
        val qEnd = qParsed.second + 4
        if (qEnd > query.size) return null
        val baos = ByteArrayOutputStream(qEnd)
        val dos = DataOutputStream(baos)
        dos.write(query[0].toInt() and 0xFF)
        dos.write(query[1].toInt() and 0xFF)
        val qFlags = readU16(query, 2)
        val rd = qFlags and 0x0100
        // QR=1, OPCODE=0, RA=1
        dos.writeShort(0x8080 or rd or rcode)
        dos.writeShort(1) // QDCOUNT
        dos.writeShort(0) // ANCOUNT
        dos.writeShort(0) // NSCOUNT
        dos.writeShort(0) // ARCOUNT
        dos.write(query, 12, qEnd - 12)
        return baos.toByteArray()
    }

    /**
     * Валидирует ответ [response] относительно исходного запроса [query] и адреса отправителя (RFC 5452 §9.1):
     * - проверяет IP и порт отправителя (если переданы);
     * - сверяет TXID, QR=1, OPCODE, QDCOUNT=1 и полное совпадение секции Question (QNAME/QTYPE/QCLASS);
     * - различает TC (обрезанный ответ), NOERROR (0), NXDOMAIN (3) и коды ошибок;
     * - корректно разбирает все ресурсные записи секции Answer (с поддержкой сжатия имён и защитой от циклов).
     */
    fun validateResponse(
        query: ByteArray,
        response: ByteArray,
        expectedSource: InetAddress? = null,
        expectedPort: Int? = null,
        actualSource: InetAddress? = null,
        actualPort: Int? = null,
    ): DnsValidationResult {
        if (expectedSource != null && actualSource != null && expectedSource != actualSource) {
            return DnsValidationResult.invalid("source_ip_mismatch")
        }
        if (expectedPort != null && actualPort != null && expectedPort != actualPort) {
            return DnsValidationResult.invalid("source_port_mismatch")
        }
        if (query.size < 12 || response.size < 12) {
            return DnsValidationResult.invalid("packet_too_short")
        }

        // 1. Transaction ID (RFC 5452 §9.1)
        if (query[0] != response[0] || query[1] != response[1]) {
            return DnsValidationResult.invalid("txid_mismatch")
        }

        val qFlags = readU16(query, 2)
        val rFlags = readU16(response, 2)
        val isResponse = (rFlags and 0x8000) != 0
        if (!isResponse) {
            return DnsValidationResult.invalid("not_a_response")
        }
        val qOpcode = (qFlags ushr 11) and 0x0F
        val rOpcode = (rFlags ushr 11) and 0x0F
        if (qOpcode != rOpcode) {
            return DnsValidationResult.invalid("opcode_mismatch")
        }

        val truncated = (rFlags and 0x0200) != 0
        val rcode = rFlags and 0x000F

        val qQdCount = readU16(query, 4)
        val rQdCount = readU16(response, 4)
        if (qQdCount != 1 || rQdCount != 1) {
            return DnsValidationResult.invalid("qdcount_mismatch")
        }

        // 2. Секция Question должна совпадать (QNAME без учёта регистра + QTYPE + QCLASS)
        val qParsed = readName(query, 12) ?: return DnsValidationResult.invalid("bad_query_qname")
        val qAfterName = qParsed.second
        if (qAfterName + 4 > query.size) return DnsValidationResult.invalid("truncated_query_question")
        val qType = readU16(query, qAfterName)
        val qClass = readU16(query, qAfterName + 2)

        val rParsed = readName(response, 12) ?: return DnsValidationResult.invalid("bad_resp_qname")
        val rAfterName = rParsed.second
        if (rAfterName + 4 > response.size) return DnsValidationResult.invalid("truncated_resp_question")
        val rType = readU16(response, rAfterName)
        val rClass = readU16(response, rAfterName + 2)

        if (!qParsed.first.equals(rParsed.first, ignoreCase = true) || qType != rType || qClass != rClass) {
            return DnsValidationResult.invalid("question_mismatch")
        }

        if (truncated) {
            return DnsValidationResult(
                validPacket = true,
                rcode = rcode,
                truncated = true,
                failureReason = "truncated_tc",
            )
        }

        // 3. Разбор Answer RR
        val anCount = readU16(response, 6)
        var offset = rAfterName + 4
        val v4 = mutableListOf<ByteArray>()
        val v6 = mutableListOf<ByteArray>()

        for (i in 0 until anCount) {
            if (offset >= response.size) {
                return DnsValidationResult.invalid("truncated_answer_rr")
            }
            val rrName = readName(response, offset) ?: return DnsValidationResult.invalid("bad_rr_name")
            offset = rrName.second
            if (offset + 10 > response.size) {
                return DnsValidationResult.invalid("truncated_rr_header")
            }
            val rrType = readU16(response, offset)
            val rrClass = readU16(response, offset + 2)
            // TTL = 4 bytes at offset + 4
            val rdLength = readU16(response, offset + 8)
            offset += 10
            if (offset + rdLength > response.size) {
                return DnsValidationResult.invalid("truncated_rr_rdata")
            }
            if (rrClass == 1) { // IN
                if (rrType == 1 && rdLength == 4) {
                    v4.add(response.copyOfRange(offset, offset + 4))
                } else if (rrType == 28 && rdLength == 16) {
                    v6.add(response.copyOfRange(offset, offset + 16))
                }
            }
            offset += rdLength
        }

        return DnsValidationResult(
            validPacket = true,
            rcode = rcode,
            truncated = false,
            ipv4Answers = v4,
            ipv6Answers = v6,
        )
    }

    private fun readU16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    /**
     * Читает доменное имя DNS начиная с [startOffset], поддерживая RFC 1035 указатели сжатия.
     * Возвращает `(name, nextOffsetAfterNameInOriginalStream)` или `null` при повреждённом пакете.
     */
    private fun readName(buf: ByteArray, startOffset: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var pos = startOffset
        var nextAfterOriginal = -1
        var jumped = false
        var jumps = 0

        while (true) {
            if (pos < 0 || pos >= buf.size) return null
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) nextAfterOriginal = pos + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= buf.size) return null
                val ptr = ((len and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                if (ptr >= buf.size) return null
                if (!jumped) {
                    nextAfterOriginal = pos + 2
                    jumped = true
                }
                jumps++
                if (jumps > MAX_POINTER_JUMPS) return null
                pos = ptr
            } else if ((len and 0xC0) == 0) {
                pos++
                if (pos + len > buf.size) return null
                if (sb.isNotEmpty()) sb.append('.')
                sb.append(String(buf, pos, len, Charsets.UTF_8))
                pos += len
            } else {
                // Зарезервированные биты 01 / 10 недопустимы
                return null
            }
        }
        if (nextAfterOriginal < 0) return null
        return sb.toString() to nextAfterOriginal
    }
}
