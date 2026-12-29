package com.umiray.client

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress

class GeoSiteReaderTest {
    @get:Rule
    val tmp = TemporaryFolder()

    companion object {
        fun encodeVarint(value: Long): ByteArray {
            val out = ByteArrayOutputStream()
            var v = value
            while ((v and 0x7FL.inv()) != 0L) {
                out.write(((v.toInt() and 0x7F) or 0x80))
                v = v ushr 7
            }
            out.write(v.toInt())
            return out.toByteArray()
        }

        fun bytesField(number: Int, payload: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(encodeVarint(((number shl 3) or 2).toLong()))
            out.write(encodeVarint(payload.size.toLong()))
            out.write(payload)
            return out.toByteArray()
        }

        fun varintField(number: Int, value: Long): ByteArray {
            if (value == 0L) return ByteArray(0)
            val out = ByteArrayOutputStream()
            out.write(encodeVarint((number shl 3).toLong()))
            out.write(encodeVarint(value))
            return out.toByteArray()
        }

        fun encodeGeoSiteList(entries: Map<String, List<String>>): ByteArray {
            val kinds = mapOf("keyword" to 0L, "regexp" to 1L, "domain" to 2L, "full" to 3L)
            val out = ByteArrayOutputStream()
            for ((code, rules) in entries.toSortedMap()) {
                val entry = ByteArrayOutputStream()
                entry.write(bytesField(1, code.toByteArray(Charsets.US_ASCII)))
                for (rule in rules) {
                    val sep = rule.indexOf(':')
                    val kind = kinds.getValue(rule.substring(0, sep))
                    val value = rule.substring(sep + 1).toByteArray(Charsets.UTF_8)
                    val dom = ByteArrayOutputStream()
                    dom.write(varintField(1, kind))
                    dom.write(bytesField(2, value))
                    entry.write(bytesField(2, dom.toByteArray()))
                }
                out.write(bytesField(1, entry.toByteArray()))
            }
            return out.toByteArray()
        }

        fun encodeGeoIpList(entries: Map<String, List<Pair<ByteArray, Int>>>): ByteArray {
            val out = ByteArrayOutputStream()
            for ((code, cidrs) in entries.toSortedMap()) {
                val entry = ByteArrayOutputStream()
                entry.write(bytesField(1, code.toByteArray(Charsets.US_ASCII)))
                for ((ip, prefix) in cidrs) {
                    val cidr = ByteArrayOutputStream()
                    cidr.write(bytesField(1, ip))
                    cidr.write(varintField(2, prefix.toLong()))
                    entry.write(bytesField(2, cidr.toByteArray()))
                }
                out.write(bytesField(1, entry.toByteArray()))
            }
            return out.toByteArray()
        }

        fun ipv4(addr: String): ByteArray = InetAddress.getByName(addr).address
        fun ipv6(addr: String): ByteArray = InetAddress.getByName(addr).address
    }

    @Test
    fun roundTripsAllDomainTypesAndDefaultKeyword() {
        val input = mapOf(
            "RU" to listOf("domain:ya.ru", "full:exact.ru", "keyword:track", """regexp:^sub\.ya\.ru$"""),
            "QD-AI" to listOf("domain:openai.com", "domain:пример.рф"),
        )
        val raw = encodeGeoSiteList(input)
        val decoded = GeoSiteReader.decodeGeoSiteIndex(raw)
        assertEquals(input["RU"], decoded["ru"])
        assertEquals(input["QD-AI"], decoded["qd-ai"])
        assertEquals(mapOf("ru" to 4, "qd-ai" to 2), GeoSiteReader.decodeGeoSiteCounts(raw))
    }

    @Test
    fun validatesGeoIpCountsForIpv4AndIpv6() {
        val raw = encodeGeoIpList(
            mapOf(
                "RU" to listOf(ipv4("192.0.2.0") to 24, ipv6("2001:db8::") to 32, ipv4("0.0.0.0") to 0),
                "QD-WORK" to listOf(ipv4("198.51.100.1") to 32, ipv6("2001:db8::1") to 128),
            )
        )
        assertEquals(mapOf("ru" to 3, "qd-work" to 2), GeoSiteReader.decodeGeoIpCounts(raw))
    }

    @Test
    fun rejectsMalformedProtobufAndInvalidCidrs() {
        // Truncated varint
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(byteArrayOf(0x80.toByte()))
        }
        // Varint overflow uint64 (10th byte > 1)
        val overflow = ByteArray(10) { if (it < 9) 0x80.toByte() else 0x02 }
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(overflow)
        }
        // Truncated length-delimited payload
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(byteArrayOf(0x0a, 0x10, 0x0a, 0x02, 'R'.code.toByte(), 'U'.code.toByte()))
        }
        // Unknown domain type 4
        val badTypeEntry = ByteArrayOutputStream().apply {
            write(bytesField(1, "RU".toByteArray(Charsets.US_ASCII)))
            write(bytesField(2, varintField(1, 4) + bytesField(2, "ya.ru".toByteArray())))
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(bytesField(1, badTypeEntry))
        }
        // Invalid UTF-8 in domain value
        val badUtf8Entry = ByteArrayOutputStream().apply {
            write(bytesField(1, "RU".toByteArray(Charsets.US_ASCII)))
            write(bytesField(2, bytesField(2, byteArrayOf(0xFF.toByte(), 0xFE.toByte()))))
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(bytesField(1, badUtf8Entry))
        }
        // Duplicate GeoSite section
        val single = encodeGeoSiteList(mapOf("RU" to listOf("domain:ya.ru")))
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(single + single)
        }
        // Invalid CIDR IP length (3 bytes)
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoIpCounts(encodeGeoIpList(mapOf("RU" to listOf(byteArrayOf(1, 2, 3) to 24))))
        }
        // Invalid CIDR IPv4 prefix (33)
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoIpCounts(encodeGeoIpList(mapOf("RU" to listOf(ipv4("192.0.2.0") to 33))))
        }
        // Invalid CIDR IPv6 prefix (129)
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoIpCounts(encodeGeoIpList(mapOf("RU" to listOf(ipv6("2001:db8::") to 129))))
        }
    }

    @Test
    fun rejectsCountryCodeNotFirstOrDuplicated() {
        val domainPayload = varintField(1, 2L) + bytesField(2, "ya.ru".toByteArray(Charsets.UTF_8))
        val domainBeforeCode = ByteArrayOutputStream().apply {
            write(bytesField(2, domainPayload))
            write(bytesField(1, "RU".toByteArray(Charsets.US_ASCII)))
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(bytesField(1, domainBeforeCode))
        }

        val duplicateCode = ByteArrayOutputStream().apply {
            write(bytesField(1, "RU".toByteArray(Charsets.US_ASCII)))
            write(bytesField(1, "RU".toByteArray(Charsets.US_ASCII)))
            write(bytesField(2, domainPayload))
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteCounts(bytesField(1, duplicateCode))
        }

        val cidrPayload = bytesField(1, ipv4("192.0.2.0")) + varintField(2, 24L)
        val cidrBeforeCode = ByteArrayOutputStream().apply {
            write(bytesField(2, cidrPayload))
            write(bytesField(1, "RU".toByteArray(Charsets.US_ASCII)))
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoIpCounts(bytesField(1, cidrBeforeCode))
        }

        val duplicateGeoIpCode = ByteArrayOutputStream().apply {
            write(bytesField(1, "RU".toByteArray(Charsets.US_ASCII)))
            write(bytesField(1, "US".toByteArray(Charsets.US_ASCII)))
            write(bytesField(2, cidrPayload))
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoIpCounts(bytesField(1, duplicateGeoIpCode))
        }
    }

    @Test
    fun rejectsNonCanonicalVarintAndOverlongCountryCodeHeader() {
        val domainPayload = varintField(1, 2L) + bytesField(2, "ya.ru".toByteArray(Charsets.UTF_8))
        val validEntry = bytesField(1, "RU".toByteArray(Charsets.US_ASCII)) + bytesField(2, domainPayload)

        // Overlong outer GeoSiteList tag: 0x8a 0x00 instead of 0x0a
        val overlongOuterTag = ByteArrayOutputStream().apply {
            write(0x8a)
            write(0x00)
            write(encodeVarint(validEntry.size.toLong()))
            write(validEntry)
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(overlongOuterTag)
        }

        // Overlong inner country_code tag: 0x8a 0x00 instead of 0x0a
        val overlongCodeTagEntry = ByteArrayOutputStream().apply {
            write(0x8a)
            write(0x00)
            write(0x02)
            write("RU".toByteArray(Charsets.US_ASCII))
            write(bytesField(2, domainPayload))
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(bytesField(1, overlongCodeTagEntry))
        }

        // Overlong inner country_code length: 0x82 0x00 instead of 0x02
        val overlongCodeLenEntry = ByteArrayOutputStream().apply {
            write(0x0a)
            write(0x82)
            write(0x00)
            write("RU".toByteArray(Charsets.US_ASCII))
            write(bytesField(2, domainPayload))
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteIndex(bytesField(1, overlongCodeLenEntry))
        }

        // country_code length 128 bytes (> 127, 2-byte length breaks Xray prefix[1])
        val longCodeEntry = bytesField(1, "A".repeat(128).toByteArray(Charsets.US_ASCII)) + bytesField(2, domainPayload)
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoSiteCounts(bytesField(1, longCodeEntry))
        }

        // Same for GeoIPList: overlong country_code length
        val cidrPayload = bytesField(1, ipv4("192.0.2.0")) + varintField(2, 24L)
        val overlongGeoIpEntry = ByteArrayOutputStream().apply {
            write(0x0a)
            write(0x82)
            write(0x00)
            write("RU".toByteArray(Charsets.US_ASCII))
            write(bytesField(2, cidrPayload))
        }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            GeoSiteReader.decodeGeoIpCounts(bytesField(1, overlongGeoIpEntry))
        }
    }

    @Test
    fun cacheReusesParsedIndexAndInvalidatesOnContentChange() {
        GeoSiteCache.clear()
        val dir = tmp.newFolder("rulesets")
        val file = File(dir, RulesetStore.GEOSITE_FILE)
        file.writeBytes(encodeGeoSiteList(mapOf("RU" to listOf("domain:ya.ru"))))

        val first = GeoSiteCache.load(dir)
        val second = GeoSiteCache.load(dir)
        assertSame(first, second)
        assertNull(first.manifestSha256)
        assertEquals(listOf("domain:ya.ru"), first.index["ru"])

        file.writeBytes(encodeGeoSiteList(mapOf("RU" to listOf("domain:gosuslugi.ru"))))
        val third = GeoSiteCache.load(dir)
        assertEquals(listOf("domain:gosuslugi.ru"), third.index["ru"])
        assertFalse(first === third)
    }

    @Test
    fun parsesRealCachedGeoSiteAndGeoIpDatasetsWhenPresent() {
        val cacheDir = File(System.getProperty("user.home"), ".cache/umiray-reload/android/rulesets")
        val geoSiteFile = File(cacheDir, RulesetStore.GEOSITE_FILE)
        val geoIpFile = File(cacheDir, RulesetStore.GEOIP_FILE)
        assumeTrue("Real cached rulesets not present at $cacheDir", geoSiteFile.isFile && geoIpFile.isFile)

        GeoSiteCache.clear()
        val t0 = System.nanoTime()
        val snapshot = GeoSiteCache.load(cacheDir)
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000.0
        val cachedHit = GeoSiteCache.load(cacheDir)
        assertSame(snapshot, cachedHit)
        assertNotNull(snapshot.manifestSha256)
        val sites = snapshot.index

        val ips = GeoSiteReader.decodeGeoIpCounts(geoIpFile.readBytes())
        val adblock = sites.getValue("category-ads-all")
        val ru = sites.getValue("ru")
        println(
            "GeoSiteReader real dataset: geosite parse=${"%.1f".format(elapsedMs)} ms, " +
                "adblock=${adblock.size} entries, ru=${ru.size} entries, geoip.ru=${ips["ru"]} CIDRs"
        )
        assertTrue("Expected >200k AdBlock entries, got ${adblock.size}", adblock.size > 200_000)
        assertTrue(ips.getValue("ru") > 10_000)

        val dns = XrayDnsPolicy(
            rules = listOf(org.json.JSONObject().put("outboundTag", "direct").put("domain", org.json.JSONArray(listOf("geosite:ru")))),
            directTags = setOf("direct"),
            blockTags = setOf("block"),
            defaultDirect = false,
            adblockRules = listOf(org.json.JSONObject().put("outboundTag", "block").put("domain", org.json.JSONArray(listOf("geosite:category-ads-all")))),
            localRuleCount = 1,
            geoSiteResolver = { tag -> sites[tag] },
        )
        assertEquals(XrayDnsPath.DIRECT, dns.path("ya.ru"))
        assertEquals(XrayDnsPath.DIRECT, dns.path("gosuslugi.ru"))
        assertEquals(XrayDnsPath.BLOCK, dns.path("ads.googleadservices.com"))
    }
}
