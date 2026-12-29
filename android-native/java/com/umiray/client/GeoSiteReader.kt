package com.umiray.client

import java.io.File
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Locale

/**
 * Чистый Kotlin-ридер бинарных protobuf-файлов Xray (`geosite.dat` / `geoip.dat`).
 * Работает без внешних зависимостей и проверяет границы буфера, varint и валидность полей.
 */
object GeoSiteReader {
    private const val MAX_FIELD_NUMBER = 0x1fffffffL
    private const val WIRE_VARINT = 0
    private const val WIRE_BYTES = 2
    private val DOMAIN_PREFIXES = arrayOf("keyword:", "regexp:", "domain:", "full:")

    /**
     * Разбирает `GeoSiteList` в отображение `tagLowercase -> List<String>`
     * в синтаксисе Xray (`keyword:`, `regexp:`, `domain:`, `full:`).
     */
    fun decodeGeoSiteIndex(bytes: ByteArray): Map<String, List<String>> {
        val result = LinkedHashMap<String, List<String>>()
        parseGeoSiteList(bytes, result, countsOnly = null)
        return result
    }

    /**
     * Валидирует `GeoSiteList` и возвращает `tagLowercase -> count` без хранения строк доменов в памяти.
     */
    fun decodeGeoSiteCounts(bytes: ByteArray): Map<String, Int> {
        val counts = LinkedHashMap<String, Int>()
        parseGeoSiteList(bytes, index = null, countsOnly = counts)
        return counts
    }

    /**
     * Валидирует `GeoIPList` (`ip` строго 4 или 16 байт, `prefix <= 32` / `<= 128`)
     * и возвращает `tagLowercase -> count`.
     */
    fun decodeGeoIpCounts(bytes: ByteArray): Map<String, Int> {
        require(bytes.size <= RulesetStore.MAX_GEODATA_BYTES) { "GeoIP data exceeds maximum size" }
        val counts = LinkedHashMap<String, Int>()
        var totalEntries = 0
        var offset = 0
        val limit = bytes.size
        while (offset < limit) {
            val tag = readVarint(bytes, offset, limit)
            offset = nextOffset
            val fieldNum = tag ushr 3
            val wire = (tag and 7L).toInt()
            require(fieldNum == 1L && wire == WIRE_BYTES) {
                "Invalid GeoIPList field: number=$fieldNum wire=$wire"
            }
            val entryLen = readLength(bytes, offset, limit)
            val entryStart = nextOffset
            val entryEnd = entryStart + entryLen
            offset = entryEnd

            val (code, count) = parseGeoIpEntry(bytes, entryStart, entryEnd, totalEntries)
            totalEntries += count
            require(code !in counts) { "Duplicate GeoIP section: $code" }
            counts[code] = count
        }
        return counts
    }

    private fun parseGeoSiteList(
        bytes: ByteArray,
        index: MutableMap<String, List<String>>?,
        countsOnly: MutableMap<String, Int>?,
    ) {
        require(bytes.size <= RulesetStore.MAX_GEODATA_BYTES) { "GeoSite data exceeds maximum size" }
        var totalEntries = 0
        var offset = 0
        val limit = bytes.size
        while (offset < limit) {
            val tag = readVarint(bytes, offset, limit)
            offset = nextOffset
            val fieldNum = tag ushr 3
            val wire = (tag and 7L).toInt()
            require(fieldNum == 1L && wire == WIRE_BYTES) {
                "Invalid GeoSiteList field: number=$fieldNum wire=$wire"
            }
            val entryLen = readLength(bytes, offset, limit)
            val entryStart = nextOffset
            val entryEnd = entryStart + entryLen
            offset = entryEnd

            var pos = entryStart
            var code: String? = null
            val domains = if (index != null) ArrayList<String>() else null
            var count = 0

            while (pos < entryEnd) {
                val fieldStart = pos
                val entryTag = readVarint(bytes, pos, entryEnd)
                pos = nextOffset
                val entryField = entryTag ushr 3
                val entryWire = (entryTag and 7L).toInt()
                require(entryField in 1L..MAX_FIELD_NUMBER && entryWire == WIRE_BYTES) {
                    "Invalid GeoSite field: number=$entryField wire=$entryWire"
                }
                val valueLen = readLength(bytes, pos, entryEnd)
                val valueStart = nextOffset
                val valueEnd = valueStart + valueLen
                pos = valueEnd

                when (entryField) {
                    1L -> {
                        require(code == null && count == 0 && fieldStart == entryStart) {
                            "GeoSite country_code must be the first field and appear once"
                        }
                        require(
                            valueLen in 1..127 &&
                                bytes[entryStart] == 0x0a.toByte() &&
                                (bytes[entryStart + 1].toInt() and 0xFF) == valueLen &&
                                valueStart == entryStart + 2,
                        ) {
                            "GeoSite country_code header must be canonical 0x0a + 1-byte length"
                        }
                        code = decodeCountryCodeLower(bytes, valueStart, valueEnd)
                    }
                    2L -> {
                        require(code != null) { "GeoSite country_code must precede domain entries" }
                        totalEntries++
                        require(totalEntries <= RulesetStore.MAX_GEODATA_ENTRIES) {
                            "GeoSite entry count exceeds limit"
                        }
                        val rule = decodeDomain(bytes, valueStart, valueEnd, materialize = domains != null)
                        if (domains != null && rule != null) domains.add(rule)
                        count++
                    }
                    else -> throw IllegalArgumentException("Invalid GeoSite field: number=$entryField")
                }
            }

            require(code != null && count > 0) { "Empty or unnamed GeoSite section" }
            if (index != null) {
                require(code !in index) { "Duplicate GeoSite section: $code" }
                index[code] = domains!!
            }
            if (countsOnly != null) {
                require(code !in countsOnly) { "Duplicate GeoSite section: $code" }
                countsOnly[code] = count
            }
        }
    }

    private fun parseGeoIpEntry(bytes: ByteArray, start: Int, end: Int, totalEntriesSoFar: Int): Pair<String, Int> {
        var pos = start
        var code: String? = null
        var count = 0
        var total = totalEntriesSoFar
        while (pos < end) {
            val fieldStart = pos
            val entryTag = readVarint(bytes, pos, end)
            pos = nextOffset
            val entryField = entryTag ushr 3
            val entryWire = (entryTag and 7L).toInt()
            require(entryField in 1L..MAX_FIELD_NUMBER && entryWire == WIRE_BYTES) {
                "Invalid GeoIP field: number=$entryField wire=$entryWire"
            }
            val valueLen = readLength(bytes, pos, end)
            val valueStart = nextOffset
            val valueEnd = valueStart + valueLen
            pos = valueEnd

            when (entryField) {
                1L -> {
                    require(code == null && count == 0 && fieldStart == start) {
                        "GeoIP country_code must be the first field and appear once"
                    }
                    require(
                        valueLen in 1..127 &&
                            bytes[start] == 0x0a.toByte() &&
                            (bytes[start + 1].toInt() and 0xFF) == valueLen &&
                            valueStart == start + 2,
                    ) {
                        "GeoIP country_code header must be canonical 0x0a + 1-byte length"
                    }
                    code = decodeCountryCodeLower(bytes, valueStart, valueEnd)
                }
                2L -> {
                    require(code != null) { "GeoIP country_code must precede CIDR entries" }
                    total++
                    require(total <= RulesetStore.MAX_GEODATA_ENTRIES) {
                        "GeoIP entry count exceeds limit"
                    }
                    validateCidr(bytes, valueStart, valueEnd)
                    count++
                }
                else -> throw IllegalArgumentException("Invalid GeoIP field: number=$entryField")
            }
        }
        require(code != null && count > 0) { "Empty or unnamed GeoIP section" }
        return code to count
    }

    private fun decodeDomain(bytes: ByteArray, start: Int, end: Int, materialize: Boolean): String? {
        var pos = start
        var hasType = false
        var type = 0L
        var valueStart = -1
        var valueEnd = -1

        while (pos < end) {
            val fieldTag = readVarint(bytes, pos, end)
            pos = nextOffset
            val fieldNum = fieldTag ushr 3
            val wire = (fieldTag and 7L).toInt()
            when {
                fieldNum == 1L && wire == WIRE_VARINT && !hasType -> {
                    type = readVarint(bytes, pos, end)
                    pos = nextOffset
                    hasType = true
                }
                fieldNum == 2L && wire == WIRE_BYTES && valueStart < 0 -> {
                    val len = readLength(bytes, pos, end)
                    valueStart = nextOffset
                    valueEnd = valueStart + len
                    pos = valueEnd
                }
                else -> throw IllegalArgumentException("Invalid Domain field: number=$fieldNum wire=$wire")
            }
        }

        require(type in 0L until DOMAIN_PREFIXES.size.toLong()) { "Invalid Xray domain type: $type" }
        require(valueStart >= 0 && valueEnd > valueStart) { "Missing Domain value" }

        val valueLen = valueEnd - valueStart
        val ascii = isAscii(bytes, valueStart, valueEnd)
        if (!ascii) {
            validateUtf8(bytes, valueStart, valueEnd)
        }
        if (!materialize) return null
        val prefix = DOMAIN_PREFIXES[type.toInt()]
        return if (ascii) {
            buildString(prefix.length + valueLen) {
                append(prefix)
                for (i in valueStart until valueEnd) append(bytes[i].toInt().toChar())
            }
        } else {
            prefix + String(bytes, valueStart, valueLen, Charsets.UTF_8)
        }
    }

    private fun validateCidr(bytes: ByteArray, start: Int, end: Int) {
        var pos = start
        var hasIp = false
        var ipLen = 0
        var hasPrefix = false
        var prefix = 0L

        while (pos < end) {
            val fieldTag = readVarint(bytes, pos, end)
            pos = nextOffset
            val fieldNum = fieldTag ushr 3
            val wire = (fieldTag and 7L).toInt()
            when {
                fieldNum == 1L && wire == WIRE_BYTES && !hasIp -> {
                    ipLen = readLength(bytes, pos, end)
                    pos = nextOffset + ipLen
                    hasIp = true
                }
                fieldNum == 2L && wire == WIRE_VARINT && !hasPrefix -> {
                    prefix = readVarint(bytes, pos, end)
                    pos = nextOffset
                    hasPrefix = true
                }
                else -> throw IllegalArgumentException("Invalid CIDR field: number=$fieldNum wire=$wire")
            }
        }

        require(hasIp && (ipLen == 4 || ipLen == 16)) { "Invalid CIDR IP length: $ipLen" }
        val maxPrefix = if (ipLen == 4) 32L else 128L
        require(prefix in 0L..maxPrefix) { "Invalid CIDR prefix $prefix for $ipLen-byte IP" }
    }

    private fun decodeCountryCodeLower(bytes: ByteArray, start: Int, end: Int): String {
        val len = end - start
        require(len > 0) { "Empty geodata country_code" }
        for (i in start until end) {
            val c = bytes[i].toInt() and 0xFF
            val ok = (c in 'A'.code..'Z'.code) ||
                (c in '0'.code..'9'.code) ||
                (i > start && (c == '_'.code || c == '-'.code))
            require(ok) { "Invalid geodata country_code" }
        }
        return String(bytes, start, len, Charsets.US_ASCII).lowercase(Locale.ROOT)
    }

    private fun isAscii(bytes: ByteArray, start: Int, end: Int): Boolean {
        for (i in start until end) {
            if (bytes[i] < 0) return false
        }
        return true
    }

    private fun validateUtf8(bytes: ByteArray, start: Int, end: Int) {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        runCatching {
            decoder.decode(ByteBuffer.wrap(bytes, start, end - start))
        }.getOrElse {
            throw IllegalArgumentException("Invalid UTF-8 in Domain value", it)
        }
    }

    // Потокобезопасный курсор для varint через ThreadLocal исключает аллокации на 207k записях.
    private val cursor = ThreadLocal.withInitial { IntArray(1) }
    private var nextOffset: Int
        get() = cursor.get()!![0]
        set(value) {
            cursor.get()!![0] = value
        }

    private fun readVarint(bytes: ByteArray, offset: Int, limit: Int): Long {
        var result = 0L
        var pos = offset
        var shift = 0
        while (shift <= 63) {
            if (pos >= limit) throw IllegalArgumentException("Truncated protobuf varint")
            val b = bytes[pos++].toInt() and 0xFF
            if (shift == 63 && b > 1) throw IllegalArgumentException("Protobuf varint overflows uint64")
            result = result or ((b and 0x7F).toLong() shl shift)
            if (b < 0x80) {
                if (shift > 0 && b == 0) {
                    throw IllegalArgumentException("Non-canonical protobuf varint")
                }
                nextOffset = pos
                return result
            }
            shift += 7
        }
        throw IllegalArgumentException("Invalid protobuf varint")
    }

    private fun readLength(bytes: ByteArray, offset: Int, limit: Int): Int {
        val raw = readVarint(bytes, offset, limit)
        val afterLen = nextOffset
        if (raw < 0L || raw > (limit - afterLen).toLong()) {
            throw IllegalArgumentException("Truncated protobuf length-delimited field")
        }
        nextOffset = afterLen
        return raw.toInt()
    }
}

data class PinnedGeoSiteSnapshot(
    val manifestSha256: String?,
    val index: Map<String, List<String>>,
)

/**
 * Потокобезопасный кэш разобранного `geosite.dat` по `(manifestSha256, sha256)` или `(absolutePath, sha256)`.
 * Читает `rulesets.manifest.json` и `geosite.dat` под монитором [RulesetStore] (строгий порядок блокировок:
 * `RulesetStore` -> `GeoSiteCache.lock`), исключая гонку при атомарной подмене каталога.
 */
object GeoSiteCache {
    private data class Entry(
        val path: String,
        val sha256: String,
        val snapshot: PinnedGeoSiteSnapshot,
    )

    @Volatile
    private var cached: Entry? = null
    private val lock = Any()

    fun load(rulesetsDir: File): PinnedGeoSiteSnapshot {
        val dir = rulesetsDir.absoluteFile
        val file = File(dir, RulesetStore.GEOSITE_FILE)
        val path = file.path
        synchronized(RulesetStore) {
            val manifestSha256 = RulesetStore.currentManifestSha256(dir)
            val bytes = RulesetStore.readBoundedFile(file, RulesetStore.MAX_GEODATA_BYTES)
                ?: throw IllegalArgumentException("Missing or oversized geosite.dat: $path")
            val hash = RulesetStore.sha256Hex(bytes)
            synchronized(lock) {
                cached?.let {
                    val sameManifest = it.snapshot.manifestSha256 == manifestSha256
                    val keyMatches = if (manifestSha256 != null) true else it.path == path
                    if (it.sha256 == hash && sameManifest && keyMatches) return it.snapshot
                }
                val parsed = GeoSiteReader.decodeGeoSiteIndex(bytes)
                val snapshot = PinnedGeoSiteSnapshot(manifestSha256 = manifestSha256, index = parsed)
                cached = Entry(path, hash, snapshot)
                return snapshot
            }
        }
    }

    fun clear() {
        synchronized(lock) {
            cached = null
        }
    }
}
