package com.umiray.client

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64

class RulesetStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun buildSyntheticBundle(label: String, cidrPrefix: String = "192.0.2.0"): Map<String, ByteArray> {
        val sites = LinkedHashMap<String, List<String>>()
        val ips = LinkedHashMap<String, List<Pair<ByteArray, Int>>>()
        for (id in RulesetStore.CATALOG_IDS) {
            val sep = id.indexOf(':')
            val ns = id.substring(0, sep)
            val name = id.substring(sep + 1)
            val code = (if (ns == "qd") "qd-$name" else name).uppercase()
            if (ns != "geoip") {
                sites[code] = listOf("domain:$label-$name.example")
            }
            if (id == "geoip:ru" || id == "qd:games" || id == "qd:messengers" || id == "qd:work") {
                ips[code] = listOf(GeoSiteReaderTest.ipv4(cidrPrefix) to 24)
            }
        }
        return mapOf(
            RulesetStore.GEOSITE_FILE to GeoSiteReaderTest.encodeGeoSiteList(sites),
            RulesetStore.GEOIP_FILE to GeoSiteReaderTest.encodeGeoIpList(ips),
        )
    }

    private fun manifestObjFor(
        files: Map<String, ByteArray>,
        version: Int = RulesetStore.MANIFEST_VERSION,
        serial: Long = 1L,
        extra: Map<String, Any> = emptyMap(),
    ): JSONObject {
        val filesObj = JSONObject()
        for ((name, bytes) in files) filesObj.put(name, RulesetStore.sha256Hex(bytes))

        val tagsObj = JSONObject()
        for (id in RulesetStore.CATALOG_IDS.sorted()) {
            val sep = id.indexOf(':')
            val ns = id.substring(0, sep)
            val name = id.substring(sep + 1)
            val codeLower = if (ns == "qd") "qd-$name" else name
            val hasDomains = ns != "geoip"
            val hasIps = id == "geoip:ru" || id == "qd:games" || id == "qd:messengers" || id == "qd:work"
            val tag = JSONObject()
                .put("domains", if (hasDomains) 1 else 0)
                .put("ips", if (hasIps) 1 else 0)
            if (hasDomains) tag.put("geosite", codeLower)
            if (hasIps) tag.put("geoip", codeLower)
            tagsObj.put(id, tag)
        }
        val root = JSONObject()
            .put("version", version)
            .put("serial", serial)
            .put("files", filesObj)
            .put("tags", tagsObj)
        for ((k, v) in extra) root.put(k, v)
        return root
    }

    private fun generateEd25519(): KeyPair =
        KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    private fun signManifest(obj: JSONObject, keyPair: KeyPair): Pair<String, Map<String, ByteArray>> {
        val spki = keyPair.public.encoded
        val keyId = RulesetStore.sha256Hex(spki)
        val unsigned = JSONObject(obj.toString())
            .put("signature_alg", "Ed25519")
            .put("key_id", keyId)
        val payload = RulesetStore.canonicalManifestPayload(unsigned.toString())
        val sig = Signature.getInstance("Ed25519").run {
            initSign(keyPair.private)
            update(payload)
            sign()
        }
        unsigned.put("signature_b64", Base64.getEncoder().encodeToString(sig))
        return unsigned.toString() to mapOf(keyId to spki)
    }

    private fun install(dir: File, files: Map<String, ByteArray>, serial: Long = 1L): RulesetSyncReport {
        val manifest = manifestObjFor(files, serial = serial).toString()
        val report = RulesetStore.syncRulesets(files, manifest, dir)
        assertTrue(report.errors.toString(), report.usable)
        assertTrue(report.errors.toString(), report.errors.isEmpty())
        return report
    }

    @Test
    fun canonicalManifestMatchesPythonRulesWithoutEscapingSlashes() {
        val raw = """{"z":"a/b","signature_b64":"ignored","a":{"d":2,"c":"тест\nok"}}"""
        val canonical = RulesetStore.canonicalManifestPayload(raw).toString(Charsets.UTF_8)
        assertEquals("""{"a":{"c":"тест\nok","d":2},"z":"a/b"}""", canonical)
    }

    @Test
    fun updatesV4BundlesAndRestoresWholeVerifiedBackup() {
        val dir = tmp.newFolder("rulesets")
        val backup = File(tmp.root, "rulesets.previous")
        val v1 = buildSyntheticBundle("v1", "192.0.2.0")
        val v2 = buildSyntheticBundle("v2", "198.51.100.0")

        assertEquals(RulesetStore.GEO_DATA_FILES, install(dir, v1, serial = 1L).updated.toSet())
        assertEquals(RulesetStore.GEO_DATA_FILES, install(dir, v2, serial = 2L).updated.toSet())
        assertEquals(RulesetStore.GEO_DATA_FILES, install(dir, v2, serial = 2L).unchanged.toSet())
        for ((name, data) in v2) assertArrayEquals(data, File(dir, name).readBytes())
        for ((name, data) in v1) assertArrayEquals(data, File(backup, name).readBytes())

        // Corrupt current directory and pass broken update -> restores v1 from backup.
        File(dir, RulesetStore.GEOSITE_FILE).writeBytes(byteArrayOf(1, 2, 3))
        val badUpdate = v2 + (RulesetStore.GEOSITE_FILE to byteArrayOf(9, 9, 9))
        val report = RulesetStore.syncRulesets(badUpdate, manifestObjFor(v2, serial = 3L).toString(), dir)
        assertTrue(report.usable)
        assertTrue("${RulesetStore.GEOSITE_FILE}: sha256_mismatch" in report.errors)
        assertEquals(RulesetStore.GEO_DATA_FILES, report.rolledBack.toSet())
        for ((name, data) in v1) assertArrayEquals(data, File(dir, name).readBytes())

        assertTrue(RulesetStore.syncRulesets(emptyMap(), null, dir).usable)
    }

    @Test
    fun rejectsInvalidManifestsAndMismatchedProtobufBeforeAnyWrite() {
        val dir = tmp.newFolder("rulesets")
        val files = buildSyntheticBundle("a")

        assertFalse(RulesetStore.syncRulesets(files, null, dir).usable)
        assertFalse(RulesetStore.syncRulesets(files, manifestObjFor(files, version = 3).toString(), dir).usable)
        assertFalse(RulesetStore.syncRulesets(files, manifestObjFor(files, serial = 0).toString(), dir).usable)
        assertTrue(dir.listFiles().orEmpty().isEmpty())

        install(dir, files, serial = 1L)

        val partial = mapOf(RulesetStore.GEOSITE_FILE to files.getValue(RulesetStore.GEOSITE_FILE))
        val incomplete = RulesetStore.syncRulesets(partial, manifestObjFor(files, serial = 2L).toString(), dir)
        assertTrue(incomplete.usable)
        assertTrue("incomplete_rulesets" in incomplete.errors)

        val badProto = mapOf(
            RulesetStore.GEOSITE_FILE to byteArrayOf(0x0a, 0x05, 0x01),
            RulesetStore.GEOIP_FILE to files.getValue(RulesetStore.GEOIP_FILE),
        )
        val protoReport = RulesetStore.syncRulesets(badProto, manifestObjFor(badProto, serial = 2L).toString(), dir)
        assertTrue(protoReport.usable)
        assertTrue("${RulesetStore.GEOSITE_FILE}: invalid_protobuf" in protoReport.errors)

        val wrongTags = manifestObjFor(files, serial = 2L).apply {
            getJSONObject("tags").getJSONObject("geosite:ru").put("domains", 99)
        }.toString()
        val tagReport = RulesetStore.syncRulesets(files, wrongTags, dir)
        assertTrue(tagReport.usable)
        assertTrue("manifest_tags_mismatch" in tagReport.errors)
        for ((name, data) in files) assertArrayEquals(data, File(dir, name).readBytes())
    }

    @Test
    fun removesLegacySrsAndOldJsonFilesAfterSuccessfulSync() {
        val dir = tmp.newFolder("rulesets")
        val obsolete = listOf(
            "rs_geoip_ru.srs",
            "rs_geoip_ru.srs.bak",
            "rs_geoip_ru.srs.bak.sha256",
            "qd:ai.json",
            "geosite:category-ads-all.json",
            "geoip:ru.json",
        )
        for (name in obsolete) File(dir, name).writeText("legacy")
        assertFalse(RulesetStore.syncRulesets(emptyMap(), null, dir).usable)
        assertTrue(obsolete.all { File(dir, it).exists() })

        val report = install(dir, buildSyntheticBundle("v1"), serial = 1L)
        assertEquals(obsolete.toSet(), report.removed.toSet())
        assertTrue(obsolete.none { File(dir, it).exists() })
        assertTrue(File(dir, RulesetStore.GEOSITE_FILE).isFile)
        assertTrue(File(dir, RulesetStore.GEOIP_FILE).isFile)
        assertTrue(File(dir, RulesetStore.MANIFEST_NAME).isFile)
    }

    @Test
    fun verifiesAndAppliesSignedEd25519OtaAndBlocksTamperUntrustedAndDowngrade() {
        val dir = tmp.newFolder("rulesets")
        val trustedKey = generateEd25519()
        val untrustedKey = generateEd25519()

        val v1 = buildSyntheticBundle("v1", "192.0.2.0")
        install(dir, v1, serial = 1L)

        // Valid signed OTA serial=2 > 1
        val v2 = buildSyntheticBundle("v2", "198.51.100.0")
        val (signedV2, trustMap) = signManifest(
            manifestObjFor(v2, serial = 2L, extra = mapOf("source" to "https://example.invalid/rulesets")),
            trustedKey,
        )
        val verification = RulesetStore.verifySignedOtaManifest(signedV2, trustMap)
        assertTrue(verification.toString(), verification.valid)
        assertEquals(2L, verification.serial)
        assertNull(verification.error)

        val otaReport = RulesetStore.applySignedOtaRulesets(v2, signedV2, dir, trustMap)
        assertTrue(otaReport.errors.toString(), otaReport.usable)
        assertTrue(otaReport.errors.toString(), otaReport.errors.isEmpty())
        assertEquals(RulesetStore.GEO_DATA_FILES, otaReport.updated.toSet())
        for ((name, data) in v2) assertArrayEquals(data, File(dir, name).readBytes())

        // APK sync with older bundled serial=1 must NOT downgrade newer trusted OTA serial=2
        val apkSync = RulesetStore.syncRulesets(
            v1,
            manifestObjFor(v1, serial = 1L).toString(),
            dir,
            trustedOtaSpkiByKeyId = trustMap,
        )
        assertTrue(apkSync.usable)
        assertTrue(apkSync.errors.isEmpty())
        assertTrue(apkSync.updated.isEmpty())
        for ((name, data) in v2) assertArrayEquals(data, File(dir, name).readBytes())

        // Explicit allowDowngrade=true still allows forced rollback if requested
        val forced = RulesetStore.syncRulesets(v1, manifestObjFor(v1, serial = 1L).toString(), dir, allowDowngrade = true)
        assertTrue(forced.usable)
        assertEquals(RulesetStore.GEO_DATA_FILES, forced.updated.toSet())
        // Re-apply OTA v2 for further OTA rejection checks
        assertTrue(RulesetStore.applySignedOtaRulesets(v2, signedV2, dir, trustMap).errors.isEmpty())

        // Tampered manifest byte -> rejected
        val tampered = JSONObject(signedV2).put("source", "https://evil.invalid/rulesets").toString()
        val tamperedCheck = RulesetStore.verifySignedOtaManifest(tampered, trustMap)
        assertFalse(tamperedCheck.valid)
        assertEquals("invalid_signature", tamperedCheck.error)
        val tamperedApply = RulesetStore.applySignedOtaRulesets(v2, tampered, dir, trustMap)
        assertTrue(tamperedApply.usable)
        assertEquals(listOf("invalid_signature"), tamperedApply.errors)

        // Untrusted key_id -> rejected
        val v3 = buildSyntheticBundle("v3")
        val (signedUntrusted, _) = signManifest(manifestObjFor(v3, serial = 3L), untrustedKey)
        val untrustedCheck = RulesetStore.verifySignedOtaManifest(signedUntrusted, trustMap)
        assertFalse(untrustedCheck.valid)
        assertEquals("untrusted_key_id", untrustedCheck.error)
        val untrustedApply = RulesetStore.applySignedOtaRulesets(v3, signedUntrusted, dir, trustMap)
        assertTrue(untrustedApply.usable)
        assertEquals(listOf("untrusted_key_id"), untrustedApply.errors)

        // Downgrade serial=1 <= 2 (and equal serial=2 <= 2) -> rejected
        val (signedDowngrade, _) = signManifest(manifestObjFor(v1, serial = 1L), trustedKey)
        val downgradeReport = RulesetStore.applySignedOtaRulesets(v1, signedDowngrade, dir, trustMap)
        assertTrue(downgradeReport.usable)
        assertEquals(listOf("downgrade_rejected"), downgradeReport.errors)
        val equalReport = RulesetStore.applySignedOtaRulesets(v2, signedV2, dir, trustMap)
        assertTrue(equalReport.usable)
        assertEquals(listOf("downgrade_rejected"), equalReport.errors)
        for ((name, data) in v2) assertArrayEquals(data, File(dir, name).readBytes())
    }

    @Test
    fun restoresBackupAfterInterruptionBeforeDirectorySwitch() {
        val dir = tmp.newFolder("rulesets")
        val files = buildSyntheticBundle("v1", "192.0.2.0")
        install(dir, files, serial = 1L)
        assertTrue(dir.renameTo(File(tmp.root, "rulesets.previous")))
        val report = RulesetStore.syncRulesets(emptyMap(), null, dir)
        assertTrue(report.usable)
        assertEquals(RulesetStore.GEO_DATA_FILES, report.rolledBack.toSet())
        for ((name, data) in files) assertArrayEquals(data, File(dir, name).readBytes())
    }

    @Test
    fun restoresNewerTrustedOtaFromBackupWhenDirectoryMissingAndRefusesApkDowngrade() {
        val dir = tmp.newFolder("rulesets")
        val backup = File(tmp.root, "rulesets.previous")
        val trustedKey = generateEd25519()
        val v1 = buildSyntheticBundle("v1", "192.0.2.0")
        val v10 = buildSyntheticBundle("v10", "198.51.100.0")
        val (signedV10, trustMap) = signManifest(manifestObjFor(v10, serial = 10L), trustedKey)

        install(dir, v1, serial = 1L)
        assertTrue(RulesetStore.applySignedOtaRulesets(v10, signedV10, dir, trustMap).errors.isEmpty())

        // Simulate crash between directory.renameTo(backup) and next.renameTo(directory):
        // directory is gone, backup holds verified trusted OTA serial=10.
        assertTrue(backup.deleteRecursively())
        assertTrue(dir.renameTo(backup))
        assertFalse(dir.exists())

        val apkSync = RulesetStore.syncRulesets(
            v1,
            manifestObjFor(v1, serial = 1L).toString(),
            dir,
            trustedOtaSpkiByKeyId = trustMap,
        )
        assertTrue(apkSync.errors.toString(), apkSync.usable)
        assertTrue(apkSync.errors.toString(), apkSync.errors.isEmpty())
        assertTrue(apkSync.updated.isEmpty())
        assertEquals(RulesetStore.GEO_DATA_FILES, apkSync.rolledBack.toSet())
        for ((name, data) in v10) assertArrayEquals(data, File(dir, name).readBytes())
        assertEquals(RulesetStore.sha256Hex(signedV10.toByteArray(Charsets.UTF_8)), RulesetStore.currentManifestSha256(dir))
    }

    @Test
    fun overwritesUntrustedLocalHigherSerialWithTrustedApkBundle() {
        val dir = tmp.newFolder("rulesets")
        val trustedKey = generateEd25519()
        val untrustedKey = generateEd25519()
        val trustedSpki = trustedKey.public.encoded
        val trustMap = mapOf(RulesetStore.sha256Hex(trustedSpki) to trustedSpki)

        val v1 = buildSyntheticBundle("v1", "192.0.2.0")
        val forged = buildSyntheticBundle("forged", "203.0.113.0")

        // Case 1: forged unsigned serial=99 on disk -> overwritten by trusted APK serial=1
        install(dir, forged, serial = 99L)
        val reportUnsigned = RulesetStore.syncRulesets(
            v1,
            manifestObjFor(v1, serial = 1L).toString(),
            dir,
            trustedOtaSpkiByKeyId = trustMap,
        )
        assertTrue(reportUnsigned.usable)
        assertEquals(RulesetStore.GEO_DATA_FILES, reportUnsigned.updated.toSet())
        for ((name, data) in v1) assertArrayEquals(data, File(dir, name).readBytes())

        // Case 2: forged serial=99 signed by untrusted key in backup (directory missing) -> overwritten
        val (signedUntrusted, _) = signManifest(manifestObjFor(forged, serial = 99L), untrustedKey)
        val backup = File(tmp.root, "rulesets.previous")
        assertTrue(backup.deleteRecursively())
        assertTrue(dir.renameTo(backup))
        File(backup, RulesetStore.MANIFEST_NAME).writeText(signedUntrusted, Charsets.UTF_8)
        for ((name, data) in forged) File(backup, name).writeBytes(data)

        val reportUntrustedBackup = RulesetStore.syncRulesets(
            v1,
            manifestObjFor(v1, serial = 1L).toString(),
            dir,
            trustedOtaSpkiByKeyId = trustMap,
        )
        assertTrue(reportUntrustedBackup.usable)
        assertEquals(RulesetStore.GEO_DATA_FILES, reportUntrustedBackup.updated.toSet())
        for ((name, data) in v1) assertArrayEquals(data, File(dir, name).readBytes())

        // Case 3: unsigned local serial=99 with empty trust map -> overwritten
        install(dir, forged, serial = 99L)
        val reportEmptyTrust = RulesetStore.syncRulesets(v1, manifestObjFor(v1, serial = 1L).toString(), dir)
        assertTrue(reportEmptyTrust.usable)
        assertEquals(RulesetStore.GEO_DATA_FILES, reportEmptyTrust.updated.toSet())
        for ((name, data) in v1) assertArrayEquals(data, File(dir, name).readBytes())
    }

    @Test
    fun pinsActiveGenerationReusesImmutableDirAndPrunesInactive() {
        GeoSiteCache.clear()
        val dir = tmp.newFolder("rulesets")
        val sessionsRoot = File(tmp.root, "rulesets.sessions")
        val trustedKey = generateEd25519()

        val v1 = buildSyntheticBundle("v1", "192.0.2.0")
        install(dir, v1, serial = 1L)
        val sha1 = RulesetStore.currentManifestSha256(dir)!!

        val pinned1 = RulesetStore.pinActiveGeneration(dir, sessionsRoot)
        assertEquals(sha1, pinned1.manifestSha256)
        assertEquals(1L, pinned1.serial)
        assertEquals(File(sessionsRoot, sha1).absoluteFile, pinned1.dir.absoluteFile)
        val cached1 = GeoSiteCache.load(pinned1.dir)
        assertEquals(sha1, cached1.manifestSha256)
        assertEquals(listOf("domain:v1-ru.example"), cached1.index["ru"])

        // Reuse existing pinned directory
        val pinned1Again = RulesetStore.pinActiveGeneration(dir, sessionsRoot)
        assertEquals(pinned1, pinned1Again)

        // Apply OTA v2 while keeping v1 pinned for an active session
        val v2 = buildSyntheticBundle("v2", "198.51.100.0")
        val (signedV2, trustMap) = signManifest(manifestObjFor(v2, serial = 2L), trustedKey)
        RulesetStore.setTrustedOtaKeysForTesting(trustMap)
        try {
            assertTrue(RulesetStore.applySignedOtaRulesets(v2, signedV2, dir).errors.isEmpty())
            val sha2 = RulesetStore.currentManifestSha256(dir)!!

            val pinned2 = RulesetStore.pinActiveGeneration(dir, sessionsRoot, keepManifestSha256 = setOf(sha1))
            assertEquals(sha2, pinned2.manifestSha256)
            assertTrue(pinned1.dir.isDirectory)
            assertTrue(pinned2.dir.isDirectory)
            assertTrue(RulesetStore.verifyPinnedGeneration(pinned1))
            assertTrue(RulesetStore.verifyPinnedGeneration(pinned2))
            // Old pinned snapshot remains untouched and serves v1 even after live dir switched to v2
            assertEquals(listOf("domain:v1-ru.example"), GeoSiteCache.load(pinned1.dir).index["ru"])
            assertEquals(listOf("domain:v2-ru.example"), GeoSiteCache.load(pinned2.dir).index["ru"])

            // Pin without keeping sha1 prunes the old generation
            RulesetStore.pinActiveGeneration(dir, sessionsRoot)
            assertFalse(pinned1.dir.exists())
            assertFalse(RulesetStore.verifyPinnedGeneration(pinned1))
            assertTrue(pinned2.dir.isDirectory)
        } finally {
            RulesetStore.setTrustedOtaKeysForTesting(null)
        }
    }

    @Test
    fun enforcesResourceLimitsOnManifestDepthNumberSignatureAndGeodata() {
        val dir = tmp.newFolder("rulesets")
        val trustedKey = generateEd25519()
        val v1 = buildSyntheticBundle("v1")
        val (signedV1, trustMap) = signManifest(manifestObjFor(v1, serial = 1L), trustedKey)

        // Oversized manifest (> MAX_MANIFEST_BYTES)
        val hugePad = "a".repeat(RulesetStore.MAX_MANIFEST_BYTES + 10)
        val hugeManifest = JSONObject(signedV1).put("pad", hugePad).toString()
        assertFalse(RulesetStore.verifySignedOtaManifest(hugeManifest, trustMap).valid)
        assertFalse(RulesetStore.syncRulesets(v1, hugeManifest, dir).usable)
        try {
            RulesetStore.canonicalManifestPayload(hugeManifest)
            assertTrue("Expected exception for oversized manifest", false)
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Excessive JSON nesting (> MAX_JSON_DEPTH)
        val tooDeep = "[".repeat(RulesetStore.MAX_JSON_DEPTH + 1) + "]".repeat(RulesetStore.MAX_JSON_DEPTH + 1)
        try {
            StrictJson.parse(tooDeep)
            assertTrue("Expected exception for deep JSON", false)
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Overlong JSON number (> MAX_JSON_NUMBER_CHARS)
        val longNum = "9".repeat(RulesetStore.MAX_JSON_NUMBER_CHARS + 1)
        try {
            StrictJson.parse(longNum)
            assertTrue("Expected exception for overlong JSON number", false)
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Oversized signature_b64 (> MAX_SIGNATURE_B64_CHARS)
        val hugeSig = "A".repeat(RulesetStore.MAX_SIGNATURE_B64_CHARS + 1)
        val badSigManifest = JSONObject(signedV1).put("signature_b64", hugeSig).toString()
        val sigCheck = RulesetStore.verifySignedOtaManifest(badSigManifest, trustMap)
        assertFalse(sigCheck.valid)
        assertEquals("invalid_signature_encoding", sigCheck.error)

        // Oversized geosite.dat file rejected before reading into memory
        val bigFile = File(dir, RulesetStore.GEOSITE_FILE)
        java.io.RandomAccessFile(bigFile, "rw").use {
            it.setLength(RulesetStore.MAX_GEODATA_BYTES.toLong() + 1L)
        }
        assertNull(RulesetStore.readBoundedFile(bigFile, RulesetStore.MAX_GEODATA_BYTES))
        try {
            GeoSiteCache.load(dir)
            assertTrue("Expected exception for oversized geosite.dat", false)
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun strictJsonRejectsFloatsBadUnicodeEscapesAndUnpairedSurrogates() {
        val rejected = listOf(
            "1.5",
            "1.0",
            "0.0",
            "1e2",
            "1E-1",
            "9223372036854775808",
            "\"\\u+041\"",
            "\"\\u-041\"",
            "\"\\u004g\"",
            "\"\\u\u0660041\"",
            "\"\\uD800\"",
            "\"\\uDC00\"",
            "\"\\uDC00\\uD800\"",
            "\"\\uD800a\"",
        )
        for (sample in rejected) {
            try {
                StrictJson.parse(sample)
                assertTrue("Expected StrictJson.parse to reject: $sample", false)
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
        assertEquals("A", StrictJson.parse("\"\\u0041\""))
        assertEquals("j", StrictJson.parse("\"\\u006a\""))
        assertEquals("\uD83D\uDE00", StrictJson.parse("\"\\uD83D\\uDE00\""))
        assertEquals(42L, StrictJson.parse("42"))
        assertEquals(-42L, StrictJson.parse("-42"))
    }

    @Test
    fun usesSharedTrustedOtaKeysOnColdStartApkSyncAndPinning() {
        val dir = tmp.newFolder("rulesets")
        val sessionsRoot = File(tmp.root, "rulesets.sessions")
        val trustedKey = generateEd25519()
        val v1 = buildSyntheticBundle("v1", "192.0.2.0")
        val v5 = buildSyntheticBundle("v5", "198.51.100.0")
        val (signedV5, trustMap) = signManifest(manifestObjFor(v5, serial = 5L), trustedKey)

        RulesetStore.setTrustedOtaKeysForTesting(trustMap)
        try {
            install(dir, v1, serial = 1L)
            assertTrue(RulesetStore.applySignedOtaRulesets(v5, signedV5, dir).errors.isEmpty())

            // Simulate cold start of a fresh process with shared trusted OTA keys
            RulesetStore.clearTrustedBundledManifestsForTesting()
            val apkSync = RulesetStore.syncRulesets(v1, manifestObjFor(v1, serial = 1L).toString(), dir)
            assertTrue(apkSync.errors.toString(), apkSync.usable)
            assertTrue(apkSync.errors.toString(), apkSync.errors.isEmpty())
            assertTrue(apkSync.updated.isEmpty())
            for ((name, data) in v5) assertArrayEquals(data, File(dir, name).readBytes())

            val pinned = RulesetStore.pinActiveGeneration(dir, sessionsRoot)
            assertEquals(5L, pinned.serial)
        } finally {
            RulesetStore.setTrustedOtaKeysForTesting(null)
        }
    }

    @Test
    fun rejectsUntrustedSnapshotOnRecoveryAndPinningButRestoresTrustedBackup() {
        val dir = tmp.newFolder("rulesets")
        val backup = File(tmp.root, "rulesets.previous")
        val sessionsRoot = File(tmp.root, "rulesets.sessions")
        val trustedKey = generateEd25519()
        val v1 = buildSyntheticBundle("v1", "192.0.2.0")
        val forged = buildSyntheticBundle("forged", "203.0.113.0")
        val (signedV2, trustMap) = signManifest(manifestObjFor(v1, serial = 2L), trustedKey)

        // Write a self-consistent forged bundle directly to disk without trusting it
        File(dir, RulesetStore.MANIFEST_NAME).writeText(manifestObjFor(forged, serial = 99L).toString(), Charsets.UTF_8)
        for ((name, data) in forged) File(dir, name).writeBytes(data)

        RulesetStore.clearTrustedBundledManifestsForTesting()
        RulesetStore.setTrustedOtaKeysForTesting(emptyMap())

        // Missing APK manifest -> must NOT accept untrusted forged snapshot
        val missingManifestReport = RulesetStore.syncRulesets(emptyMap(), null, dir)
        assertFalse(missingManifestReport.usable)
        assertTrue(missingManifestReport.errors.contains("no_verified_rulesets"))

        // Incomplete APK payloads -> must NOT accept untrusted forged snapshot
        val incompleteReport = RulesetStore.syncRulesets(emptyMap(), manifestObjFor(v1, serial = 1L).toString(), dir)
        assertFalse(incompleteReport.usable)
        assertTrue(incompleteReport.errors.contains("no_verified_rulesets"))

        // Pinning untrusted forged snapshot -> must fail closed
        try {
            RulesetStore.pinActiveGeneration(dir, sessionsRoot)
            assertTrue("Expected pinActiveGeneration to reject untrusted snapshot", false)
        } catch (_: IllegalStateException) {
            // expected
        }

        // Now place a trusted signed OTA snapshot in backup while forged remains in directory:
        // recovery and pinning must reject forged and restore trusted backup.
        assertTrue(backup.mkdirs())
        File(backup, RulesetStore.MANIFEST_NAME).writeText(signedV2, Charsets.UTF_8)
        for ((name, data) in v1) File(backup, name).writeBytes(data)

        RulesetStore.setTrustedOtaKeysForTesting(trustMap)
        try {
            val recovered = RulesetStore.syncRulesets(emptyMap(), null, dir)
            assertTrue(recovered.errors.toString(), recovered.usable)
            assertEquals(RulesetStore.GEO_DATA_FILES, recovered.rolledBack.toSet())
            for ((name, data) in v1) assertArrayEquals(data, File(dir, name).readBytes())

            val pinned = RulesetStore.pinActiveGeneration(dir, sessionsRoot)
            assertEquals(2L, pinned.serial)
        } finally {
            RulesetStore.setTrustedOtaKeysForTesting(null)
        }
    }

    @Test
    fun pinsRecoveredBundledSnapshotAfterColdStartIncompleteAssets() {
        val dir = tmp.newFolder("rulesets")
        val sessionsRoot = File(tmp.root, "rulesets.sessions")
        val v1 = buildSyntheticBundle("v1", "192.0.2.0")
        val manifestV1 = manifestObjFor(v1, serial = 1L).toString()
        val expectedSha = RulesetStore.sha256Hex(manifestV1.toByteArray(Charsets.UTF_8))

        // Install v1 initially, then simulate fresh process (cold start) with incomplete APK assets
        install(dir, v1, serial = 1L)
        RulesetStore.clearTrustedBundledManifestsForTesting()
        RulesetStore.setTrustedOtaKeysForTesting(emptyMap())

        val partial = mapOf(RulesetStore.GEOSITE_FILE to v1.getValue(RulesetStore.GEOSITE_FILE))
        val report = RulesetStore.syncRulesets(partial, manifestV1, dir)
        assertTrue(report.errors.toString(), report.usable)
        assertTrue("incomplete_rulesets" in report.errors)

        val pinned = RulesetStore.pinActiveGeneration(dir, sessionsRoot)
        assertEquals(expectedSha, pinned.manifestSha256)
        assertEquals(1L, pinned.serial)
    }
}
