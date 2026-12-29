package com.umiray.client

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class RulesetStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val ads = "geosite:category-ads-all.json"
    private val ru = "geoip:ru.json"
    private val ruNetworks = """{"domain":[],"ip":["203.0.113.0/24","2001:db8::/32"]}""".toByteArray()

    private fun ruleset(label: String) = """{"domain":["domain:$label.example"],"ip":[]}""".toByteArray()

    private fun manifestFor(files: Map<String, ByteArray>, version: Int = 3): String {
        val entries = JSONObject()
        for ((name, bytes) in files) entries.put(name, RulesetStore.sha256Hex(bytes))
        return JSONObject().put("version", version).put("files", entries).toString()
    }

    private fun install(dir: File, files: Map<String, ByteArray>): RulesetSyncReport {
        val report = RulesetStore.syncRulesets(files, manifestFor(files), dir)
        assertTrue(report.usable)
        assertTrue(report.errors.toString(), report.errors.isEmpty())
        return report
    }

    @Test
    fun updatesSameLengthRulesetAndRestoresWholeVerifiedRevision() {
        val dir = tmp.newFolder("rulesets")
        val backup = File(tmp.root, "rulesets.previous")
        val target = File(dir, ads)
        val v1 = mapOf(ads to ruleset("a"), ru to ruNetworks)
        val v2 = mapOf(ads to ruleset("b"), ru to ruleset("c"))

        assertEquals(v1.keys, install(dir, v1).updated.toSet())
        assertEquals(v1.getValue(ads).size, v2.getValue(ads).size)
        assertEquals(v2.keys, install(dir, v2).updated.toSet())
        assertEquals(v2.keys, install(dir, v2).unchanged.toSet())
        assertArrayEquals(v2.getValue(ads), target.readBytes())
        assertArrayEquals(v1.getValue(ads), File(backup, ads).readBytes())

        target.writeBytes(ruleset("x"))
        val badUpdate = v2 + (ads to ruleset("z"))
        val report = RulesetStore.syncRulesets(badUpdate, manifestFor(v2), dir)
        assertTrue(report.usable)
        assertTrue("$ads: sha256_mismatch" in report.errors)
        assertEquals(v1.keys, report.rolledBack.toSet())
        assertEquals(manifestFor(v1), File(dir, RulesetStore.MANIFEST_NAME).readText())
        for ((name, data) in v1) assertArrayEquals(data, File(dir, name).readBytes())

        // Восстановленный манифест снова проверяется при следующем запуске.
        assertTrue(RulesetStore.syncRulesets(emptyMap(), null, dir).usable)
        assertEquals(v1.keys, install(dir, v2).updated.toSet())
    }

    @Test
    fun rejectsInvalidPayloadAndManifestBeforeAnyWrite() {
        val dir = tmp.newFolder()
        val files = mapOf(ads to ruleset("a"), ru to ruNetworks)
        assertFalse(RulesetStore.syncRulesets(files, null, dir).usable)
        assertFalse(RulesetStore.syncRulesets(files, manifestFor(files, version = 2), dir).usable)
        val invalidNames = mapOf("../$ads" to ruleset("a"))
        assertFalse(RulesetStore.syncRulesets(invalidNames, manifestFor(invalidNames), dir).usable)
        assertTrue(dir.listFiles().orEmpty().isEmpty())

        install(dir, files)
        val partial = mapOf(ads to ruleset("b"))
        val incomplete = RulesetStore.syncRulesets(partial, manifestFor(files + partial), dir)
        assertTrue(incomplete.usable)
        assertTrue("incomplete_rulesets" in incomplete.errors)
        assertTrue(incomplete.updated.isEmpty() && incomplete.removed.isEmpty())
        for (invalid in listOf("SRS data", """{"domain":[1],"ip":[]}""", """{"domain":["domain:a"]}""")) {
            val malformed = files + (ads to invalid.toByteArray())
            val report = RulesetStore.syncRulesets(malformed, manifestFor(malformed), dir)
            assertTrue(report.usable)
            assertTrue("$ads: invalid_ruleset_json" in report.errors)
        }
        assertEquals(manifestFor(files), File(dir, RulesetStore.MANIFEST_NAME).readText())
        for ((name, data) in files) assertArrayEquals(data, File(dir, name).readBytes())
    }

    @Test
    fun removesLegacySrsAndStaleJsonAfterSuccessfulInstallation() {
        val dir = tmp.newFolder()
        val obsolete = listOf("rs_geoip_ru.srs", "rs_geoip_ru.srs.bak", "rs_geoip_ru.srs.bak.sha256", "qd:old.json")
        for (name in obsolete) File(dir, name).writeText("old")
        assertFalse(RulesetStore.syncRulesets(emptyMap(), null, dir).usable)
        assertTrue(obsolete.all { File(dir, it).exists() })

        val report = install(dir, mapOf(ads to ruleset("a"), ru to ruNetworks))
        assertEquals(obsolete.toSet(), report.removed.toSet())
        assertTrue(obsolete.none { File(dir, it).exists() })

        val update = install(dir, mapOf(ads to ruleset("b")))
        assertEquals(listOf(ru), update.removed)
        assertFalse(File(dir, ru).exists())
        assertTrue(File(dir.parentFile, "${dir.name}.previous/$ru").isFile)
    }

    @Test
    fun repairsDamagedFilesAndKeepsVerifiedBackup() {
        val dir = tmp.newFolder()
        val backup = File(dir.parentFile, "${dir.name}.previous")
        val target = File(dir, ads)
        install(dir, mapOf(ads to ruleset("a")))
        install(dir, mapOf(ads to ruleset("b")))
        target.writeBytes(ruleset("x"))
        val latest = mapOf(ads to ruleset("c"))
        assertEquals(listOf(ads), install(dir, latest).updated)
        assertArrayEquals(ruleset("a"), File(backup, ads).readBytes())
        assertArrayEquals(latest.getValue(ads), target.readBytes())

        target.writeBytes(ruleset("x"))
        File(backup, ads).writeBytes(ruleset("y"))
        val report = RulesetStore.syncRulesets(emptyMap(), manifestFor(latest), dir)
        assertFalse(report.usable)
        assertTrue(report.rolledBack.isEmpty())
        assertTrue("no_verified_rulesets" in report.errors)
    }

    @Test
    fun restoresBackupAfterInterruptionBeforeDirectorySwitch() {
        val dir = tmp.newFolder("rulesets")
        val files = mapOf(ads to ruleset("a"), ru to ruNetworks)
        install(dir, files)
        assertTrue(dir.renameTo(File(tmp.root, "rulesets.previous")))
        val report = RulesetStore.syncRulesets(emptyMap(), manifestFor(files), dir)
        assertTrue(report.usable)
        assertEquals(files.keys, report.rolledBack.toSet())
        assertEquals(manifestFor(files), File(dir, RulesetStore.MANIFEST_NAME).readText())
    }

    @Test
    fun rejectsFallbackMissingExpectedRuleset() {
        val dir = tmp.newFolder()
        val old = mapOf(ads to ruleset("a"))
        install(dir, old)
        val report = RulesetStore.syncRulesets(old, manifestFor(old + (ru to ruNetworks)), dir)
        assertFalse(report.usable)
        assertEquals(manifestFor(old), File(dir, RulesetStore.MANIFEST_NAME).readText())
    }
}
