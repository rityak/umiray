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

    private fun fakeSrs(tagByte: Byte, size: Int = 32): ByteArray {
        val b = ByteArray(size) { tagByte }
        b[0] = 'S'.code.toByte()
        b[1] = 'R'.code.toByte()
        b[2] = 'S'.code.toByte()
        b[3] = 2 // sing-box SRS v2
        return b
    }

    private fun manifestFor(files: Map<String, ByteArray>): String {
        val obj = JSONObject()
        for ((name, bytes) in files) {
            obj.put(name, RulesetStore.sha256Hex(bytes))
        }
        return JSONObject()
            .put("version", 2)
            .put("files", obj)
            .toString()
    }

    @Test
    fun updatesSameLengthRulesetBySha256AndRollsBackOnCorruptedUpdateOrDiskDamage() {
        val dir = tmp.newFolder("rulesets")

        // 1. Первичная установка валидного набора v1 (32 байта)
        val v1 = fakeSrs(0x11, 32)
        val rep1 = RulesetStore.syncRulesets(
            incomingSrs = mapOf("rs_geosite_category_ads_all.srs" to v1),
            manifestJson = manifestFor(mapOf("rs_geosite_category_ads_all.srs" to v1)),
            outDir = dir,
        )
        assertEquals(listOf("rs_geosite_category_ads_all.srs"), rep1.updated)
        assertTrue(rep1.errors.isEmpty())
        assertArrayEquals(v1, File(dir, "rs_geosite_category_ads_all.srs").readBytes())

        // 2. Обновление при ОДИНАКОВОЙ ДЛИНЕ (32 байта, другой SHA-256) должно примениться и создать .bak!
        val v2 = fakeSrs(0x22, 32)
        assertEquals(v1.size, v2.size)
        val rep2 = RulesetStore.syncRulesets(
            incomingSrs = mapOf("rs_geosite_category_ads_all.srs" to v2),
            manifestJson = manifestFor(mapOf("rs_geosite_category_ads_all.srs" to v2)),
            outDir = dir,
        )
        assertEquals(listOf("rs_geosite_category_ads_all.srs"), rep2.updated)
        assertTrue(rep2.errors.isEmpty())
        assertArrayEquals(v2, File(dir, "rs_geosite_category_ads_all.srs").readBytes())
        assertArrayEquals(v1, File(dir, "rs_geosite_category_ads_all.srs.bak").readBytes())

        // 3. Повреждённый входящий файл (неверный заголовок SRS) -> отказ от замены, сохранена рабочая v2!
        val corruptHeader = ByteArray(32) { 0x7F }
        val rep3 = RulesetStore.syncRulesets(
            incomingSrs = mapOf("rs_geosite_category_ads_all.srs" to corruptHeader),
            manifestJson = manifestFor(mapOf("rs_geosite_category_ads_all.srs" to corruptHeader)),
            outDir = dir,
        )
        assertFalse(rep3.errors.isEmpty())
        assertEquals(listOf("rs_geosite_category_ads_all.srs"), rep3.rolledBack)
        assertArrayEquals(v2, File(dir, "rs_geosite_category_ads_all.srs").readBytes())

        // 4. Несовпадение SHA-256 с манифестом при повреждении файла на диске -> восстановление из .bak (v1)!
        File(dir, "rs_geosite_category_ads_all.srs").writeBytes(byteArrayOf(0, 1, 2))
        val badHashIncoming = fakeSrs(0x33, 32)
        val rep4 = RulesetStore.syncRulesets(
            incomingSrs = mapOf("rs_geosite_category_ads_all.srs" to badHashIncoming),
            manifestJson = manifestFor(mapOf("rs_geosite_category_ads_all.srs" to v2)),
            outDir = dir,
        )
        assertTrue(rep4.errors.any { it.contains("sha256_mismatch") })
        assertEquals(listOf("rs_geosite_category_ads_all.srs"), rep4.rolledBack)
        assertArrayEquals(v1, File(dir, "rs_geosite_category_ads_all.srs").readBytes())
    }

    @Test
    fun rejectsMissingManifestAndIncompleteBundleBeforeAnyWrite() {
        val dir = tmp.newFolder()
        val files = mapOf("a.srs" to fakeSrs(1), "b.srs" to fakeSrs(2))
        val manifest = manifestFor(files)
        assertFalse(RulesetStore.syncRulesets(files, null, dir).usable)
        assertFalse(File(dir, "a.srs").exists())
        assertTrue(RulesetStore.syncRulesets(files, manifest, dir).usable)
        val partial = mapOf("a.srs" to fakeSrs(3))
        val report = RulesetStore.syncRulesets(partial, manifestFor(files + partial), dir)
        assertTrue(report.usable)
        assertTrue("incomplete_rulesets" in report.errors)
        assertTrue(report.updated.isEmpty() && report.removed.isEmpty())
        assertEquals(manifest, File(dir, RulesetStore.MANIFEST_NAME).readText())
        for ((name, data) in files) assertArrayEquals(data, File(dir, name).readBytes())
    }

    @Test
    fun intactHeaderCannotValidateCorruptDiskOrBackup() {
        val dir = tmp.newFolder()
        val name = "ads.srs"
        val target = File(dir, name)
        val backup = File(dir, "$name.bak")
        fun install(tag: Byte) {
            val files = mapOf(name to fakeSrs(tag))
            assertTrue(RulesetStore.syncRulesets(files, manifestFor(files), dir).usable)
        }
        install(1)
        install(2)
        target.writeBytes(fakeSrs(3))
        install(4)
        assertArrayEquals(fakeSrs(1), backup.readBytes())
        target.writeBytes(fakeSrs(5))
        val bad = mapOf(name to fakeSrs(6))
        val manifest = manifestFor(mapOf(name to fakeSrs(4)))
        assertTrue(RulesetStore.syncRulesets(bad, manifest, dir).usable)
        assertArrayEquals(fakeSrs(1), target.readBytes())
        target.writeBytes(fakeSrs(7))
        backup.writeBytes(fakeSrs(8))
        val report = RulesetStore.syncRulesets(bad, manifest, dir)
        assertFalse(report.usable)
        assertTrue(report.rolledBack.isEmpty())
    }
}
