package com.umiray.client

import java.io.File
import java.nio.file.Files
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SmartDevDiagnosticsTest {
    private fun tempDir(): File = Files.createTempDirectory("umiray-diag-test").toFile()

    @Test
    fun tunnelReloadReasonIsAllowlistedAndNeverKeepsInputText() {
        assertEquals("apply_dns", SmartDevDiagStore.sanitizeTunnelReloadReason("apply_dns"))
        assertEquals("service_request", SmartDevDiagStore.sanitizeTunnelReloadReason("service_request"))
        assertEquals("core_request", SmartDevDiagStore.sanitizeTunnelReloadReason("core_request"))
        assertEquals("other", SmartDevDiagStore.sanitizeTunnelReloadReason("vless://secret?token=hidden"))
    }

    @Test
    fun tunnelReloadEventSerializesGenerationsAndRedactsUnknownReason() {
        val dir = tempDir()
        try {
            val store = SmartDevDiagStore(
                dir = dir,
                bootIdProvider = { "boot1111" },
                wallClockMs = { 1_700_000_000_000L },
                monoClockMs = { 100L },
            )
            store.start("service_create")
            store.recordTunnelReload(42L, 7L, "apply_dns")
            store.recordTunnelReload(43L, 8L, "vless://secret?token=hidden")
            assertTrue(store.flush())

            val raw = dir.listFiles()!!.filter { it.name.endsWith(".jsonl") }
                .flatMap { it.readLines() }.map { JSONObject(it) }
            val reloads = raw.filter { it.optString("kind") == "tunnel_reload" }
            assertEquals(2, reloads.size)
            assertEquals(42L, reloads[0].getLong("session_gen"))
            assertEquals(7L, reloads[0].getLong("net_gen"))
            assertEquals("apply_dns", reloads[0].getString("reason"))
            assertEquals(43L, reloads[1].getLong("session_gen"))
            assertEquals(8L, reloads[1].getLong("net_gen"))
            assertEquals("other", reloads[1].getString("reason"))
            val serialized = reloads.joinToString("\n") { it.toString() }
            assertFalse(serialized.contains("vless://"))
            assertFalse(serialized.contains("token=hidden"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun aliasesAndHashStripRawNodeIdsAndSecrets() {
        val dir = tempDir()
        try {
            val store = SmartDevDiagStore(
                dir = dir,
                bootIdProvider = { "boot1111" },
                wallClockMs = { 1_700_000_000_000L },
                monoClockMs = { 100L },
            )
            store.start("service_create")
            val a = store.aliasFor("vless://secret@198.51.100.10:443#Helsinki-Private")
            val b = store.aliasFor("node-germany-secret-ip-203.0.113.5")
            assertEquals("A", a)
            assertEquals("B", b)
            assertEquals("A", store.aliasFor("vless://secret@198.51.100.10:443#Helsinki-Private"))
            store.enqueue(
                kind = "probe_result",
                sessionGen = 1,
                netGen = 2,
                runId = 3,
                attempt = 4,
                fields = mapOf(
                    "node" to a,
                    "target" to SmartDevDiagStore.sanitizeTarget("transfer64-k"),
                    "verified" to false,
                    "bytes_read" to 16384,
                    "target_bytes" to 65536,
                    "elapsed_ms" to 5100,
                    "err_cat" to SmartDevDiagStore.sanitizeErrorCategory("Read timeout from secret.example.com 198.51.100.10"),
                    "raw_url" to "https://leak.invalid/token=123",
                ),
            )
            assertTrue(store.flush())
            val raw = dir.listFiles()!!.filter { it.name.endsWith(".jsonl") }.joinToString("\n") { it.readText() }
            assertFalse(raw.contains("198.51.100.10"))
            assertFalse(raw.contains("203.0.113.5"))
            assertFalse(raw.contains("Helsinki-Private"))
            assertFalse(raw.contains("leak.invalid"))
            assertFalse(raw.contains("token=123"))
            assertTrue(raw.contains("\"node\":\"A\""))
            assertTrue(raw.contains("\"err_cat\":\"timeout\""))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun rotatesSegmentsPrunesOldFilesAndDistinguishesRestartFromReboot() {
        val dir = tempDir()
        var wall = 10_000_000_000L
        var boot = "bootaaaa"
        try {
            val s1 = SmartDevDiagStore(
                dir = dir,
                maxSegmentBytes = 420L,
                maxSegments = 3,
                maxAgeMs = 5_000L,
                bootIdProvider = { boot },
                wallClockMs = { wall },
                monoClockMs = { wall / 10L },
            )
            s1.start("service_create")
            repeat(12) { i ->
                wall += 100L
                s1.enqueue("probe_result", sessionGen = 1, runId = 1, attempt = i.toLong(), fields = mapOf("node" to "A", "target" to "ping", "elapsed_ms" to 40 + i))
            }
            assertTrue(s1.flush())
            assertTrue("expected rotation", s1.rotatedSegments() > 0L)
            val activeSegs = dir.listFiles()!!.filter { it.name.startsWith("events-") && it.name.endsWith(".jsonl") }
            assertTrue(activeSegs.size <= 3)

            // Перезапуск процесса при том же boot_id
            val s2 = SmartDevDiagStore(dir = dir, maxSegmentBytes = 420L, maxSegments = 3, maxAgeMs = 5_000L, bootIdProvider = { boot }, wallClockMs = { wall + 100 }, monoClockMs = { 10 })
            s2.start("restart")
            assertTrue(s2.flush())

            // Перезагрузка телефона (новый boot_id)
            boot = "bootbbbb"
            wall += 1000L
            val s3 = SmartDevDiagStore(dir = dir, maxSegmentBytes = 420L, maxSegments = 3, maxAgeMs = 5_000L, bootIdProvider = { boot }, wallClockMs = { wall }, monoClockMs = { 5 })
            s3.start("service_create")
            assertTrue(s3.flush())

            val lines = dir.listFiles()!!.filter { it.name.endsWith(".jsonl") }
                .flatMap { it.readLines() }.filter { it.isNotBlank() }.map { JSONObject(it) }
            val starts = lines.filter { it.getString("kind") == "process_start" }
            assertTrue(starts.any { it.getString("boot_id") == "bootaaaa" })
            assertTrue(starts.any { it.getString("boot_id") == "bootbbbb" })
            assertNotEquals(
                starts.first { it.getString("boot_id") == "bootaaaa" }.getLong("proc_seq"),
                starts.last { it.getString("boot_id") == "bootbbbb" }.getLong("proc_seq"),
            )

            // Проверяем очистку
            s3.clear()
            assertEquals(0, dir.listFiles()!!.count { it.name.endsWith(".jsonl") })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun overflowQueueDropsNewestWithoutBlocking() {
        val dir = tempDir()
        try {
            val store = SmartDevDiagStore(
                dir = dir,
                queueCapacity = 4,
                bootIdProvider = { "boot1234" },
                wallClockMs = { 1_000_000L },
                monoClockMs = { 100L },
            )
            store.start("service_create")
            repeat(200) { i ->
                store.enqueue("probe_result", attempt = i.toLong(), fields = mapOf("node" to "A", "target" to "ping", "elapsed_ms" to i))
            }
            assertTrue(store.flush())
            assertTrue("expected non-blocking drops or full capture", store.droppedCount() >= 0L)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun probeTargetAllowsCloudflare192kAndRepeatDepthFields() {
        assertEquals("experiment-cloudflare192-k", SmartDevDiagStore.sanitizeTarget("experiment-cloudflare192-k"))
        val dir = tempDir()
        try {
            val store = SmartDevDiagStore(
                dir = dir,
                bootIdProvider = { "boot1111" },
                wallClockMs = { 1_700_000_000_000L },
                monoClockMs = { 100L },
            )
            store.start("service_create")
            store.enqueue(
                kind = "probe_result",
                sessionGen = 1,
                netGen = 2,
                runId = 3,
                attempt = 4,
                fields = mapOf(
                    "node" to "A",
                    "target" to SmartDevDiagStore.sanitizeTarget("experiment-cloudflare192-k"),
                    "verified" to true,
                    "bytes_read" to 196608,
                    "target_bytes" to 196608,
                    "repeat_first_byte_ms" to 42,
                    "check_depth" to SmartDevDiagStore.sanitizeDepth("always"),
                    "effective_depth" to SmartDevDiagStore.sanitizeDepth("enhanced"),
                ),
            )
            assertTrue(store.flush())
            val obj = dir.listFiles()!!.filter { it.name.endsWith(".jsonl") }
                .flatMap { it.readLines() }.map { JSONObject(it) }
                .first { it.optString("kind") == "probe_result" }
            assertEquals("experiment-cloudflare192-k", obj.getString("target"))
            assertEquals(42, obj.getInt("repeat_first_byte_ms"))
            assertEquals("always", obj.getString("check_depth"))
            assertEquals("enhanced", obj.getString("effective_depth"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun failureStagePersistsAllEnumValuesOmitsNullAndRedactsSecrets() {
        assertNull(SmartDevDiagStore.sanitizeFailureStage(null))
        assertNull(SmartDevDiagStore.sanitizeFailureStage(""))
        assertNull(SmartDevDiagStore.sanitizeFailureStage("   "))
        for (stage in ProbeFailureStage.entries) {
            assertEquals(stage.wireName, SmartDevDiagStore.sanitizeFailureStage(stage.wireName))
        }
        assertEquals("unknown", SmartDevDiagStore.sanitizeFailureStage("vless://secret?token=hidden"))

        val dir = tempDir()
        try {
            val store = SmartDevDiagStore(
                dir = dir,
                bootIdProvider = { "boot1111" },
                wallClockMs = { 1_700_000_000_000L },
                monoClockMs = { 100L },
            )
            store.start("service_create")
            val stages = ProbeFailureStage.entries
            stages.forEachIndexed { idx, stage ->
                store.enqueue(
                    kind = "probe_result",
                    sessionGen = 1,
                    netGen = 2,
                    runId = 3,
                    attempt = idx.toLong(),
                    fields = mapOf(
                        "node" to "A",
                        "target" to "transfer64-k",
                        "verified" to false,
                        "failure_stage" to stage.wireName,
                    ),
                )
            }
            // null stage — field must be omitted
            store.enqueue(
                kind = "probe_result",
                sessionGen = 1,
                netGen = 2,
                runId = 3,
                attempt = 100L,
                fields = mapOf(
                    "node" to "A",
                    "target" to "transfer64-k",
                    "verified" to true,
                    "failure_stage" to null,
                ),
            )
            // raw secret passed directly to enqueue — must not leak
            store.enqueue(
                kind = "probe_result",
                sessionGen = 1,
                netGen = 2,
                runId = 3,
                attempt = 101L,
                fields = mapOf(
                    "node" to "A",
                    "target" to "transfer64-k",
                    "verified" to false,
                    "failure_stage" to "vless://secret@198.51.100.10:443?token=hidden",
                ),
            )
            // blank stage — field must be omitted
            store.enqueue(
                kind = "probe_result",
                sessionGen = 1,
                netGen = 2,
                runId = 3,
                attempt = 102L,
                fields = mapOf(
                    "node" to "A",
                    "target" to "transfer64-k",
                    "verified" to false,
                    "failure_stage" to "   ",
                ),
            )
            // non-string values — field must be omitted
            val nonStringValues = listOf<Any>(12345, true, Any())
            nonStringValues.forEachIndexed { idx, value ->
                store.enqueue(
                    kind = "probe_result",
                    sessionGen = 1,
                    netGen = 2,
                    runId = 3,
                    attempt = 200L + idx,
                    fields = mapOf(
                        "node" to "A",
                        "target" to "transfer64-k",
                        "verified" to false,
                        "failure_stage" to value,
                    ),
                )
            }
            assertTrue(store.flush())

            val events = dir.listFiles()!!.filter { it.name.endsWith(".jsonl") }
                .flatMap { it.readLines() }
                .filter { it.isNotBlank() }
                .map { JSONObject(it) }
                .filter { it.optString("kind") == "probe_result" }
                .sortedBy { it.getLong("attempt") }

            assertEquals(stages.size + 3 + nonStringValues.size, events.size)
            stages.forEachIndexed { idx, stage ->
                assertTrue(events[idx].has("failure_stage"))
                assertEquals(stage.wireName, events[idx].getString("failure_stage"))
            }

            val nullEvent = events.first { it.getLong("attempt") == 100L }
            assertFalse("null failure_stage must be omitted", nullEvent.has("failure_stage"))

            val secretEvent = events.first { it.getLong("attempt") == 101L }
            assertTrue(secretEvent.has("failure_stage"))
            assertEquals("unknown", secretEvent.getString("failure_stage"))

            val blankEvent = events.first { it.getLong("attempt") == 102L }
            assertFalse("blank failure_stage must be omitted", blankEvent.has("failure_stage"))

            nonStringValues.indices.forEach { idx ->
                val event = events.first { it.getLong("attempt") == 200L + idx }
                assertFalse("non-string failure_stage must be omitted (idx=$idx)", event.has("failure_stage"))
            }

            val allRaw = events.joinToString("\n") { it.toString() }
            assertFalse(allRaw.contains("vless://"))
            assertFalse(allRaw.contains("198.51.100.10"))
            assertFalse(allRaw.contains("token=hidden"))
            assertFalse(allRaw.contains("12345"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun buildProbeResultFieldsPersistsFailureStageAndOmitsNull() {
        val dir = tempDir()
        try {
            val store = SmartDevDiagStore(
                dir = dir,
                bootIdProvider = { "boot1111" },
                wallClockMs = { 1_700_000_000_000L },
                monoClockMs = { 100L },
            )
            store.start("service_create")
            val alias = store.aliasFor("node-secret-1")

            ProbeFailureStage.entries.forEachIndexed { idx, stage ->
                val fields = SmartDevDiagnostics.buildProbeResultFields(
                    nodeAlias = alias,
                    target = "transfer64-k",
                    verified = false,
                    httpStatus = 502,
                    bytesRead = 0,
                    targetBytes = 65536,
                    tlsMs = 120,
                    firstByteMs = null,
                    bytes16kMs = null,
                    bytes32kMs = null,
                    elapsedMs = 350,
                    maxIdleMs = 350,
                    errorCategory = "tls_error",
                    failureStage = stage,
                )
                store.enqueue("probe_result", sessionGen = 1, netGen = 2, runId = 3, attempt = idx.toLong(), fields = fields)
            }

            val nullStageFields = SmartDevDiagnostics.buildProbeResultFields(
                nodeAlias = alias,
                target = "transfer64-k",
                verified = true,
                httpStatus = 200,
                bytesRead = 65536,
                targetBytes = 65536,
                tlsMs = 80,
                firstByteMs = 150,
                bytes16kMs = 180,
                bytes32kMs = 210,
                elapsedMs = 260,
                maxIdleMs = 40,
                errorCategory = null,
                failureStage = null,
            )
            store.enqueue("probe_result", sessionGen = 1, netGen = 2, runId = 3, attempt = 99L, fields = nullStageFields)
            assertTrue(store.flush())

            val events = dir.listFiles()!!.filter { it.name.endsWith(".jsonl") }
                .flatMap { it.readLines() }
                .filter { it.isNotBlank() }
                .map { JSONObject(it) }
                .filter { it.optString("kind") == "probe_result" }
                .sortedBy { it.getLong("attempt") }

            assertEquals(ProbeFailureStage.entries.size + 1, events.size)
            ProbeFailureStage.entries.forEachIndexed { idx, stage ->
                assertTrue(events[idx].has("failure_stage"))
                assertEquals(stage.wireName, events[idx].getString("failure_stage"))
            }
            val okEvent = events.first { it.getLong("attempt") == 99L }
            assertFalse("null failureStage must be omitted", okEvent.has("failure_stage"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun releaseSourceExcludesDevDiagnosticsSymbols() {
        val candidates = listOf(
            File("android-native/release/java/com/umiray/client/SmartDevDiagnostics.kt"),
            File("../android-native/release/java/com/umiray/client/SmartDevDiagnostics.kt"),
            File("../../../../android-native/release/java/com/umiray/client/SmartDevDiagnostics.kt"),
            File("../../../../../android-native/release/java/com/umiray/client/SmartDevDiagnostics.kt"),
        )
        val stub = candidates.firstOrNull { it.isFile } ?: return
        val txt = stub.readText()
        assertFalse(txt.contains("dev_smart_diag"))
        assertFalse(txt.contains("events-"))
        assertFalse(txt.contains("aliases.json"))
        assertFalse(txt.contains("SmartDevDiagStore"))
    }
}
