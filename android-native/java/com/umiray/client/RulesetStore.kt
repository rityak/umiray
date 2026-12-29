package com.umiray.client

import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

data class RulesetSyncReport(
    val updated: List<String>,
    val unchanged: List<String>,
    val rolledBack: List<String>,
    val removed: List<String>,
    val errors: List<String>,
    val usable: Boolean,
)

/** Устанавливает проверенные наборы Xray из APK и хранит предыдущий полный комплект. */
object RulesetStore {
    const val MANIFEST_NAME = "rulesets.manifest.json"
    private const val MANIFEST_VERSION = 3
    private val filename = Regex("[a-z][a-z0-9-]*:[a-z0-9][a-z0-9-]*\\.json")
    private val digest = Regex("[a-f0-9]{64}")
    private val legacy = Regex(".*\\.srs(?:\\.bak(?:\\.sha256)?|\\.tmp)?")
    private val domainPrefixes = listOf("domain:", "full:", "regexp:")

    private data class Snapshot(val manifest: String, val hashes: Map<String, String>)

    fun isRulesetFilename(name: String): Boolean = filename.matches(name)

    fun sha256Hex(data: ByteArray): String {
        val hash = MessageDigest.getInstance("SHA-256").digest(data)
        return buildString(hash.size * 2) {
            for (byte in hash) append(String.format("%02x", byte.toInt() and 0xFF))
        }
    }

    /**
     * Проверяет весь вход до записи. Сохраняет предыдущий комплект вместе с его манифестом,
     * чтобы восстановить согласованные правила после сбоя установки или повреждения на диске.
     */
    @Synchronized
    fun syncRulesets(
        incoming: Map<String, ByteArray>,
        manifestJson: String?,
        outDir: File,
    ): RulesetSyncReport {
        val directory = outDir.absoluteFile
        val parent = checkNotNull(directory.parentFile)
        val backup = File(parent, "${directory.name}.previous")
        val staging = File(parent, "${directory.name}.staging")
        val expected = readManifest(manifestJson)
        val errors = mutableListOf<String>()
        val removed = linkedSetOf<String>()

        if (expected.isEmpty()) errors.add("invalid_manifest")
        if (expected.keys != incoming.keys) errors.add("incomplete_rulesets")
        for ((name, hash) in expected) {
            val bytes = incoming[name] ?: continue
            if (sha256Hex(bytes) != hash) errors.add("$name: sha256_mismatch")
            else if (!validRuleset(bytes)) errors.add("$name: invalid_ruleset_json")
        }

        fun recover(): RulesetSyncReport {
            val current = verifiedSnapshot(directory)
            if (current != null && current.hashes.keys.containsAll(expected.keys)) {
                return RulesetSyncReport(
                    emptyList(), emptyList(), current.hashes.keys.toList(), emptyList(), errors, usable = true,
                )
            }
            val previous = verifiedSnapshot(backup)
            if (previous != null && previous.hashes.keys.containsAll(expected.keys)
                && directory.deleteRecursively() && backup.renameTo(directory)
            ) {
                return RulesetSyncReport(
                    emptyList(), emptyList(), previous.hashes.keys.toList(), emptyList(), errors, usable = true,
                )
            }
            errors.add("no_verified_rulesets")
            return RulesetSyncReport(emptyList(), emptyList(), emptyList(), emptyList(), errors, usable = false)
        }

        if (errors.isNotEmpty()) return recover()
        val previous = verifiedSnapshot(directory)
        val stale = obsoleteFiles(directory, expected.keys)
        val unchanged = expected.keys.filter { previous?.hashes?.get(it) == expected[it] }
        if (previous?.manifest != manifestJson) {
            try {
                check(staging.deleteRecursively())
                val next = File(staging, "next")
                check(next.mkdirs())
                for ((name, data) in incoming) writeFile(File(next, name), data)
                writeFile(File(next, MANIFEST_NAME), requireNotNull(manifestJson).toByteArray(Charsets.UTF_8))

                if (previous != null) {
                    check(backup.deleteRecursively())
                    check(directory.renameTo(backup))
                } else if (directory.exists()) {
                    check(directory.renameTo(File(staging, "retired")))
                }
                check(next.renameTo(directory))
                removed.addAll(stale.map { it.name })
            } catch (_: Exception) {
                errors.add("ruleset_write_failed")
                return recover()
            } finally {
                staging.deleteRecursively()
            }
        }

        for (file in obsoleteFiles(directory, expected.keys) + obsoleteFiles(backup)) {
            if (file.delete()) removed.add(file.name) else errors.add("${file.name}: remove_failed")
        }
        return RulesetSyncReport(
            expected.keys.filter { it !in unchanged }, unchanged, emptyList(), removed.toList(), errors, usable = true,
        )
    }

    private fun readManifest(json: String?): Map<String, String> = runCatching {
        val manifest = JSONObject(requireNotNull(json))
        require(manifest.get("version") == MANIFEST_VERSION)
        val files = manifest.getJSONObject("files")
        files.keys().asSequence().associateWith { name ->
            require(isRulesetFilename(name))
            val hash = files.get(name) as String
            require(digest.matches(hash))
            hash
        }
    }.getOrDefault(emptyMap())

    private fun verifiedSnapshot(dir: File): Snapshot? = runCatching {
        val manifest = File(dir, MANIFEST_NAME).readText()
        val hashes = readManifest(manifest)
        check(hashes.isNotEmpty() && hashes.all { (name, hash) -> sha256Hex(File(dir, name).readBytes()) == hash })
        Snapshot(manifest, hashes)
    }.getOrNull()

    private fun validRuleset(bytes: ByteArray): Boolean = runCatching {
        val doc = JSONObject(bytes.toString(Charsets.UTF_8))
        val domains = doc.getJSONArray("domain")
        val networks = doc.getJSONArray("ip")
        require(doc.length() == 2 && domains.length() + networks.length() > 0)
        for (index in 0 until domains.length()) {
            val rule = domains.get(index) as String
            require(domainPrefixes.any { rule.startsWith(it) && rule.length > it.length })
        }
        for (index in 0 until networks.length()) {
            require((networks.get(index) as String).isNotBlank())
        }
    }.isSuccess

    private fun obsoleteFiles(directory: File, keep: Set<String>? = null): List<File> =
        directory.listFiles().orEmpty().filter {
            legacy.matches(it.name) || (keep != null && isRulesetFilename(it.name) && it.name !in keep)
        }

    private fun writeFile(file: File, data: ByteArray) {
        file.outputStream().use {
            it.write(data)
            it.fd.sync()
        }
    }
}
