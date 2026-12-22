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

/**
 * Надёжное хранилище бинарных `.srs` наборов правил с проверкой SHA-256 манифеста,
 * проверкой заголовка `SRS`, обновлением при одинаковой длине и откатом при повреждении (T-025 / D-020).
 * Чистый JVM-класс без Android SDK — покрывается модульными тестами JUnit.
 */
object RulesetStore {
    const val MANIFEST_NAME = "rulesets.manifest.json"

    /** Проверяет бинарный заголовок sing-box `.srs` (`SRS` + версия 1..3, минимум 8 байт). */
    fun isValidSrsBinary(data: ByteArray): Boolean {
        if (data.size < 8) return false
        if (data[0] != 'S'.code.toByte() || data[1] != 'R'.code.toByte() || data[2] != 'S'.code.toByte()) {
            return false
        }
        val version = data[3].toInt() and 0xFF
        return version in 1..3
    }

    fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) sb.append(String.format("%02x", b.toInt() and 0xFF))
        return sb.toString()
    }

    /**
     * Синхронизирует `.srs` файлы из [incomingSrs] (имя -> байты) в [outDir] по [manifestJson].
     *
     * Гарантии:
     * 1. Сравнение выполняется по SHA-256 (обновление при одинаковой длине файла всегда применяется).
     * 2. Перед заменой действующего `.srs` его копия сохраняется в `<name>.bak`.
     * 3. Повреждённый входящий файл (битый заголовок `SRS` или несовпадение SHA-256 с манифестом)
     *    отклоняется: рабочая версия на диске сохраняется или восстанавливается из `.bak`.
     * 4. Повреждённый файл на диске автоматически восстанавливается из валидного входящего набора
     *    либо из `<name>.bak`.
     * 5. Устаревшие `.srs` файлы (отсутствующие в актуальном наборе) удаляются.
     */
    fun syncRulesets(
        incomingSrs: Map<String, ByteArray>,
        manifestJson: String?,
        outDir: File,
    ): RulesetSyncReport {
        if (!outDir.exists()) outDir.mkdirs()

        val updated = mutableListOf<String>()
        val unchanged = mutableListOf<String>()
        val rolledBack = mutableListOf<String>()
        val removed = mutableListOf<String>()
        val errors = mutableListOf<String>()

        val manifest = File(outDir, MANIFEST_NAME)
        val previous = readManifest(runCatching { manifest.readText() }.getOrNull())
        val expected = readManifest(manifestJson)
        if (expected.isEmpty()) errors.add("invalid_manifest")
        if (expected.keys != incomingSrs.keys) errors.add("incomplete_rulesets")
        // Проверяем весь вход до первой записи. Иначе при недостающем файле
        // можно одновременно потерять старый набор и сохранить неполный новый.
        for ((name, hash) in expected) {
            val bytes = incomingSrs[name] ?: continue
            if (!isValidSrsBinary(bytes)) errors.add("$name: corrupt_srs_header")
            else if (sha256Hex(bytes) != hash) errors.add("$name: sha256_mismatch")
        }

        fun recover(): RulesetSyncReport {
            var usable = previous.isNotEmpty() && previous.keys.containsAll(expected.keys)
            for ((name, hash) in previous) {
                val target = File(outDir, name)
                val backup = File(outDir, "$name.bak")
                val restored = runCatching {
                    if (!verified(target, hash)) {
                        val backupHash = File(outDir, "$name.bak.sha256").readText().trim()
                        check(verified(backup, backupHash))
                        writeAtomic(target, backup.readBytes())
                    }
                }.isSuccess
                if (restored) rolledBack.add(name) else {
                    errors.add("$name: no_verified_copy")
                    usable = false
                }
            }
            return RulesetSyncReport(updated, unchanged, rolledBack, removed, errors, usable)
        }

        if (errors.isNotEmpty()) return recover()
        try {
            for ((name, hash) in expected) {
                val target = File(outDir, name)
                if (verified(target, hash)) {
                    unchanged.add(name)
                    continue
                }
                // Заголовка SRS недостаточно, чтобы затереть рабочий резерв.
                val oldHash = previous[name]
                if (oldHash != null && verified(target, oldHash)) {
                    writeAtomic(File(outDir, "$name.bak"), target.readBytes())
                    writeAtomic(File(outDir, "$name.bak.sha256"), oldHash.toByteArray())
                }
                writeAtomic(target, incomingSrs.getValue(name))
                updated.add(name)
            }
            writeAtomic(manifest, requireNotNull(manifestJson).toByteArray())
        } catch (_: Exception) {
            errors.add("ruleset_write_failed")
            return recover()
        }

        outDir.listFiles()?.forEach { file ->
            if (file.name.endsWith(".srs") && file.name !in expected && file.delete()) {
                removed.add(file.name)
                File(outDir, "${file.name}.bak").delete()
                File(outDir, "${file.name}.bak.sha256").delete()
            }
        }
        return RulesetSyncReport(updated, unchanged, rolledBack, removed, errors, usable = true)
    }

    private fun readManifest(json: String?): Map<String, String> = runCatching {
        val files = JSONObject(requireNotNull(json)).getJSONObject("files")
        val digest = Regex("[0-9a-f]{64}")
        files.keys().asSequence().associateWith { name ->
            require(name == File(name).name && name.endsWith(".srs"))
            files.getString(name).lowercase().also { require(digest.matches(it)) }
        }
    }.getOrDefault(emptyMap())

    private fun verified(file: File, hash: String): Boolean =
        file.isFile && file.readBytes().let { isValidSrsBinary(it) && sha256Hex(it) == hash }

    private fun writeAtomic(target: File, data: ByteArray) {
        val tmp = File(target.parentFile, "${target.name}.tmp")
        try {
            tmp.writeBytes(data)
            check(tmp.renameTo(target))
        } finally {
            tmp.delete()
        }
    }
}
