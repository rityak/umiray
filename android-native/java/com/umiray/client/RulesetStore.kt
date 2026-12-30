package com.umiray.client

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.nio.file.Files
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

data class RulesetSyncReport(
    val updated: List<String>,
    val unchanged: List<String>,
    val rolledBack: List<String>,
    val removed: List<String>,
    val errors: List<String>,
    val usable: Boolean,
)

data class OtaManifestVerification(
    val valid: Boolean,
    val serial: Long?,
    val keyId: String?,
    val error: String? = null,
)

data class PinnedRulesetGeneration(
    val manifestSha256: String,
    val serial: Long,
    val dir: File,
)

/** Устанавливает проверенные бинарные наборы Xray (манифест v4) и подписанные Ed25519 OTA. */
object RulesetStore {
    const val MANIFEST_NAME = "rulesets.manifest.json"
    const val GEOSITE_FILE = "geosite.dat"
    const val GEOIP_FILE = "geoip.dat"
    const val MANIFEST_VERSION = 4

    const val MAX_MANIFEST_BYTES = 256 * 1024
    const val MAX_JSON_DEPTH = 16
    const val MAX_JSON_NUMBER_CHARS = 32
    const val MAX_SIGNATURE_B64_CHARS = 128
    const val MAX_GEODATA_BYTES = 32 * 1024 * 1024
    const val MAX_GEODATA_ENTRIES = 2_000_000

    val GEO_DATA_FILES: Set<String> = linkedSetOf(GEOSITE_FILE, GEOIP_FILE)
    val CATALOG_IDS: Set<String> = linkedSetOf(
        "geoip:ru",
        "geosite:category-ads-all",
        "geosite:openai",
        "geosite:ru",
        "geosite:youtube",
        "qd:ai",
        "qd:dev",
        "qd:direct-ru",
        "qd:finance",
        "qd:games",
        "qd:geoblock",
        "qd:messengers",
        "qd:shopping",
        "qd:social",
        "qd:streaming",
        "qd:travel",
        "qd:work",
    )

    // RFC 8410 DER SubjectPublicKeyInfo header для id-Ed25519 (12 байт + 32 байта ключа).
    private val ED25519_SPKI_HEADER = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    )
    private const val SIGNATURE_ALG_ED25519 = "Ed25519"
    private const val ED25519_SIGNATURE_BYTES = 64

    private val digestRegex = Regex("[a-f0-9]{64}")
    private val legacySrsRegex = Regex(".*\\.srs(?:\\.bak(?:\\.sha256)?|\\.tmp)?")
    private val legacyJsonRegex = Regex("[a-z][a-z0-9-]*:[a-z0-9][a-z0-9-]*\\.json")

    // Единый реестр доверенных публичных Ed25519 SPKI-ключей OTA для установки и холодного старта.
    private val defaultTrustedOtaKeys: Map<String, ByteArray> = emptyMap()
    private var configuredTrustedOtaKeys: Map<String, ByteArray> = defaultTrustedOtaKeys

    // Доверенные SHA-256 встроенных APK-манифестов по каноническому пути каталога правил в процессе.
    private val trustedBundledManifestSha256ByDir = HashMap<String, MutableSet<String>>()

    @Synchronized
    fun trustedOtaKeys(): Map<String, ByteArray> = configuredTrustedOtaKeys

    @Synchronized
    internal fun setTrustedOtaKeysForTesting(keys: Map<String, ByteArray>?) {
        configuredTrustedOtaKeys = keys?.mapValues { it.value.copyOf() } ?: defaultTrustedOtaKeys
    }

    @Synchronized
    internal fun clearTrustedBundledManifestsForTesting() {
        trustedBundledManifestSha256ByDir.clear()
    }

    private fun dirKey(directory: File): String =
        runCatching { directory.canonicalPath }.getOrElse { directory.absolutePath }

    private fun trustedBundledShas(directory: File): Set<String> =
        trustedBundledManifestSha256ByDir[dirKey(directory)]?.toSet().orEmpty()

    private fun rememberTrustedBundledSha(directory: File, sha256: String) {
        trustedBundledManifestSha256ByDir.getOrPut(dirKey(directory)) { LinkedHashSet() }.add(sha256)
    }

    private data class TagSpec(
        val domains: Int,
        val ips: Int,
        val geosite: String?,
        val geoip: String?,
    )

    private data class ManifestInfo(
        val serial: Long,
        val files: Map<String, String>,
        val tags: Map<String, TagSpec>,
        val raw: Map<String, Any?>,
    )

    private data class Snapshot(
        val manifest: String,
        val serial: Long,
        val hashes: Map<String, String>,
    )

    fun isRulesetFilename(name: String): Boolean = name in GEO_DATA_FILES

    fun sha256Hex(data: ByteArray): String {
        val hash = MessageDigest.getInstance("SHA-256").digest(data)
        return buildString(hash.size * 2) {
            for (byte in hash) append(String.format("%02x", byte.toInt() and 0xFF))
        }
    }

    /**
     * Формирует канонический UTF-8 JSON манифеста без верхнеуровневого поля `signature_b64`,
     * с рекурсивно отсортированными ключами и без пробелов (совпадает с `canonical_manifest_payload`
     * в `tools/build_android_rulesets.py`). Не экранирует `/` как `\/`.
     */
    fun canonicalManifestPayload(manifestJson: String): ByteArray {
        require(utf8LengthBounded(manifestJson, MAX_MANIFEST_BYTES)) { "Manifest exceeds maximum size" }
        val parsed = StrictJson.parse(manifestJson)
        require(parsed is Map<*, *>) { "Manifest must be a JSON object" }
        @Suppress("UNCHECKED_CAST")
        val obj = parsed as Map<String, Any?>
        val withoutSig = LinkedHashMap<String, Any?>(obj.size)
        for ((k, v) in obj) {
            if (k != "signature_b64") withoutSig[k] = v
        }
        return StrictJson.stringifyCanonical(withoutSig).toByteArray(Charsets.UTF_8)
    }

    /** Возвращает SHA-256 текущего `rulesets.manifest.json` под монитором [RulesetStore]. */
    @Synchronized
    fun currentManifestSha256(rulesetsDir: File): String? {
        val manifestFile = File(rulesetsDir.absoluteFile, MANIFEST_NAME)
        val bytes = readBoundedFile(manifestFile, MAX_MANIFEST_BYTES) ?: return null
        return sha256Hex(bytes)
    }

    /**
     * Закрепляет активное проверенное и доверенное поколение правил в неизменяемом каталоге
     * `sessionsRoot/<manifestSha256>` (жёсткими ссылками либо копией при отказе `createLink`)
     * под монитором [RulesetStore] и подчищает старые неактивные каталоги.
     */
    @Synchronized
    fun pinActiveGeneration(
        rulesetsDir: File,
        sessionsRoot: File,
        keepManifestSha256: Set<String> = emptySet(),
        trustedOtaSpkiByKeyId: Map<String, ByteArray> = trustedOtaKeys(),
    ): PinnedRulesetGeneration {
        val directory = rulesetsDir.absoluteFile
        val parent = checkNotNull(directory.parentFile)
        val backup = File(parent, "${directory.name}.previous")
        val trustedBundledShas = trustedBundledShas(directory)
        val snapshot = verifiedTrustedSnapshot(directory, trustedBundledShas, trustedOtaSpkiByKeyId)
            ?: restoreTrustedBackupIfValid(directory, backup, GEO_DATA_FILES, trustedBundledShas, trustedOtaSpkiByKeyId)
            ?: throw IllegalStateException("No trusted rulesets available to pin")

        val manifestBytes = snapshot.manifest.toByteArray(Charsets.UTF_8)
        val manifestSha256 = sha256Hex(manifestBytes)
        val root = sessionsRoot.absoluteFile
        check(root.isDirectory || root.mkdirs()) { "Failed to create ruleset sessions root" }

        val targetDir = File(root, manifestSha256)
        val reusable = isPinnedGenerationValid(targetDir, manifestSha256, snapshot.hashes)
        if (!reusable) {
            val stageDir = File(root, ".tmp-$manifestSha256-${System.nanoTime()}")
            try {
                check(stageDir.deleteRecursively())
                check(stageDir.mkdirs())
                for (name in GEO_DATA_FILES + MANIFEST_NAME) {
                    val src = File(directory, name)
                    val dst = File(stageDir, name)
                    val linked = runCatching {
                        Files.createLink(dst.toPath(), src.toPath())
                    }.isSuccess
                    if (!linked) {
                        val maxBytes = if (name == MANIFEST_NAME) MAX_MANIFEST_BYTES else MAX_GEODATA_BYTES
                        val bytes = readBoundedFile(src, maxBytes)
                            ?: error("Failed to read $name for pinned generation")
                        writeFile(dst, bytes)
                    }
                }
                if (targetDir.exists()) {
                    val stale = File(root, ".tmp-old-$manifestSha256-${System.nanoTime()}")
                    check(targetDir.renameTo(stale))
                    stale.deleteRecursively()
                }
                check(stageDir.renameTo(targetDir))
            } finally {
                stageDir.deleteRecursively()
            }
        }

        prunePinnedGenerationsLocked(root, keepManifestSha256 + manifestSha256)
        return PinnedRulesetGeneration(
            manifestSha256 = manifestSha256,
            serial = snapshot.serial,
            dir = targetDir,
        )
    }

    /** Проверяет, что ранее закреплённое поколение всё ещё целостно на диске (для отката сессии). */
    @Synchronized
    fun verifyPinnedGeneration(pinned: PinnedRulesetGeneration): Boolean {
        val snapshot = verifiedSnapshot(pinned.dir) ?: return false
        val manifestSha256 = sha256Hex(snapshot.manifest.toByteArray(Charsets.UTF_8))
        return manifestSha256 == pinned.manifestSha256 && snapshot.serial == pinned.serial
    }

    /** Удаляет устаревшие каталоги поколений в `sessionsRoot`, не входящие в `keepManifestSha256`. */
    @Synchronized
    fun prunePinnedGenerations(sessionsRoot: File, keepManifestSha256: Set<String>) {
        prunePinnedGenerationsLocked(sessionsRoot.absoluteFile, keepManifestSha256)
    }

    /**
     * Проверяет криптографическую подпись Ed25519 OTA-манифеста и доверие к `key_id`.
     */
    fun verifySignedOtaManifest(
        manifestJson: String,
        trustedSpkiByKeyId: Map<String, ByteArray>,
    ): OtaManifestVerification {
        val info = readManifest(manifestJson)
            ?: return OtaManifestVerification(false, null, null, "invalid_manifest")
        val alg = info.raw["signature_alg"]
        if (alg != SIGNATURE_ALG_ED25519) {
            return OtaManifestVerification(false, info.serial, null, "unsupported_signature_alg")
        }
        val keyId = info.raw["key_id"] as? String
        if (keyId == null || !digestRegex.matches(keyId)) {
            return OtaManifestVerification(false, info.serial, null, "invalid_key_id")
        }
        val spki = trustedSpkiByKeyId[keyId]
            ?: return OtaManifestVerification(false, info.serial, keyId, "untrusted_key_id")
        if (spki.size != ED25519_SPKI_HEADER.size + 32 ||
            !spki.copyOfRange(0, ED25519_SPKI_HEADER.size).contentEquals(ED25519_SPKI_HEADER) ||
            sha256Hex(spki) != keyId
        ) {
            return OtaManifestVerification(false, info.serial, keyId, "invalid_key_material")
        }
        val sigB64 = info.raw["signature_b64"] as? String
            ?: return OtaManifestVerification(false, info.serial, keyId, "missing_signature")
        if (sigB64.length > MAX_SIGNATURE_B64_CHARS) {
            return OtaManifestVerification(false, info.serial, keyId, "invalid_signature_encoding")
        }
        val sigBytes = decodeStrictBase64(sigB64)
        if (sigBytes == null || sigBytes.size != ED25519_SIGNATURE_BYTES) {
            return OtaManifestVerification(false, info.serial, keyId, "invalid_signature_encoding")
        }
        val payload = runCatching { canonicalManifestPayload(manifestJson) }.getOrNull()
            ?: return OtaManifestVerification(false, info.serial, keyId, "invalid_manifest")
        val ok = runCatching {
            val publicKey = KeyFactory.getInstance(SIGNATURE_ALG_ED25519)
                .generatePublic(X509EncodedKeySpec(spki))
            val verifier = Signature.getInstance(SIGNATURE_ALG_ED25519)
            verifier.initVerify(publicKey)
            verifier.update(payload)
            verifier.verify(sigBytes)
        }.getOrDefault(false)
        return if (ok) {
            OtaManifestVerification(true, info.serial, keyId, null)
        } else {
            OtaManifestVerification(false, info.serial, keyId, "invalid_signature")
        }
    }

    /**
     * Проверяет подпись Ed25519, anti-downgrade (`incoming.serial > current.serial`),
     * SHA-256, protobuf-структуру и совпадение секций/счётчиков с `manifest.tags`,
     * после чего атомарно применяет обновление с откатом при сбое.
     */
    @Synchronized
    fun applySignedOtaRulesets(
        incoming: Map<String, ByteArray>,
        manifestJson: String,
        outDir: File,
        trustedSpkiByKeyId: Map<String, ByteArray> = trustedOtaKeys(),
    ): RulesetSyncReport {
        val directory = outDir.absoluteFile
        val parent = checkNotNull(directory.parentFile)
        val backup = File(parent, "${directory.name}.previous")
        val trustedBundledShas = trustedBundledShas(directory)
        val verification = verifySignedOtaManifest(manifestJson, trustedSpkiByKeyId)
        if (!verification.valid) {
            val errors = listOf(verification.error ?: "invalid_signature")
            return recoverSnapshot(directory, backup, GEO_DATA_FILES, errors, trustedBundledShas, trustedSpkiByKeyId)
        }
        val parsed = readManifest(manifestJson)
            ?: return recoverSnapshot(
                directory,
                backup,
                GEO_DATA_FILES,
                listOf("invalid_manifest"),
                trustedBundledShas,
                trustedSpkiByKeyId,
            )

        val current = verifiedTrustedSnapshot(directory, trustedBundledShas, trustedSpkiByKeyId)
        val effectiveCurrent = current ?: verifiedTrustedSnapshot(backup, trustedBundledShas, trustedSpkiByKeyId)
        if (effectiveCurrent != null && parsed.serial <= effectiveCurrent.serial) {
            val errors = listOf("downgrade_rejected")
            return if (current != null) {
                RulesetSyncReport(
                    updated = emptyList(),
                    unchanged = current.hashes.keys.toList(),
                    rolledBack = emptyList(),
                    removed = emptyList(),
                    errors = errors,
                    usable = true,
                )
            } else {
                recoverSnapshot(directory, backup, GEO_DATA_FILES, errors, trustedBundledShas, trustedSpkiByKeyId)
            }
        }

        return installVerified(
            incoming = incoming,
            manifestJson = manifestJson,
            parsed = parsed,
            directory = directory,
            backup = backup,
            allowDowngrade = false,
            strictNewerSerial = true,
            trustedBundledManifestSha256s = trustedBundledShas,
            trustedOtaSpkiByKeyId = trustedSpkiByKeyId,
        )
    }

    /**
     * Проверяет весь вход до записи. Сохраняет предыдущий комплект вместе с его манифестом,
     * чтобы восстановить согласованные правила после сбоя установки или повреждения на диске.
     * Если `directory` отсутствует, повреждён или не подтверждён по происхождению, сначала
     * восстанавливает проверенный доверенный `backup`.
     * Если `allowDowngrade == false` и на диске (или в `backup`) уже есть проверенный снимок
     * с более высоким `serial`, он сохраняется только при валидной подписи OTA под
     * `trustedOtaSpkiByKeyId` (либо совпадении с доверенным манифестом APK).
     */
    @Synchronized
    fun syncRulesets(
        incoming: Map<String, ByteArray>,
        manifestJson: String?,
        outDir: File,
        allowDowngrade: Boolean = false,
        trustedOtaSpkiByKeyId: Map<String, ByteArray> = trustedOtaKeys(),
    ): RulesetSyncReport {
        val directory = outDir.absoluteFile
        val parent = checkNotNull(directory.parentFile)
        val backup = File(parent, "${directory.name}.previous")
        val existingTrustedBundledShas = trustedBundledShas(directory)
        val parsed = readManifest(manifestJson)
        if (parsed == null) {
            return recoverSnapshot(
                directory,
                backup,
                GEO_DATA_FILES,
                listOf("invalid_manifest"),
                existingTrustedBundledShas,
                trustedOtaSpkiByKeyId,
            )
        }
        val validManifest = requireNotNull(manifestJson)
        val bundledSha = sha256Hex(validManifest.toByteArray(Charsets.UTF_8))
        val report = installVerified(
            incoming = incoming,
            manifestJson = validManifest,
            parsed = parsed,
            directory = directory,
            backup = backup,
            allowDowngrade = allowDowngrade,
            strictNewerSerial = false,
            trustedBundledManifestSha256s = existingTrustedBundledShas + bundledSha,
            trustedOtaSpkiByKeyId = trustedOtaSpkiByKeyId,
        )
        if (report.usable && (report.errors.isEmpty() || currentManifestSha256(directory) == bundledSha)) {
            rememberTrustedBundledSha(directory, bundledSha)
        }
        return report
    }

    private fun installVerified(
        incoming: Map<String, ByteArray>,
        manifestJson: String,
        parsed: ManifestInfo,
        directory: File,
        backup: File,
        allowDowngrade: Boolean,
        strictNewerSerial: Boolean,
        trustedBundledManifestSha256s: Set<String>,
        trustedOtaSpkiByKeyId: Map<String, ByteArray>,
    ): RulesetSyncReport {
        val parent = checkNotNull(directory.parentFile)
        val staging = File(parent, "${directory.name}.staging")
        val errors = mutableListOf<String>()
        val removed = linkedSetOf<String>()
        val expected = parsed.files

        if (expected.keys != incoming.keys) {
            errors.add("incomplete_rulesets")
        } else {
            val payloadErrors = validatePayloads(incoming, parsed)
            errors.addAll(payloadErrors)
        }
        if (errors.isNotEmpty()) {
            return recoverSnapshot(
                directory,
                backup,
                expected.keys,
                errors,
                trustedBundledManifestSha256s,
                trustedOtaSpkiByKeyId,
            )
        }

        var restoredFromBackup = false
        val previous = verifiedTrustedSnapshot(directory, trustedBundledManifestSha256s, trustedOtaSpkiByKeyId)
            ?: if (!allowDowngrade) {
                restoreTrustedBackupIfValid(
                    directory,
                    backup,
                    expected.keys,
                    trustedBundledManifestSha256s,
                    trustedOtaSpkiByKeyId,
                )?.also { restoredFromBackup = true }
            } else {
                null
            }
        if (previous != null && !allowDowngrade) {
            val rejected = if (strictNewerSerial) {
                parsed.serial <= previous.serial
            } else {
                previous.serial > parsed.serial && isTrustedLocalNewerSnapshot(
                    previous = previous,
                    incomingManifest = manifestJson,
                    trustedOtaSpkiByKeyId = trustedOtaSpkiByKeyId,
                )
            }
            if (rejected) {
                for (file in obsoleteFiles(directory, previous.hashes.keys) + obsoleteFiles(backup)) {
                    if (file.delete()) removed.add(file.name) else errors.add("${file.name}: remove_failed")
                }
                if (strictNewerSerial) errors.add("downgrade_rejected")
                return RulesetSyncReport(
                    updated = emptyList(),
                    unchanged = if (restoredFromBackup) emptyList() else previous.hashes.keys.toList(),
                    rolledBack = if (restoredFromBackup) previous.hashes.keys.toList() else emptyList(),
                    removed = removed.toList(),
                    errors = errors,
                    usable = true,
                )
            }
        }

        val stale = obsoleteFiles(directory, expected.keys)
        val unchanged = expected.keys.filter { previous?.hashes?.get(it) == expected[it] }
        if (previous?.manifest != manifestJson) {
            try {
                check(staging.deleteRecursively())
                val next = File(staging, "next")
                check(next.mkdirs())
                for ((name, data) in incoming) writeFile(File(next, name), data)
                writeFile(File(next, MANIFEST_NAME), manifestJson.toByteArray(Charsets.UTF_8))

                if (previous != null) {
                    check(backup.deleteRecursively())
                    check(directory.renameTo(backup))
                } else if (directory.exists()) {
                    check(directory.renameTo(File(staging, "retired")))
                }
                check(next.renameTo(directory))
                removed.addAll(stale.map { it.name })
                GeoSiteCache.clear()
            } catch (_: Exception) {
                errors.add("ruleset_write_failed")
                return recoverSnapshot(
                    directory,
                    backup,
                    expected.keys,
                    errors,
                    trustedBundledManifestSha256s,
                    trustedOtaSpkiByKeyId,
                )
            } finally {
                staging.deleteRecursively()
            }
        }

        for (file in obsoleteFiles(directory, expected.keys) + obsoleteFiles(backup)) {
            if (file.delete()) removed.add(file.name) else errors.add("${file.name}: remove_failed")
        }
        return RulesetSyncReport(
            updated = expected.keys.filter { it !in unchanged },
            unchanged = unchanged,
            rolledBack = emptyList(),
            removed = removed.toList(),
            errors = errors,
            usable = true,
        )
    }

    private fun isTrustedSnapshot(
        snapshot: Snapshot,
        trustedBundledManifestSha256s: Set<String>,
        trustedOtaSpkiByKeyId: Map<String, ByteArray>,
    ): Boolean {
        if (trustedBundledManifestSha256s.isNotEmpty() &&
            sha256Hex(snapshot.manifest.toByteArray(Charsets.UTF_8)) in trustedBundledManifestSha256s
        ) {
            return true
        }
        return trustedOtaSpkiByKeyId.isNotEmpty() &&
            verifySignedOtaManifest(snapshot.manifest, trustedOtaSpkiByKeyId).valid
    }

    private fun verifiedTrustedSnapshot(
        dir: File,
        trustedBundledManifestSha256s: Set<String>,
        trustedOtaSpkiByKeyId: Map<String, ByteArray>,
    ): Snapshot? {
        val snapshot = verifiedSnapshot(dir) ?: return null
        return snapshot.takeIf { isTrustedSnapshot(it, trustedBundledManifestSha256s, trustedOtaSpkiByKeyId) }
    }

    internal data class OtaLocalGeneration(
        val serial: Long,
        val activeHashes: Map<String, String>,
        val activeValid: Boolean,
    )

    @Synchronized
    internal fun otaLocalGeneration(rulesetsDir: File, restoreBackup: Boolean = false): OtaLocalGeneration? {
        val dir = rulesetsDir.absoluteFile
        val bundled = trustedBundledShas(dir)
        val keys = trustedOtaKeys()
        val active = verifiedTrustedSnapshot(dir, bundled, keys)
        if (active != null) return OtaLocalGeneration(active.serial, active.hashes, activeValid = true)
        val backup = File(dir.parentFile, "${dir.name}.previous")
        if (restoreBackup) {
            val restored = restoreTrustedBackupIfValid(dir, backup, GEO_DATA_FILES, bundled, keys)
            if (restored != null) return OtaLocalGeneration(restored.serial, restored.hashes, activeValid = true)
        }
        return verifiedTrustedSnapshot(backup, bundled, keys)?.let {
            OtaLocalGeneration(it.serial, emptyMap(), activeValid = false)
        }
    }

    private fun isTrustedLocalNewerSnapshot(
        previous: Snapshot,
        incomingManifest: String,
        trustedOtaSpkiByKeyId: Map<String, ByteArray>,
    ): Boolean {
        if (previous.manifest == incomingManifest) return true
        return trustedOtaSpkiByKeyId.isNotEmpty() &&
            verifySignedOtaManifest(previous.manifest, trustedOtaSpkiByKeyId).valid
    }

    private fun restoreTrustedBackupIfValid(
        directory: File,
        backup: File,
        requiredFiles: Set<String>,
        trustedBundledManifestSha256s: Set<String>,
        trustedOtaSpkiByKeyId: Map<String, ByteArray>,
    ): Snapshot? {
        val previous = verifiedTrustedSnapshot(backup, trustedBundledManifestSha256s, trustedOtaSpkiByKeyId) ?: return null
        if (!previous.hashes.keys.containsAll(requiredFiles)) return null
        val parent = directory.parentFile ?: return null
        val brokenDir = if (directory.exists()) {
            val target = File(parent, "${directory.name}.broken-${System.nanoTime()}")
            if (!directory.renameTo(target)) return null
            target
        } else null
        if (!backup.renameTo(directory)) {
            brokenDir?.renameTo(directory)
            return null
        }
        brokenDir?.deleteRecursively()
        GeoSiteCache.clear()
        return previous
    }

    private fun isPinnedGenerationValid(
        targetDir: File,
        expectedManifestSha256: String,
        expectedFileHashes: Map<String, String>,
    ): Boolean {
        if (!targetDir.isDirectory) return false
        val manifestBytes = readBoundedFile(File(targetDir, MANIFEST_NAME), MAX_MANIFEST_BYTES) ?: return false
        if (sha256Hex(manifestBytes) != expectedManifestSha256) return false
        for ((name, hash) in expectedFileHashes) {
            val bytes = readBoundedFile(File(targetDir, name), MAX_GEODATA_BYTES) ?: return false
            if (sha256Hex(bytes) != hash) return false
        }
        return true
    }

    private fun prunePinnedGenerationsLocked(sessionsRoot: File, keepManifestSha256: Set<String>) {
        val entries = sessionsRoot.listFiles() ?: return
        for (entry in entries) {
            val name = entry.name
            if (name in keepManifestSha256) continue
            if (digestRegex.matches(name) || name.startsWith(".tmp-")) {
                entry.deleteRecursively()
            }
        }
    }

    private fun recoverSnapshot(
        directory: File,
        backup: File,
        requiredFiles: Set<String>,
        errors: List<String>,
        trustedBundledManifestSha256s: Set<String>,
        trustedOtaSpkiByKeyId: Map<String, ByteArray>,
    ): RulesetSyncReport {
        val current = verifiedTrustedSnapshot(directory, trustedBundledManifestSha256s, trustedOtaSpkiByKeyId)
        if (current != null && current.hashes.keys.containsAll(requiredFiles)) {
            return RulesetSyncReport(
                emptyList(), emptyList(), current.hashes.keys.toList(), emptyList(), errors, usable = true,
            )
        }
        val restored = restoreTrustedBackupIfValid(
            directory,
            backup,
            requiredFiles,
            trustedBundledManifestSha256s,
            trustedOtaSpkiByKeyId,
        )
        if (restored != null) {
            return RulesetSyncReport(
                emptyList(), emptyList(), restored.hashes.keys.toList(), emptyList(), errors, usable = true,
            )
        }
        return RulesetSyncReport(
            emptyList(), emptyList(), emptyList(), emptyList(), errors + "no_verified_rulesets", usable = false,
        )
    }

    private fun validatePayloads(incoming: Map<String, ByteArray>, manifest: ManifestInfo): List<String> {
        val errors = mutableListOf<String>()
        var hashesOk = true
        for ((name, expectedHash) in manifest.files) {
            val bytes = incoming[name] ?: continue
            if (bytes.size > MAX_GEODATA_BYTES) {
                errors.add("$name: size_limit_exceeded")
                hashesOk = false
                continue
            }
            if (sha256Hex(bytes) != expectedHash) {
                errors.add("$name: sha256_mismatch")
                hashesOk = false
            }
        }
        if (!hashesOk) return errors

        val siteCounts = runCatching {
            GeoSiteReader.decodeGeoSiteCounts(incoming.getValue(GEOSITE_FILE))
        }.getOrElse {
            errors.add("$GEOSITE_FILE: invalid_protobuf")
            return errors
        }
        val ipCounts = runCatching {
            GeoSiteReader.decodeGeoIpCounts(incoming.getValue(GEOIP_FILE))
        }.getOrElse {
            errors.add("$GEOIP_FILE: invalid_protobuf")
            return errors
        }

        val expectedSites = LinkedHashMap<String, Int>()
        val expectedIps = LinkedHashMap<String, Int>()
        for (spec in manifest.tags.values) {
            if (spec.domains > 0 && spec.geosite != null) {
                expectedSites[spec.geosite] = spec.domains
            }
            if (spec.ips > 0 && spec.geoip != null) {
                expectedIps[spec.geoip] = spec.ips
            }
        }
        if (siteCounts != expectedSites || ipCounts != expectedIps) {
            errors.add("manifest_tags_mismatch")
        }
        return errors
    }

    private fun xrayCodeLower(rulesetId: String): String {
        val sep = rulesetId.indexOf(':')
        val ns = rulesetId.substring(0, sep)
        val name = rulesetId.substring(sep + 1)
        return if (ns == "qd") "qd-$name" else name
    }

    @Suppress("UNCHECKED_CAST")
    private fun readManifest(json: String?): ManifestInfo? = runCatching {
        val rawJson = requireNotNull(json)
        require(utf8LengthBounded(rawJson, MAX_MANIFEST_BYTES))
        val root = StrictJson.parse(rawJson) as? Map<String, Any?> ?: return@runCatching null
        val version = root["version"]
        require(version is Long && version == MANIFEST_VERSION.toLong())
        val serial = root["serial"]
        require(serial is Long && serial >= 1L)

        val filesObj = root["files"] as? Map<String, Any?> ?: return@runCatching null
        require(filesObj.keys == GEO_DATA_FILES)
        val files = LinkedHashMap<String, String>(GEO_DATA_FILES.size)
        for ((name, value) in filesObj) {
            require(isRulesetFilename(name))
            val hash = value as? String ?: return@runCatching null
            require(digestRegex.matches(hash))
            files[name] = hash
        }

        val tagsObj = root["tags"] as? Map<String, Any?> ?: return@runCatching null
        require(tagsObj.keys == CATALOG_IDS)
        val tags = LinkedHashMap<String, TagSpec>(CATALOG_IDS.size)
        for (id in CATALOG_IDS) {
            val rawTag = tagsObj[id] as? Map<String, Any?> ?: return@runCatching null
            val domainsRaw = rawTag["domains"]
            val ipsRaw = rawTag["ips"]
            require(domainsRaw is Long && domainsRaw >= 0L && domainsRaw <= Int.MAX_VALUE)
            require(ipsRaw is Long && ipsRaw >= 0L && ipsRaw <= Int.MAX_VALUE)
            val domains = domainsRaw.toInt()
            val ips = ipsRaw.toInt()
            require(domains > 0 || ips > 0)
            if (id.startsWith("geoip:")) require(domains == 0)
            if (id.startsWith("geosite:")) require(ips == 0)

            val expectedCode = xrayCodeLower(id)
            val expectedKeys = LinkedHashSet<String>().apply {
                add("domains")
                add("ips")
                if (domains > 0) add("geosite")
                if (ips > 0) add("geoip")
            }
            require(rawTag.keys == expectedKeys)

            val geosite = if (domains > 0) {
                val s = rawTag["geosite"] as? String ?: return@runCatching null
                require(s == expectedCode)
                s
            } else null
            val geoip = if (ips > 0) {
                val s = rawTag["geoip"] as? String ?: return@runCatching null
                require(s == expectedCode)
                s
            } else null

            tags[id] = TagSpec(domains = domains, ips = ips, geosite = geosite, geoip = geoip)
        }
        ManifestInfo(serial = serial, files = files, tags = tags, raw = root)
    }.getOrNull()

    private fun verifiedSnapshot(dir: File): Snapshot? = runCatching {
        val manifestBytes = readBoundedFile(File(dir, MANIFEST_NAME), MAX_MANIFEST_BYTES) ?: return@runCatching null
        val manifest = manifestBytes.toString(Charsets.UTF_8)
        val info = readManifest(manifest) ?: return@runCatching null
        val payloads = LinkedHashMap<String, ByteArray>(info.files.size)
        for ((name, hash) in info.files) {
            val bytes = readBoundedFile(File(dir, name), MAX_GEODATA_BYTES) ?: return@runCatching null
            if (sha256Hex(bytes) != hash) return@runCatching null
            payloads[name] = bytes
        }
        if (validatePayloads(payloads, info).isNotEmpty()) return@runCatching null
        Snapshot(manifest = manifest, serial = info.serial, hashes = info.files)
    }.getOrNull()

    internal fun readBoundedFile(file: File, maxBytes: Int): ByteArray? = runCatching {
        if (!file.isFile) return@runCatching null
        val length = file.length()
        if (length < 0L || length > maxBytes.toLong()) return@runCatching null
        file.inputStream().use { readBoundedStream(it, maxBytes) }
    }.getOrNull()

    internal fun readBoundedStream(input: InputStream, maxBytes: Int): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        var total = 0
        while (true) {
            val read = input.read(buf)
            if (read < 0) break
            total += read
            if (total > maxBytes) return null
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }

    internal fun utf8LengthBounded(value: String, maxBytes: Int): Boolean {
        if (value.length > maxBytes) return false
        var bytes = 0
        var i = 0
        while (i < value.length) {
            val ch = value[i]
            when {
                ch.code <= 0x7F -> {
                    bytes += 1
                    i += 1
                }
                ch.code <= 0x7FF -> {
                    bytes += 2
                    i += 1
                }
                ch.isHighSurrogate() && i + 1 < value.length && value[i + 1].isLowSurrogate() -> {
                    bytes += 4
                    i += 2
                }
                ch.isSurrogate() -> return false
                else -> {
                    bytes += 3
                    i += 1
                }
            }
            if (bytes > maxBytes) return false
        }
        return true
    }

    private fun obsoleteFiles(directory: File, keep: Set<String>? = null): List<File> =
        directory.listFiles().orEmpty().filter { file ->
            legacySrsRegex.matches(file.name) ||
                legacyJsonRegex.matches(file.name) ||
                (keep != null && isRulesetFilename(file.name) && file.name !in keep)
        }

    private fun writeFile(file: File, data: ByteArray) {
        file.outputStream().use {
            it.write(data)
            it.fd.sync()
        }
    }

    private fun decodeStrictBase64(value: String): ByteArray? = runCatching {
        val decoded = Base64.getDecoder().decode(value)
        if (Base64.getEncoder().encodeToString(decoded) == value) decoded else null
    }.getOrNull()
}

/**
 * Строгий RFC 8259 парсер и канонический сериализатор JSON (без зависимостей от `org.json`).
 * Гарантирует:
 * - только целые числа (`Long`), запрет вещественных чисел (`.`/`e`/`E`),
 * - лимиты глубины вложенности, длины чисел и размера входа,
 * - строгие `\uXXXX` (ровно 4 ASCII hex-цифры) и запрет одиночных UTF-16 суррогатов,
 * - запрет `NaN`/`Infinity`, дубликатов ключей и мусора в конце ввода,
 * - рекурсивную сортировку ключей, `separators=(",", ":")`, `ensure_ascii=False`,
 * - отсутствие экранирования `/` как `\/` (идентично Python `json.dumps`).
 */
internal object StrictJson {
    fun parse(input: String): Any? {
        require(RulesetStore.utf8LengthBounded(input, RulesetStore.MAX_MANIFEST_BYTES)) {
            "JSON input exceeds maximum size"
        }
        val parser = Parser(input)
        parser.skipWhitespace()
        val value = parser.parseValue()
        parser.skipWhitespace()
        require(parser.eof()) { "Trailing characters after JSON document" }
        return value
    }

    fun stringifyCanonical(value: Any?): String {
        val out = StringBuilder(256)
        writeCanonical(value, out)
        return out.toString()
    }

    private fun writeCanonical(value: Any?, out: StringBuilder) {
        when (value) {
            null -> out.append("null")
            is Boolean -> out.append(if (value) "true" else "false")
            is Long -> out.append(value)
            is Int -> out.append(value)
            is String -> writeString(value, out)
            is List<*> -> {
                out.append('[')
                for (i in value.indices) {
                    if (i > 0) out.append(',')
                    writeCanonical(value[i], out)
                }
                out.append(']')
            }
            is Map<*, *> -> {
                val entries = value.entries.map { (k, v) ->
                    require(k is String) { "JSON object key must be a string" }
                    k to v
                }.sortedWith { a, b -> compareCodePoints(a.first, b.first) }
                out.append('{')
                for (i in entries.indices) {
                    if (i > 0) out.append(',')
                    writeString(entries[i].first, out)
                    out.append(':')
                    writeCanonical(entries[i].second, out)
                }
                out.append('}')
            }
            else -> throw IllegalArgumentException("Unsupported JSON value type: ${value::class.java}")
        }
    }

    private fun writeString(value: String, out: StringBuilder) {
        out.append('"')
        var i = 0
        while (i < value.length) {
            val ch = value[i++]
            when {
                ch == '"' -> out.append("\\\"")
                ch == '\\' -> out.append("\\\\")
                ch == '\b' -> out.append("\\b")
                ch == '\u000C' -> out.append("\\f")
                ch == '\n' -> out.append("\\n")
                ch == '\r' -> out.append("\\r")
                ch == '\t' -> out.append("\\t")
                ch.isHighSurrogate() -> {
                    require(i < value.length && value[i].isLowSurrogate()) {
                        "Unpaired high surrogate in JSON string"
                    }
                    out.append(ch)
                    out.append(value[i++])
                }
                ch.isLowSurrogate() -> throw IllegalArgumentException("Unpaired low surrogate in JSON string")
                ch.code < 0x20 -> {
                    out.append("\\u")
                    val hex = ch.code.toString(16)
                    repeat(4 - hex.length) { out.append('0') }
                    out.append(hex)
                }
                else -> out.append(ch)
            }
        }
        out.append('"')
    }

    private fun compareCodePoints(a: String, b: String): Int {
        var ia = 0
        var ib = 0
        while (ia < a.length && ib < b.length) {
            val ca = a.codePointAt(ia)
            val cb = b.codePointAt(ib)
            if (ca != cb) return ca.compareTo(cb)
            ia += Character.charCount(ca)
            ib += Character.charCount(cb)
        }
        return a.length.compareTo(b.length)
    }

    private class Parser(private val src: String) {
        private var pos = 0
        private var depth = 0

        fun eof(): Boolean = pos >= src.length

        fun skipWhitespace() {
            while (pos < src.length) {
                when (src[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        fun parseValue(): Any? {
            require(!eof()) { "Unexpected end of JSON input" }
            return when (src[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("Unexpected JSON character '${src[pos]}' at $pos")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            depth++
            require(depth <= RulesetStore.MAX_JSON_DEPTH) { "JSON nesting exceeds maximum depth" }
            try {
                pos++ // '{'
                skipWhitespace()
                val map = LinkedHashMap<String, Any?>()
                if (!eof() && src[pos] == '}') {
                    pos++
                    return map
                }
                while (true) {
                    skipWhitespace()
                    require(!eof() && src[pos] == '"') { "Expected JSON object key string at $pos" }
                    val key = parseString()
                    require(key !in map) { "Duplicate JSON object key: $key" }
                    skipWhitespace()
                    require(!eof() && src[pos] == ':') { "Expected ':' at $pos" }
                    pos++
                    skipWhitespace()
                    map[key] = parseValue()
                    skipWhitespace()
                    require(!eof()) { "Unterminated JSON object" }
                    when (src[pos++]) {
                        ',' -> continue
                        '}' -> return map
                        else -> throw IllegalArgumentException("Expected ',' or '}' in JSON object at ${pos - 1}")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseArray(): List<Any?> {
            depth++
            require(depth <= RulesetStore.MAX_JSON_DEPTH) { "JSON nesting exceeds maximum depth" }
            try {
                pos++ // '['
                skipWhitespace()
                val list = ArrayList<Any?>()
                if (!eof() && src[pos] == ']') {
                    pos++
                    return list
                }
                while (true) {
                    skipWhitespace()
                    list.add(parseValue())
                    skipWhitespace()
                    require(!eof()) { "Unterminated JSON array" }
                    when (src[pos++]) {
                        ',' -> continue
                        ']' -> return list
                        else -> throw IllegalArgumentException("Expected ',' or ']' in JSON array at ${pos - 1}")
                    }
                }
            } finally {
                depth--
            }
        }

        private fun parseHex4(): Int {
            require(pos + 4 <= src.length) { "Truncated unicode escape" }
            var value = 0
            for (i in 0 until 4) {
                val c = src[pos + i]
                val digit = when (c) {
                    in '0'..'9' -> c - '0'
                    in 'a'..'f' -> c - 'a' + 10
                    in 'A'..'F' -> c - 'A' + 10
                    else -> throw IllegalArgumentException("Invalid unicode escape at $pos")
                }
                value = (value shl 4) or digit
            }
            pos += 4
            return value
        }

        private fun parseString(): String {
            pos++ // '"'
            val out = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when {
                    ch == '"' -> return out.toString()
                    ch == '\\' -> {
                        require(pos < src.length) { "Unterminated JSON escape" }
                        when (val esc = src[pos++]) {
                            '"' -> out.append('"')
                            '\\' -> out.append('\\')
                            '/' -> out.append('/')
                            'b' -> out.append('\b')
                            'f' -> out.append('\u000C')
                            'n' -> out.append('\n')
                            'r' -> out.append('\r')
                            't' -> out.append('\t')
                            'u' -> {
                                val unit = parseHex4().toChar()
                                if (unit.isHighSurrogate()) {
                                    require(pos + 2 <= src.length && src[pos] == '\\' && src[pos + 1] == 'u') {
                                        "Unpaired high surrogate in JSON string"
                                    }
                                    pos += 2
                                    val low = parseHex4().toChar()
                                    require(low.isLowSurrogate()) {
                                        "Invalid low surrogate in JSON string"
                                    }
                                    out.append(unit)
                                    out.append(low)
                                } else if (unit.isLowSurrogate()) {
                                    throw IllegalArgumentException("Unpaired low surrogate in JSON string")
                                } else {
                                    out.append(unit)
                                }
                            }
                            else -> throw IllegalArgumentException("Invalid JSON escape '\\$esc' at ${pos - 1}")
                        }
                    }
                    ch.code < 0x20 -> throw IllegalArgumentException("Unescaped control char in JSON string")
                    ch.isHighSurrogate() -> {
                        require(pos < src.length && src[pos].isLowSurrogate()) {
                            "Unpaired high surrogate in JSON string"
                        }
                        out.append(ch)
                        out.append(src[pos++])
                    }
                    ch.isLowSurrogate() -> throw IllegalArgumentException("Unpaired low surrogate in JSON string")
                    else -> out.append(ch)
                }
            }
            throw IllegalArgumentException("Unterminated JSON string")
        }

        private fun parseLiteral(expected: String, value: Any?): Any? {
            require(src.startsWith(expected, pos)) { "Invalid JSON literal at $pos" }
            pos += expected.length
            return value
        }

        private fun parseNumber(): Long {
            val start = pos
            if (src[pos] == '-') pos++
            require(!eof()) { "Invalid JSON number" }
            if (src[pos] == '0') {
                pos++
            } else if (src[pos] in '1'..'9') {
                while (pos < src.length && src[pos] in '0'..'9') {
                    pos++
                    require(pos - start <= RulesetStore.MAX_JSON_NUMBER_CHARS) {
                        "JSON number exceeds maximum length"
                    }
                }
            } else {
                throw IllegalArgumentException("Invalid JSON number at $start")
            }
            require(pos - start <= RulesetStore.MAX_JSON_NUMBER_CHARS) {
                "JSON number exceeds maximum length"
            }
            if (pos < src.length && (src[pos] == '.' || src[pos] == 'e' || src[pos] == 'E')) {
                throw IllegalArgumentException("Floating-point JSON numbers are not allowed at $start")
            }
            val token = src.substring(start, pos)
            return token.toLongOrNull()
                ?: throw IllegalArgumentException("JSON integer out of Long range: $token")
        }
    }
}
