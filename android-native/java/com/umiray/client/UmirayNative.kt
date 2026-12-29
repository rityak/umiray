package com.umiray.client

import android.content.Context
import android.os.Build
import android.provider.Settings
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/**
 * Единый JNI-мост к `libumiray_mobile_ffi.so` (общий Rust-слой `umiray-core`).
 * Используется и из фонового [UmirayVpnService] (без WebView), и из [UmirayAndroidPlugin].
 */
object UmirayNative {
    private const val TAG = "UmirayNative"

    @Volatile
    private var initialized = false

    @Volatile
    var rulesetsVerified = false
        private set

    init {
        System.loadLibrary("umiray_mobile_ffi")
    }

    external fun init(dataDir: String, rulesetsDir: String): String
    external fun invoke(op: String, argsJson: String): String

    fun ensureInitialized(context: Context): String {
        val appCtx = context.applicationContext
        val dataDir = appCtx.filesDir
        val rulesetsDir = File(dataDir, "rulesets")
        if (!initialized) {
            synchronized(this) {
                if (!initialized) {
                    syncBundledRulesets(appCtx, rulesetsDir)
                    val res = init(dataDir.absolutePath, rulesetsDir.absolutePath)
                    Log.i(TAG, "init result: $res")
                    syncDeviceIdentity(appCtx, dataDir)
                    initialized = true
                    return res
                }
            }
        }
        return invoke("initial_snapshot", "{}")
    }

    /**
     * Передаёт в Rust стабильный идентификатор Android-устройства (формат `[a-zA-Z0-9=-]{32}`)
     * и заголовки ОС/модели для панелей подписок (Remnawave/CapyHub), не затирая `custom_hwid.txt`.
     */
    private fun syncDeviceIdentity(context: Context, dataDir: File) {
        try {
            val hwidFile = File(dataDir, "device_hwid.txt")
            val cached = if (hwidFile.isFile) hwidFile.readText().trim() else ""
            val defaultHwid = if (cached.length in 10..64 && cached.all { it.isLetterOrDigit() || it == '=' || it == '-' }) {
                cached
            } else {
                val androidId = try {
                    Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) ?: ""
                } catch (_: Exception) {
                    ""
                }
                val seed = if (androidId.isNotBlank()) "umiray:android:$androidId" else "umiray:android:${Build.FINGERPRINT}"
                val digest = sha256Bytes(seed.toByteArray(Charsets.UTF_8))
                val derived = buildString(32) {
                    for (i in 0 until 16) append(String.format("%02x", digest[i].toInt() and 0xFF))
                }
                try {
                    hwidFile.writeText(derived)
                } catch (_: Exception) {
                }
                derived
            }
            val payload = JSONObject()
                .put("default_hwid", defaultHwid)
                .put("device_os", "Android")
                .put("ver_os", Build.VERSION.RELEASE ?: "14")
                .put("device_model", Build.MODEL ?: "Android")
            invoke("set_device_identity", payload.toString())
        } catch (e: Exception) {
            Log.w(TAG, "syncDeviceIdentity warning: ${e.message}")
        }
    }

    /** Синхронизирует встроенный комплект Xray и проверяет резерв при ошибке чтения APK. */
    private fun syncBundledRulesets(context: Context, outDir: File) {
        try {
            val assetNames = runCatching { context.assets.list("rulesets") }.getOrNull().orEmpty()
            val incoming = LinkedHashMap<String, ByteArray>()
            var manifestJson: String? = null
            for (asset in assetNames) {
                if (asset != RulesetStore.MANIFEST_NAME && !RulesetStore.isRulesetFilename(asset)) continue
                val maxBytes = if (asset == RulesetStore.MANIFEST_NAME) {
                    RulesetStore.MAX_MANIFEST_BYTES
                } else {
                    RulesetStore.MAX_GEODATA_BYTES
                }
                val data = runCatching {
                    context.assets.open("rulesets/$asset").use { RulesetStore.readBoundedStream(it, maxBytes) }
                }.getOrNull() ?: continue
                if (asset == RulesetStore.MANIFEST_NAME) {
                    manifestJson = data.toString(Charsets.UTF_8)
                } else {
                    incoming[asset] = data
                }
            }
            val report = RulesetStore.syncRulesets(
                incoming = incoming,
                manifestJson = manifestJson,
                outDir = outDir,
                trustedOtaSpkiByKeyId = RulesetStore.trustedOtaKeys(),
            )
            rulesetsVerified = report.usable
            if (report.errors.isNotEmpty() || report.rolledBack.isNotEmpty()) {
                Log.w(
                    TAG,
                    "syncBundledRulesets warnings: rolledBack=${report.rolledBack}, errors=${report.errors}"
                )
            } else {
                Log.i(
                    TAG,
                    "syncBundledRulesets OK: updated=${report.updated.size}, unchanged=${report.unchanged.size}, removed=${report.removed.size}"
                )
            }
        } catch (e: Exception) {
            Log.w(TAG, "syncBundledRulesets failed: ${e.message}")
        }
    }

    private fun sha256Bytes(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)
}
