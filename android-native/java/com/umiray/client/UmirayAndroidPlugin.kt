package com.umiray.client

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.Process
import android.provider.Settings
import android.util.Base64
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import com.google.zxing.integration.android.IntentIntegrator
import com.journeyapps.barcodescanner.ScanOptions
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

@InvokeArg
class CoreInvokeArgs {
    var op: String = ""
    var args_json: String = "{}"
}

@InvokeArg
class ListAppsArgs {
    var include_system: Boolean = false
}

@InvokeArg
class AppsModeArgs {
    var mode: String = "direct"
}

@InvokeArg
class ExcludedAppsArgs {
    var packages: Array<String> = emptyArray()
    var mode: String = "direct"
}

@InvokeArg
class NodeIdsArgs {
    var node_ids: Array<String> = emptyArray()
}

@InvokeArg
class SmartSettingsArgs {
    var settings_json: String = "{}"
}

@InvokeArg
class SmartRunArgs {
    var trigger: String = "startup"
}

@InvokeArg
class SmartManualModeArgs {
    var manual_mode: Boolean = false
}

@InvokeArg
class SmartManualNodeArgs {
    var node_id: String = ""
    var revision: Long = 1L
}

@InvokeArg
class SwitchProxyArgs {
    var node_id: String = ""
    var label: String = ""
}

@InvokeArg
class ClipboardWriteArgs {
    var text: String = ""
}

@InvokeArg
class ProbeDnsArgs {
    var force: Boolean = true
    var include_proxy: Boolean = true
    var scope: String = "all" // "all" | "direct" | "proxy"
}

/**
 * Тонкий Tauri 2 Android-плагин: связывает UI (WebView) с единым [UmirayNative] и [UmirayVpnService].
 * Все тяжёлые операции (SQLite, HTTPS-подписки, пинг, список приложений) выполняются в фоновом пуле потоков.
 */
@TauriPlugin
class UmirayAndroidPlugin(private val activity: Activity) : Plugin(activity) {

    private val executor = Executors.newFixedThreadPool(8) { r ->
        Thread(r, "umiray-plugin").apply { isDaemon = true }
    }
    private val iconCache = ConcurrentHashMap<String, String>()

    private fun encodeAppIcon(pm: PackageManager, app: ApplicationInfo): String {
        iconCache[app.packageName]?.let { return it }
        val encoded = try {
            val drawable = pm.getApplicationIcon(app)
            val size = 56
            val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            drawable.setBounds(0, 0, size, size)
            drawable.draw(canvas)
            val baos = ByteArrayOutputStream()
            val mime = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                bmp.compress(Bitmap.CompressFormat.WEBP_LOSSY, 76, baos)
                "image/webp"
            } else {
                bmp.compress(Bitmap.CompressFormat.PNG, 85, baos)
                "image/png"
            }
            bmp.recycle()
            val b64 = Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP)
            if (b64.isNotEmpty()) "data:$mime;base64,$b64" else ""
        } catch (_: Exception) {
            ""
        }
        iconCache[app.packageName] = encoded
        return encoded
    }

    private fun appsFileForMode(mode: String?): File {
        val name = if (mode == "vpn") "vpn_apps.json" else "excluded_apps.json"
        return File(activity.applicationContext.filesDir, name)
    }

    @Command
    fun invokeCore(invoke: Invoke) {
        val args = invoke.parseArgs(CoreInvokeArgs::class.java)
        executor.execute {
            try {
                UmirayNative.ensureInitialized(activity.applicationContext)
                val raw = if (args.op == "select_target") {
                    UmiraySmartEngine.withSwitchLock {
                        val response = UmirayNative.invoke(args.op, args.args_json)
                        val snapshot = JSONObject(response).optJSONObject("data")
                        val target = snapshot?.optJSONObject("active_target")
                        if (snapshot != null && target?.optString("kind") == "node") {
                            UmiraySmartEngine.notifyManualNodeSelected(
                                activity.applicationContext, target.getString("node_id"), snapshot.getLong("revision")
                            )
                        }
                        response
                    }
                } else {
                    UmirayNative.invoke(args.op, args.args_json)
                }
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject()
                    .put("ok", false)
                    .put("error", e.message ?: e.javaClass.simpleName)
                    .toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    override fun load(webView: android.webkit.WebView) {
        if (BuildConfig.DEBUG) {
            webView.addJavascriptInterface(SmartBaselineTap(), "UmirayBaselineTap")
        }
    }

    @Command
    fun connectVpn(invoke: Invoke) {
        val prepareIntent = VpnService.prepare(activity)
        if (prepareIntent != null) {
            startActivityForResult(invoke, prepareIntent, "onVpnPermissionResult")
        } else {
            startServiceAndResolve(invoke)
        }
    }

    @ActivityCallback
    private fun onVpnPermissionResult(invoke: Invoke, result: ActivityResult) {
        if (result.resultCode == Activity.RESULT_OK) {
            startServiceAndResolve(invoke)
        } else {
            val err = JSONObject()
                .put("ok", false)
                .put("error", "Разрешение на создание VPN-туннеля отклонено пользователем")
                .toString()
            invoke.resolve(JSObject().put("raw_json", err))
        }
    }

    private fun startServiceAndResolve(invoke: Invoke) {
        executor.execute {
            try {
                UmirayNative.ensureInitialized(activity.applicationContext)
                val intent = Intent(activity, UmirayVpnService::class.java)
                    .setAction(UmirayVpnService.ACTION_START)
                UmirayVpnService.requestAndAwait(intent, 300_000L) { activity.startForegroundService(it) }
                val snap = UmirayNative.invoke("initial_snapshot", "{}")
                invoke.resolve(JSObject().put("raw_json", snap))
            } catch (e: Exception) {
                val err = JSONObject()
                    .put("ok", false)
                    .put("error", e.message ?: e.javaClass.simpleName)
                    .toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun disconnectVpn(invoke: Invoke) {
        executor.execute {
            try {
                UmirayNative.ensureInitialized(activity.applicationContext)
                val intent = Intent(activity, UmirayVpnService::class.java)
                    .setAction(UmirayVpnService.ACTION_STOP)
                UmirayVpnService.requestAndAwait(intent, 15_000L) { activity.startService(it) }
                val snap = UmirayNative.invoke("initial_snapshot", "{}")
                invoke.resolve(JSObject().put("raw_json", snap))
            } catch (e: Exception) {
                val err = JSONObject()
                    .put("ok", false)
                    .put("error", e.message ?: e.javaClass.simpleName)
                    .toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun openVpnSettings(invoke: Invoke) {
        try {
            val intent = Intent(Settings.ACTION_VPN_SETTINGS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            activity.startActivity(intent)
            invoke.resolve(JSObject().put("raw_json", """{"ok":true,"data":null}"""))
        } catch (e: Exception) {
            val err = JSONObject()
                .put("ok", false)
                .put("error", e.message ?: e.javaClass.simpleName)
                .toString()
            invoke.resolve(JSObject().put("raw_json", err))
        }
    }

    /** Мгновенное чтение системного счётчика трафика UID и живого оверлея сессии (0 записи на диск). */
    @Command
    fun getTrafficStats(invoke: Invoke) {
        try {
            val uid = Process.myUid()
            val rx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
            val tx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
            val running = UmirayVpnService.isRunning.get()
            val overlay = UmiraySessionStore.getLiveTrafficOverlay(activity.applicationContext, running, rx, tx)
            val connectedSince = UmirayVpnService.connectedSinceMs.takeIf { it > 0L }
                ?: overlay.optLong("session_started_at_ms", 0L)
            val data = JSONObject()
                .put("rx_bytes", rx)
                .put("tx_bytes", tx)
                .put("connected_since_ms", connectedSince)
                .put("is_running", running)
                .put("session_rx_bytes", overlay.optLong("session_rx_bytes", 0L))
                .put("session_tx_bytes", overlay.optLong("session_tx_bytes", 0L))
                .put("session_duration_ms", overlay.optLong("session_duration_ms", 0L))
                .put("total_connected_ms", overlay.optLong("total_connected_ms", 0L))
            val raw = JSONObject().put("ok", true).put("data", data).toString()
            invoke.resolve(JSObject().put("raw_json", raw))
        } catch (e: Exception) {
            val err = JSONObject()
                .put("ok", false)
                .put("error", e.message ?: e.javaClass.simpleName)
                .toString()
            invoke.resolve(JSObject().put("raw_json", err))
        }
    }

    @Command
    fun getSmartPoolCache(invoke: Invoke) {
        executor.execute {
            try {
                val data = UmiraySessionStore.loadSmartPoolCache(activity.applicationContext)
                val raw = JSONObject().put("ok", true).put("data", data).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun getVpnStats(invoke: Invoke) {
        executor.execute {
            try {
                val data = UmiraySessionStore.getStatsView(
                    activity.applicationContext,
                    UmirayVpnService.isRunning.get(),
                )
                val raw = JSONObject().put("ok", true).put("data", data).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun flushStatsCheckpoint(invoke: Invoke) {
        executor.execute {
            try {
                UmiraySessionStore.flushCheckpoint(
                    activity.applicationContext,
                    UmirayVpnService.isRunning.get(),
                )
                invoke.resolve(JSObject().put("raw_json", """{"ok":true,"data":true}"""))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun resetVpnStats(invoke: Invoke) {
        executor.execute {
            try {
                val data = UmiraySessionStore.resetStats(
                    activity.applicationContext,
                    UmirayVpnService.isRunning.get(),
                )
                if (UmirayVpnService.isRunning.get()) {
                    val restarted = data.optLong("session_started_at_ms", 0L)
                    if (restarted > 0L) UmirayVpnService.connectedSinceMs = restarted
                }
                val raw = JSONObject().put("ok", true).put("data", data).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    /** Список установленных приложений с иконками и флагом системного (для Split Tunneling). */
    @Command
    fun listInstalledApps(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(ListAppsArgs::class.java)
        } catch (_: Exception) {
            ListAppsArgs()
        }
        executor.execute {
            try {
                val pm = activity.packageManager
                val selfPkg = activity.packageName
                val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                val launcherPkgs = pm.queryIntentActivities(launcherIntent, 0)
                    .mapNotNull { it.activityInfo?.packageName }
                    .toHashSet()

                val allApps = pm.getInstalledApplications(0)
                data class AppRow(
                    val pkg: String,
                    val label: String,
                    val isSystem: Boolean,
                    val iconBase64: String,
                )

                val items = ArrayList<AppRow>(allApps.size)
                val seen = HashSet<String>()
                for (app in allApps) {
                    val pkg = app.packageName ?: continue
                    if (pkg == selfPkg || !seen.add(pkg)) continue
                    val hasLauncher = launcherPkgs.contains(pkg)
                    val isSystem = !hasLauncher && ((app.flags and ApplicationInfo.FLAG_SYSTEM) != 0)
                    if (!args.include_system && isSystem) continue
                    val label = try {
                        pm.getApplicationLabel(app)?.toString()?.trim().takeUnless { it.isNullOrEmpty() } ?: pkg
                    } catch (_: Exception) {
                        pkg
                    }
                    val icon = encodeAppIcon(pm, app)
                    items.add(AppRow(pkg, label, isSystem, icon))
                }
                items.sortWith(compareBy<AppRow> { it.isSystem }.thenBy { it.label.lowercase() })

                val arr = JSONArray()
                for (row in items) {
                    arr.put(
                        JSONObject()
                            .put("package_name", row.pkg)
                            .put("label", row.label)
                            .put("is_system", row.isSystem)
                            .put("icon_base64", row.iconBase64.ifEmpty { JSONObject.NULL })
                    )
                }
                val raw = JSONObject().put("ok", true).put("data", arr).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject()
                    .put("ok", false)
                    .put("error", e.message ?: e.javaClass.simpleName)
                    .toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun getExcludedApps(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(AppsModeArgs::class.java)
        } catch (_: Exception) {
            AppsModeArgs()
        }
        executor.execute {
            try {
                val f = appsFileForMode(args.mode)
                val arr = if (f.isFile) JSONArray(f.readText()) else JSONArray()
                val raw = JSONObject().put("ok", true).put("data", arr).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject()
                    .put("ok", false)
                    .put("error", e.message ?: e.javaClass.simpleName)
                    .toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun setExcludedApps(invoke: Invoke) {
        val args = invoke.parseArgs(ExcludedAppsArgs::class.java)
        executor.execute {
            try {
                val arr = JSONArray()
                val clean = args.packages.map { it.trim() }.filter { it.isNotEmpty() }.distinct().sorted()
                for (p in clean) arr.put(p)
                val f = appsFileForMode(args.mode)
                f.writeText(arr.toString())
                val raw = JSONObject().put("ok", true).put("data", arr).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject()
                    .put("ok", false)
                    .put("error", e.message ?: e.javaClass.simpleName)
                    .toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    /** Встроенный портретный сканер QR-кодов подписок и VLESS/Trojan/SS-ссылок. */
    @Command
    fun scanQrCode(invoke: Invoke) {
        try {
            val options = ScanOptions()
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt("Наведите камеру на QR-код подписки или ключа")
                .setBeepEnabled(false)
                .setOrientationLocked(true)
                .setCaptureActivity(UmirayQrCaptureActivity::class.java)
            val intent = options.createScanIntent(activity)
            startActivityForResult(invoke, intent, "onQrScanResult")
        } catch (e: Exception) {
            val err = JSONObject()
                .put("ok", false)
                .put("error", e.message ?: e.javaClass.simpleName)
                .toString()
            invoke.resolve(JSObject().put("raw_json", err))
        }
    }

    @ActivityCallback
    private fun onQrScanResult(invoke: Invoke, result: ActivityResult) {
        try {
            val parsed = IntentIntegrator.parseActivityResult(result.resultCode, result.data)
            val text = parsed?.contents?.trim().takeUnless { it.isNullOrEmpty() }
            val data = JSONObject()
                .put("text", text ?: JSONObject.NULL)
                .put("cancelled", text == null)
            val raw = JSONObject().put("ok", true).put("data", data).toString()
            invoke.resolve(JSObject().put("raw_json", raw))
        } catch (e: Exception) {
            val err = JSONObject()
                .put("ok", false)
                .put("error", e.message ?: e.javaClass.simpleName)
                .toString()
            invoke.resolve(JSObject().put("raw_json", err))
        }
    }

    /** Надёжное чтение текста из системного буфера обмена Android (без логирования секретов). */
    @Command
    fun readClipboard(invoke: Invoke) {
        activity.runOnUiThread {
            try {
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val clip = cm?.primaryClip
                val text = if (clip != null && clip.itemCount > 0) {
                    clip.getItemAt(0).coerceToText(activity)?.toString() ?: ""
                } else {
                    ""
                }
                val raw = JSONObject().put("ok", true).put("data", text).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject()
                    .put("ok", false)
                    .put("error", e.message ?: e.javaClass.simpleName)
                    .toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun copyToClipboard(invoke: Invoke) {
        val args = invoke.parseArgs(ClipboardWriteArgs::class.java)
        activity.runOnUiThread {
            try {
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText("Umiray", args.text))
                invoke.resolve(JSObject().put("raw_json", """{"ok":true,"data":true}"""))
            } catch (e: Exception) {
                val err = JSONObject()
                    .put("ok", false)
                    .put("error", e.message ?: e.javaClass.simpleName)
                    .toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun getSmartSettings(invoke: Invoke) {
        executor.execute {
            try {
                val s = UmiraySmartEngine.loadSettings(activity.applicationContext)
                val raw = JSONObject().put("ok", true).put("data", s.toJson()).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun setSmartSettings(invoke: Invoke) {
        val args = invoke.parseArgs(SmartSettingsArgs::class.java)
        executor.execute {
            try {
                val parsed = SmartSettings.fromJson(JSONObject(args.settings_json))
                val saved = UmiraySmartEngine.saveSettings(activity.applicationContext, parsed)
                UmiraySubUpdateJobService.syncSchedule(activity.applicationContext)
                if (UmirayVpnService.isRunning.get()) {
                    val intent = Intent(activity, UmirayVpnService::class.java)
                        .setAction(UmirayVpnService.ACTION_RELOAD_SMART)
                    activity.startService(intent)
                }
                val raw = JSONObject().put("ok", true).put("data", saved.toJson()).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun smartProbePing(invoke: Invoke) {
        val args = invoke.parseArgs(NodeIdsArgs::class.java)
        executor.execute {
            try {
                val res = UmiraySmartEngine.probeNodesPing(activity.applicationContext, args.node_ids.toList())
                val raw = JSONObject().put("ok", true).put("data", res).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    /** Единый запуск модуля Smart (старт / ручное обновление) через Rust `umiray-core::smart`. */
    @Command
    fun runSmartSelection(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(SmartRunArgs::class.java)
        } catch (_: Exception) {
            SmartRunArgs()
        }
        executor.execute {
            try {
                val gen = UmiraySessionAuth.current()?.generation ?: error("VPN не запущен")
                val alive = { UmirayVpnService.isPublishedSession(gen) }
                check(alive()) { "VPN меняет конфигурацию" }
                val state = UmiraySmartEngine.runSmartSelection(
                    context = activity.applicationContext,
                    trigger = args.trigger.ifBlank { "startup" },
                    isSessionAlive = alive,
                    onSwitched = { id, label ->
                        if (alive()) UmiraySmartEngine.onActiveNodeSwitched?.invoke(id, label)
                    }
                )
                val snapRaw = UmirayNative.invoke("initial_snapshot", "{}")
                val snapObj = JSONObject(snapRaw).optJSONObject("data") ?: JSONObject()
                val payload = JSONObject()
                    .put("state", state)
                    .put("snapshot", snapObj)
                val raw = JSONObject().put("ok", true).put("data", payload).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun getSmartState(invoke: Invoke) {
        executor.execute {
            try {
                if (!UmirayVpnService.isRunning.get()) {
                    val phys = UmirayNetworkHelper.findValidatedPhysicalNetwork(activity.applicationContext)
                    UmiraySmartEngine.syncNetworkState(activity.applicationContext, phys)
                }
                val state = UmiraySmartEngine.getSmartState(activity.applicationContext)
                val raw = JSONObject().put("ok", true).put("data", state).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun setSmartManualMode(invoke: Invoke) {
        val args = invoke.parseArgs(SmartManualModeArgs::class.java)
        executor.execute {
            try {
                val state = UmiraySmartEngine.notifyManualModeChanged(
                    activity.applicationContext,
                    args.manual_mode
                )
                val raw = JSONObject().put("ok", true).put("data", state).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun notifyManualNodeSelected(invoke: Invoke) {
        val args = invoke.parseArgs(SmartManualNodeArgs::class.java)
        executor.execute {
            try {
                val state = UmiraySmartEngine.notifyManualNodeSelected(
                    activity.applicationContext,
                    args.node_id,
                    args.revision
                )
                val raw = JSONObject().put("ok", true).put("data", state).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun switchActiveProxy(invoke: Invoke) {
        val args = invoke.parseArgs(SwitchProxyArgs::class.java)
        executor.execute {
            try {
                val ok = UmiraySmartEngine.withSwitchLock {
                    val gen = UmiraySessionAuth.current()?.generation ?: return@withSwitchLock false
                    val snapData = JSONObject(UmirayNative.invoke("initial_snapshot", "{}"))
                        .getJSONObject("data")
                    val target = snapData.optJSONObject("active_target")
                    val revision = snapData.getLong("revision")
                    check(target?.optString("node_id") == args.node_id) { "Выбран другой сервер" }
                    if (!UmirayVpnService.isPublishedSession(gen) ||
                        !UmiraySmartEngine.switchActiveProxy(activity.applicationContext, args.node_id)
                    ) return@withSwitchLock false
                    if (!UmirayVpnService.isSmartSessionAlive(gen)) return@withSwitchLock false
                    UmirayVpnService.onManualNodeSwitched(args.node_id, args.label)
                    UmiraySmartEngine.measureSmartSelectedNodeAsync(
                        activity.applicationContext,
                        args.node_id,
                        revision,
                        gen,
                    )
                    true
                }
                val raw = JSONObject().put("ok", true).put("data", ok).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun getAppLogs(invoke: Invoke) {
        executor.execute {
            try {
                val data = UmiraySmartEngine.getLogs(activity.applicationContext)
                val raw = JSONObject().put("ok", true).put("data", data).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun clearAppLogs(invoke: Invoke) {
        executor.execute {
            try {
                UmiraySmartEngine.clearLogs(activity.applicationContext)
                invoke.resolve(JSObject().put("raw_json", """{"ok":true,"data":true}"""))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun getDnsState(invoke: Invoke) {
        executor.execute {
            try {
                val state = UmirayDnsEngine.loadState(activity.applicationContext)
                val raw = JSONObject().put("ok", true).put("data", state.toJson()).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }

    @Command
    fun probeDns(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(ProbeDnsArgs::class.java)
        } catch (_: Exception) {
            ProbeDnsArgs()
        }
        executor.execute {
            try {
                val phys = UmirayNetworkHelper.findValidatedPhysicalNetwork(activity.applicationContext)
                val net = phys?.network
                val key = phys?.networkKey ?: ""
                val kind = phys?.networkKind ?: ""
                fun sameNetwork() = key.isNotBlank() &&
                    UmirayNetworkHelper.findValidatedPhysicalNetwork(activity.applicationContext)?.networkKey == key
                val before = UmirayDnsEngine.loadState(activity.applicationContext)
                var state = before
                val wantDirect = args.scope == "all" || args.scope == "direct"
                val wantProxy = args.scope == "proxy" || (args.scope == "all" && args.include_proxy)
                if (wantDirect && (args.force || !UmirayDnsEngine.isDirectFresh(state, key, kind))) {
                    state = UmirayDnsEngine.probeDirectDns(
                        activity.applicationContext,
                        net,
                        key,
                        if (args.force) "manual" else "auto",
                        isStillCurrentNetwork = ::sameNetwork,
                        networkKind = kind,
                    )
                }
                if (wantProxy) {
                    if (!UmirayVpnService.isRunning.get()) {
                        if (args.scope == "proxy") {
                            val err = JSONObject()
                                .put("ok", false)
                                .put("error", "Включите VPN, чтобы подобрать Proxy DNS через туннель")
                                .toString()
                            invoke.resolve(JSObject().put("raw_json", err))
                            return@execute
                        }
                    } else {
                        val activeNodeId = UmirayVpnService.currentActiveNodeId
                        val generation = UmiraySessionAuth.current()?.generation
                        state = UmirayDnsEngine.probeProxyDns(
                            activity.applicationContext,
                            force = args.force,
                            networkKey = key,
                            activeNodeId = activeNodeId,
                            isStillValid = {
                                generation != null && UmirayVpnService.isPublishedSession(generation) &&
                                    UmirayVpnService.currentActiveNodeId == activeNodeId && sameNetwork()
                            },
                        )
                    }
                }
                // Если победитель DNS изменился при работающем VPN:
                // - изменение Proxy DNS применяем мгновенно к релею без reload tun0;
                // - изменение Direct DNS применяем через ACTION_APPLY_DNS.
                val directChanged = UmirayDnsEngine.validDirectWinner(state, key, kind)?.id !=
                    UmirayDnsEngine.validDirectWinner(before, key, kind)?.id
                val proxyChanged = state.proxyBest?.candidate?.id != before.proxyBest?.candidate?.id ||
                    state.proxyAdblockBest?.candidate?.id != before.proxyAdblockBest?.candidate?.id ||
                    state.proxyFallback?.candidate?.id != before.proxyFallback?.candidate?.id ||
                    state.proxyAdblockFallback?.candidate?.id != before.proxyAdblockFallback?.candidate?.id
                if (UmirayVpnService.isRunning.get() && sameNetwork()) {
                    if (proxyChanged) {
                        UmirayVpnService.refreshRelayChainFromCache()
                    }
                    if (directChanged) {
                        val reloadIntent = Intent(activity, UmirayVpnService::class.java)
                            .setAction(UmirayVpnService.ACTION_APPLY_DNS)
                        activity.startService(reloadIntent)
                    }
                }
                val raw = JSONObject().put("ok", true).put("data", state.toJson()).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (e: Exception) {
                val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName).toString()
                invoke.resolve(JSObject().put("raw_json", err))
            }
        }
    }
}
