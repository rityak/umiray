package com.umiray.client

import android.app.Activity
import android.app.AppOpsManager
import android.app.NotificationManager
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.TrafficStats
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Process
import android.os.PowerManager
import android.provider.Settings
import android.util.Base64
import androidx.activity.result.ActivityResult
import androidx.appcompat.app.AppCompatActivity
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
import java.lang.ref.WeakReference
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal fun filterSmartPoolCache(data: JSONObject, allowedNodes: (List<String>) -> List<String>) {
    val rows = data.getJSONArray("nodes").objects()
    val active = data.optString("active_node_id")
    val manualPings = data.optJSONObject("manual_pings") ?: JSONObject()
    val ids = rows.map { it.getString("node_id") } + active + manualPings.keys().asSequence().toList()
    val allowed = allowedNodes(ids.filter(String::isNotBlank).distinct()).toSet()
    data.put("nodes", JSONArray(rows.filter { it.getString("node_id") in allowed }))
    if (active !in allowed) data.put("active_node_id", "")
    val pingKeys = manualPings.keys()
    while (pingKeys.hasNext()) {
        if (pingKeys.next() !in allowed) pingKeys.remove()
    }
    data.put("manual_pings", manualPings)
}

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
class CompareServiceArgs {
    var service: String = ""
    var active: String = ""
    var reserve: String = ""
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
class ClipboardReadArgs {
    var automatic: Boolean = false
}

@InvokeArg
class SystemSettingsArgs {
    var section: String = ""
}

@InvokeArg
class ProbeDnsArgs {
    var force: Boolean = true
    var include_proxy: Boolean = true
    var scope: String = "all" // "all" | "direct" | "proxy"
}

@InvokeArg
class CheckRulesetsOtaArgs {
    var force: Boolean = true
}

private class AndroidRulesetsOta(private val context: Context) {
    private val preferences = context.getSharedPreferences("rulesets_ota", Context.MODE_PRIVATE)
    private val updater = RulesetOtaUpdater(
        File(context.filesDir, "rulesets"),
        object : RulesetOtaHistory {
            override fun read(): RulesetOtaAttempt? {
                val lastStatus = preferences.getString("last_status", null) ?: return null
                return RulesetOtaAttempt(preferences.getLong("last_check_at_ms", 0), lastStatus)
            }

            override fun write(attempt: RulesetOtaAttempt) {
                if (!preferences.edit().putLong("last_check_at_ms", attempt.atMs)
                        .putString("last_status", attempt.status).commit()
                ) {
                    throw IllegalStateException("Could not save ruleset OTA history")
                }
            }
        },
    )
    private val scheduler = Executors.newSingleThreadScheduledExecutor { task ->
        Thread(task, "umiray-rulesets-ota").apply { isDaemon = true }
    }

    init {
        scheduler.scheduleWithFixedDelay(::checkAutomatically, 15, 15, TimeUnit.MINUTES)
    }

    fun queueAutomaticCheck() {
        scheduler.execute(::checkAutomatically)
    }

    private fun checkAutomatically() {
        runCatching { check(force = false) }
    }

    fun check(force: Boolean): RulesetOtaUpdater.Result {
        val creds = UmiraySessionAuth.current() ?: return RulesetOtaUpdater.Result("vpn_required")
        val physical = if (force) null else UmirayVpnService.currentPhysicalNetwork(context)
        val isWifiUnmetered = physical?.networkKind == "wifi" && !physical.isMetered
        val verifyIn = RulesetVerifyIn(creds.verifyPort, creds.proxyUser, creds.proxyPass, creds.revoked) {
            UmiraySessionAuth.isCurrent(creds) && UmirayVpnService.isPublishedSession(creds.generation)
        }
        return updater.check(force, isWifiUnmetered, verifyIn) {
            isStillUnmeteredWifi(creds.generation, physical?.networkKey)
        }
    }

    private fun isStillUnmeteredWifi(generation: Long, networkKey: String?): Boolean {
        val current = UmirayVpnService.currentPhysicalNetwork(context) ?: return false
        return current.networkKey == networkKey && current.networkKind == "wifi" && !current.isMetered &&
            UmirayVpnService.isTunnelProbeNetworkCurrent(generation, current)
    }

    fun statusJson(): JSONObject {
        val status = updater.status()
        return JSONObject()
            .put("serial", status.serial ?: JSONObject.NULL)
            .put("last_check_at_ms", status.lastCheckAtMs ?: JSONObject.NULL)
            .put("last_status", status.lastStatus ?: JSONObject.NULL)
            .put("has_trusted_keys", status.hasTrustedKeys)
            .put("in_progress", status.inProgress)
    }

    companion object {
        private var instance: AndroidRulesetsOta? = null

        @Synchronized
        fun get(context: Context): AndroidRulesetsOta = instance
            ?: AndroidRulesetsOta(context.applicationContext).also { instance = it }
    }
}

private fun createTileStateDispatcher(
    weakWebView: WeakReference<android.webkit.WebView>,
): (VpnTileState) -> Unit = { state ->
    val wv = weakWebView.get()
    if (wv != null) {
        val detail = state.name.lowercase()
        wv.post {
            try {
                wv.evaluateJavascript(
                    "window.dispatchEvent(new CustomEvent('umiray:vpn-state', { detail: '$detail' }))",
                    null,
                )
            } catch (_: Throwable) {
            }
        }
    }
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
    private val vpnPermissionAttempts = Collections.synchronizedMap(WeakHashMap<Invoke, Long>())
    private var webViewRef: WeakReference<android.webkit.WebView>? = null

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
                } else if (args.op == "set_node_lte_override") {
                    UmiraySmartEngine.withSwitchLock {
                        val response = UmirayNative.invoke(args.op, args.args_json)
                        val decoded = JSONObject(response)
                        if (decoded.optBoolean("ok")) {
                            UmiraySmartEngine.handleSyncCommands(activity.applicationContext,
                                decoded.optJSONObject("data")?.optJSONArray("commands"))
                            UmirayVpnService.reloadSmartPolicy()
                        }
                        response
                    }
                } else {
                    UmirayNative.invoke(args.op, args.args_json).also { response ->
                        handleSubscriptionUpdateResult(args.op, response, UmirayVpnService::reloadSmartPolicy)
                    }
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
        val weakWebView = WeakReference(webView)
        webViewRef = weakWebView
        val dispatchTileState = createTileStateDispatcher(weakWebView)
        val ota = AndroidRulesetsOta.get(activity)
        UmirayVpnService.onTileStateChanged = { state ->
            dispatchTileState(state)
            if (state == VpnTileState.CONNECTED) ota.queueAutomaticCheck()
        }
        ota.queueAutomaticCheck()
        if (BuildConfig.DEBUG) {
            webView.addJavascriptInterface(SmartBaselineTap(), "UmirayBaselineTap")
        }
    }

    override fun onResume(activity: AppCompatActivity) {
        AndroidRulesetsOta.get(activity).queueAutomaticCheck()
        webViewRef?.get()?.evaluateJavascript(
            "window.dispatchEvent(new Event('umiray:android-resume'))",
            null,
        )
    }

    @Command
    fun connectVpn(invoke: Invoke) {
        val attemptId = UmirayVpnService.beginConnectAttempt()
        try {
            val prepareIntent = VpnService.prepare(activity)
            if (!UmirayVpnService.isConnectAttemptCurrent(attemptId)) {
                resolveConnectError(invoke, "Подключение VPN отменено")
            } else if (prepareIntent != null) {
                vpnPermissionAttempts[invoke] = attemptId
                startActivityForResult(invoke, prepareIntent, "onVpnPermissionResult")
            } else {
                startServiceAndResolve(invoke, attemptId)
            }
        } catch (e: Exception) {
            vpnPermissionAttempts.remove(invoke)
            resolveConnectError(invoke, e.message ?: e.javaClass.simpleName)
        }
    }

    @ActivityCallback
    private fun onVpnPermissionResult(invoke: Invoke, result: ActivityResult) {
        val attemptId = vpnPermissionAttempts.remove(invoke)
        when {
            attemptId == null || !UmirayVpnService.isConnectAttemptCurrent(attemptId) ->
                resolveConnectError(invoke, "Подключение VPN отменено")
            result.resultCode == Activity.RESULT_OK ->
                startServiceAndResolve(invoke, attemptId)
            else ->
                resolveConnectError(invoke, "Разрешение на создание VPN-туннеля отклонено пользователем")
        }
    }

    private fun resolveConnectError(invoke: Invoke, message: String) {
        val err = JSONObject().put("ok", false).put("error", message).toString()
        invoke.resolve(JSObject().put("raw_json", err))
    }

    private fun startServiceAndResolve(invoke: Invoke, attemptId: Long) {
        executor.execute {
            try {
                check(UmirayVpnService.isConnectAttemptCurrent(attemptId)) { "Подключение VPN отменено" }
                UmirayNative.ensureInitialized(activity.applicationContext)
                check(UmirayVpnService.isConnectAttemptCurrent(attemptId)) { "Подключение VPN отменено" }
                val intent = Intent(activity, UmirayVpnService::class.java)
                    .setAction(UmirayVpnService.ACTION_START)
                UmirayVpnService.requestAndAwait(intent, 300_000L, attemptId) { activity.startForegroundService(it) }
                val snap = UmirayNative.invoke("initial_snapshot", "{}")
                invoke.resolve(JSObject().put("raw_json", snap))
            } catch (e: Exception) {
                resolveConnectError(invoke, e.message ?: e.javaClass.simpleName)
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
    fun cancelConnectVpn(invoke: Invoke) {
        try {
            val intent = Intent(activity, UmirayVpnService::class.java)
                .setAction(UmirayVpnService.ACTION_STOP)
            UmirayVpnService.cancelPendingConnections { activity.startService(intent) }
            resolveSystemSettings(invoke, true)
        } catch (e: Exception) {
            val err = JSONObject().put("ok", false).put("error", e.message ?: e.javaClass.simpleName)
            invoke.resolve(JSObject().put("raw_json", err.toString()))
        }
    }

    @Command
    fun getAndroidSystemSettings(invoke: Invoke) {
        val notifications = runCatching {
            activity.getSystemService(NotificationManager::class.java)?.areNotificationsEnabled()
        }.getOrNull()
        val batteryExempt = runCatching {
            activity.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(activity.packageName)
        }.getOrNull()
        val alwaysOn = runCatching {
            UmirayVpnService.systemAlwaysOn() ?: Settings.Secure
                .getString(activity.contentResolver, "always_on_vpn_app")
                ?.let { it == activity.packageName }
        }.getOrNull()

        resolveSystemSettings(invoke, JSONObject()
            .put("notifications", notifications ?: JSONObject.NULL)
            .put("battery", batteryExempt ?: JSONObject.NULL)
            .put("vpn", alwaysOn ?: JSONObject.NULL)
            .put("vpn_lockdown", UmirayVpnService.systemLockdown() ?: JSONObject.NULL)
            .put("autostart", xiaomiAutostartState() ?: JSONObject.NULL))
    }

    @Command
    fun openVpnSettings(invoke: Invoke) {
        openSystemSettingsScreen(
            invoke,
            Intent(Settings.ACTION_VPN_SETTINGS),
            Intent("android.net.vpn.SETTINGS"),
        )
    }

    @Command
    fun openAndroidSystemSettings(invoke: Invoke) {
        val targets = when (invoke.parseArgs(SystemSettingsArgs::class.java).section) {
            "notifications" -> listOf(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, activity.packageName))
            "battery" -> listOf(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            "autostart" -> xiaomiAutostartIntents()
            else -> {
                invoke.reject("Unknown Android settings section")
                return
            }
        }
        openSystemSettingsScreen(invoke, *targets.toTypedArray())
    }

    // Пути MIUI / HyperOS и AppOps соответствуют Guard.java в QD.
    private val isXiaomi by lazy {
        listOf(Build.MANUFACTURER, Build.BRAND).any { maker ->
            maker.contains("xiaomi", ignoreCase = true) || maker.contains("redmi", ignoreCase = true)
        } || listOf("ro.miui.ui.version.name", "ro.mi.os.version.name").any { property ->
            runCatching {
                ProcessBuilder("/system/bin/getprop", property).start().inputStream
                    .bufferedReader().use { !it.readLine().isNullOrBlank() }
            }.getOrDefault(false)
        }
    }

    private fun xiaomiAutostartState(): Boolean? {
        if (!isXiaomi) return null
        return runCatching {
            val ops = activity.getSystemService(AppOpsManager::class.java) ?: return null
            val check = AppOpsManager::class.java.getMethod(
                "checkOpNoThrow", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType, String::class.java,
            )
            (check.invoke(ops, 10008, Process.myUid(), activity.packageName) as? Int)
                ?.let { it == AppOpsManager.MODE_ALLOWED }
        }.getOrNull()
    }

    private fun xiaomiAutostartIntents(): List<Intent> {
        if (!isXiaomi) return emptyList()
        return listOf(
            Intent().setComponent(ComponentName(
                "com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity",
            )),
            Intent().setComponent(ComponentName(
                "com.miui.powerkeeper", "com.miui.powerkeeper.ui.HiddenAppsConfigActivity",
            ))
                .putExtra("package_name", activity.packageName)
                .putExtra("package_label", activity.applicationInfo.loadLabel(activity.packageManager).toString()),
        )
    }

    private fun openSystemSettingsScreen(invoke: Invoke, vararg targets: Intent) {
        val details = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", activity.packageName, null),
        )
        activity.runOnUiThread {
            val result = when {
                targets.any(::launchSettingsScreen) -> "opened"
                launchSettingsScreen(details) -> "app_details"
                else -> "unavailable"
            }
            resolveSystemSettings(invoke, result)
        }
    }

    private fun launchSettingsScreen(target: Intent): Boolean {
        return try {
            activity.startActivity(target.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    private fun resolveSystemSettings(invoke: Invoke, data: Any) {
        val envelope = JSONObject().put("ok", true).put("data", data)
        invoke.resolve(JSObject().put("raw_json", envelope.toString()))
    }

    /** Мгновенное чтение системного счётчика трафика UID и живого оверлея сессии (0 записи на диск). */
    @Command
    fun getTrafficStats(invoke: Invoke) {
        try {
            val uid = Process.myUid()
            val rx = TrafficStats.getUidRxBytes(uid).coerceAtLeast(0L)
            val tx = TrafficStats.getUidTxBytes(uid).coerceAtLeast(0L)
            val running = UmirayVpnService.isRunning.get()
            val serviceState = UmirayVpnService.reportedState().name.lowercase()
            val overlay = UmiraySessionStore.getLiveTrafficOverlay(activity.applicationContext, running, rx, tx)
            val connectedSince = UmirayVpnService.connectedSinceMs.takeIf { it > 0L }
                ?: overlay.optLong("session_started_at_ms", 0L)
            val data = JSONObject()
                .put("rx_bytes", rx)
                .put("tx_bytes", tx)
                .put("connected_since_ms", connectedSince)
                .put("is_running", running)
                .put("service_state", serviceState)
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
                val context = activity.applicationContext
                val data = UmiraySessionStore.loadSmartPoolCache(context)
                filterSmartPoolCache(data) { ids -> UmiraySmartEngine.filterLteNodes(context, ids) }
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
        val args = try {
            invoke.parseArgs(ClipboardReadArgs::class.java)
        } catch (_: Exception) {
            invoke.resolve(JSObject().put("raw_json", """{"ok":false,"error":"clipboard_unavailable"}"""))
            return
        }
        activity.runOnUiThread {
            try {
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                // Automatic reads inspect metadata first. This avoids getPrimaryClip() and
                // Android's access toast when the clipboard is empty or non-text.
                val description = cm?.primaryClipDescription
                if (args.automatic && (cm?.hasPrimaryClip() != true ||
                        description?.hasMimeType(ClipDescription.MIMETYPE_TEXT_PLAIN) != true)) {
                    invoke.resolve(JSObject().put("raw_json", """{"ok":true,"data":""}"""))
                    return@runOnUiThread
                }
                val clip = cm?.primaryClip
                val item = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)
                val text = if (!args.automatic) {
                    item?.coerceToText(activity)?.toString() ?: ""
                } else {
                    val itemText = item?.text
                    // Bound the CharSequence before making a String copy, then bound UTF-8 bytes.
                    if (itemText == null || itemText.length > 512 * 1024) "" else {
                        itemText.toString().takeIf { it.toByteArray(Charsets.UTF_8).size <= 512 * 1024 } ?: ""
                    }
                }
                val raw = JSONObject().put("ok", true).put("data", text).toString()
                invoke.resolve(JSObject().put("raw_json", raw))
            } catch (_: Exception) {
                val err = JSONObject()
                    .put("ok", false)
                    .put("error", "clipboard_unavailable")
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
                val s = UmiraySmartEngine.loadSettingsStrict(activity.applicationContext)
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
                val saved = UmiraySmartEngine.withSwitchLock {
                    UmiraySmartEngine.saveSettings(activity.applicationContext, parsed)
                }
                UmiraySubUpdateJobService.syncSchedule(activity.applicationContext)
                UmirayVpnService.reloadSmartPolicy()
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
    fun compareSmartService(invoke: Invoke) {
        val args = invoke.parseArgs(CompareServiceArgs::class.java)
        executor.execute {
            val result = try {
                val data = UmiraySmartEngine.compareService(activity.applicationContext, args.service, args.active, args.reserve)
                JSONObject().put("ok", true).put("data", data)
            } catch (_: UmiraySmartEngine.ComparisonDenied) {
                JSONObject().put("ok", false).put("error", "comparison_denied")
            } catch (_: Exception) {
                JSONObject().put("ok", false).put("error", "Сравнение прервано. Проверьте подключение и повторите.")
            }
            invoke.resolve(JSObject().put("raw_json", result.toString()))
        }
    }

    @Command
    fun getSmartState(invoke: Invoke) {
        executor.execute {
            try {
                if (!UmirayVpnService.isRunning.get()) {
                    val phys = UmirayVpnService.currentPhysicalNetwork(activity.applicationContext)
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
                if (!args.manual_mode) UmirayVpnService.reloadSmartPolicy()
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
        val generation = UmiraySessionAuth.current()?.generation
        executor.execute {
            try {
                val context = activity.applicationContext
                fun snapshot() = JSONObject(UmirayNative.invoke("initial_snapshot", "{}")).getJSONObject("data")
                fun restoreTarget(previousNodeId: String, expectedRevision: Long?) {
                    val snap = snapshot()
                    val currentRev = snap.getLong("revision")
                    if (expectedRevision != null && currentRev != expectedRevision) return
                    if (snap.optJSONObject("active_target")?.optString("node_id") != args.node_id) return
                    UmirayNative.invoke(
                        "select_target",
                        JSONObject()
                            .put("expected_revision", currentRev)
                            .put("target", JSONObject().put("kind", "node").put("node_id", previousNodeId))
                            .toString(),
                    )
                }
                var revision: Long? = null
                val initialStatus = if (generation == null) {
                    UmiraySmartEngine.ManualSwitchStatus.STALE_SESSION
                } else {
                    UmiraySmartEngine.switchActiveProxy(
                        context = context,
                        nodeId = args.node_id,
                        generation = generation,
                        selectionIsCurrent = {
                            val snap = snapshot()
                            val currentRevision = snap.getLong("revision")
                            val expectedRevision = revision ?: currentRevision.also { revision = it }
                            currentRevision == expectedRevision &&
                                snap.optJSONObject("active_target")?.optString("node_id") == args.node_id
                        },
                        onVerified = {
                            UmirayVpnService.onManualNodeSwitched(generation, args.node_id, args.label)
                            UmiraySmartEngine.measureSmartSelectedNodeAsync(context, args.node_id, checkNotNull(revision), generation)
                        },
                        onRolledBack = { previousNodeId ->
                            // При reload_required мы сохраним целевой узел в SQLite ниже, если нужно перезагрузить.
                            restoreTarget(previousNodeId, revision)
                        },
                    )
                }
                val finalStatus = if (initialStatus == UmiraySmartEngine.ManualSwitchStatus.RELOAD_REQUIRED && generation != null) {
                    // Условная перезагрузка туннеля строго для исходного поколения под проверкой STOP.
                    if (!UmirayVpnService.isPublishedSession(generation) ||
                        UmirayVpnService.isPublishedSessionStopping(generation)
                    ) {
                        UmiraySmartEngine.ManualSwitchStatus.STALE_SESSION
                    } else {
                        val reloadAttempt = UmirayVpnService.beginConnectAttempt()
                        val intent = Intent(activity, UmirayVpnService::class.java)
                            .setAction(UmirayVpnService.ACTION_START)
                            .putExtra(UmirayVpnService.EXTRA_EXPECTED_GENERATION, generation)
                        try {
                            UmirayVpnService.requestAndAwait(intent, 300_000L, reloadAttempt) {
                                activity.startForegroundService(it)
                            }
                            if (UmirayVpnService.isRunning.get() && UmirayVpnService.currentActiveNodeId == args.node_id) {
                                UmiraySmartEngine.ManualSwitchStatus.SWITCHED
                            } else {
                                UmiraySmartEngine.ManualSwitchStatus.CANCELLED
                            }
                        } catch (_: Exception) {
                            UmiraySmartEngine.ManualSwitchStatus.CANCELLED
                        }
                    }
                } else {
                    initialStatus
                }
                resolveSystemSettings(invoke, JSONObject().put("status", finalStatus.wireName))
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
    fun getRulesetsOtaStatus(invoke: Invoke) {
        resolveRulesetsOta(invoke) { it.statusJson() }
    }

    @Command
    fun checkRulesetsOta(invoke: Invoke) {
        val force = invoke.parseArgs(CheckRulesetsOtaArgs::class.java).force
        resolveRulesetsOta(invoke) { ota ->
            val result = ota.check(force)
            ota.statusJson().put("status", result.status).put("error", result.error ?: JSONObject.NULL)
        }
    }

    private fun resolveRulesetsOta(invoke: Invoke, action: (AndroidRulesetsOta) -> JSONObject) {
        val ota = AndroidRulesetsOta.get(activity)
        executor.execute {
            val result = try {
                JSONObject().put("ok", true).put("data", action(ota))
            } catch (_: Exception) {
                JSONObject().put("ok", false).put("error", "rulesets_ota_failed")
            }
            invoke.resolve(JSObject().put("raw_json", result.toString()))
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
                val directGeneration = UmiraySessionAuth.current()?.generation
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
                        isStillCurrentNetwork = {
                            sameNetwork() && (directGeneration == null ||
                                UmirayVpnService.isPublishedSession(directGeneration))
                        },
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
                // Proxy DNS обновляется в релей. Служба отдельно сверяет Direct DNS с туннелем.
                val proxyChanged = state.proxyBest?.candidate?.id != before.proxyBest?.candidate?.id ||
                    state.proxyAdblockBest?.candidate?.id != before.proxyAdblockBest?.candidate?.id ||
                    state.proxyFallback?.candidate?.id != before.proxyFallback?.candidate?.id ||
                    state.proxyAdblockFallback?.candidate?.id != before.proxyAdblockFallback?.candidate?.id
                if (UmirayVpnService.isRunning.get() && sameNetwork()) {
                    if (proxyChanged) {
                        UmirayVpnService.refreshRelayChainFromCache()
                    }
                    if (wantDirect && directGeneration != null) {
                        UmirayVpnService.applyDirectDnsFromCache(directGeneration, key)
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

    @Command
    fun takePendingImport(invoke: Invoke) = UmirayImportIntent.resolvePending(invoke)

    @Command
    fun pickQrImage(invoke: Invoke) = UmirayImportIntent.launchPicker(invoke) {
        startActivityForResult(invoke, UmirayQrImageDecoder.imagePicker(), "onQrImagePicked")
    }

    @ActivityCallback
    private fun onQrImagePicked(invoke: Invoke, result: ActivityResult) =
        UmirayImportIntent.resolvePicker(activity, invoke, result, image = true)

    @Command
    fun pickImportFile(invoke: Invoke) = UmirayImportIntent.launchPicker(invoke) {
        startActivityForResult(invoke, UmirayQrImageDecoder.filePicker(), "onImportFilePicked")
    }

    @ActivityCallback
    private fun onImportFilePicked(invoke: Invoke, result: ActivityResult) =
        UmirayImportIntent.resolvePicker(activity, invoke, result, image = false)
}
