package com.umiray.client

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log

import org.json.JSONObject
import java.util.concurrent.Executors

internal enum class VpnTileState(val text: String) {
    DISCONNECTED("Отключено"),
    CONNECTING("Подключение..."),
    CONNECTED("Подключено"),
    RECOVERING("Восстановление..."),
}

/** Плитка быстрых настроек Android. */
class UmirayTileService : TileService() {

    private var checkingProfile = false
    private var destroyed = false

    companion object {
        @Volatile private var listeningTile: UmirayTileService? = null

        private val profileExecutor = Executors.newSingleThreadExecutor { task ->
            Thread(task, "umiray-tile-profile").apply { isDaemon = true }
        }

        fun requestSync(context: Context) {
            val service = listeningTile
            if (service != null) {
                context.mainExecutor.execute {
                    if (listeningTile === service) service.syncTileState()
                }
                return
            }
            runCatching {
                requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, UmirayTileService::class.java),
                )
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        listeningTile = this
        syncTileState()
    }

    override fun onStopListening() {
        if (listeningTile === this) listeningTile = null
        super.onStopListening()
    }

    override fun onDestroy() {
        destroyed = true
        if (listeningTile === this) listeningTile = null
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        if (UmirayVpnService.tileState() != VpnTileState.DISCONNECTED) {
            val stop = Intent(this, UmirayVpnService::class.java).setAction(UmirayVpnService.ACTION_STOP)
            UmirayVpnService.cancelPendingConnections { startService(stop) }
            return
        }
        if (checkingProfile) return
        if (VpnService.prepare(this) != null) {
            openApp()
            return
        }

        checkingProfile = true
        val context = applicationContext
        profileExecutor.execute {
            val configured = runCatching {
                UmirayNative.ensureInitialized(context)
                val profile = JSONObject(UmirayNative.invoke("initial_snapshot", "{}")).getJSONObject("data")
                profile.optInt("nodes_count") > 0 || profile.optInt("sources_count") > 0
            }.getOrDefault(false)
            mainExecutor.execute update@{
                checkingProfile = false
                if (destroyed || UmirayVpnService.tileState() != VpnTileState.DISCONNECTED) return@update
                if (!configured || VpnService.prepare(this) != null) {
                    openApp()
                } else {
                    val intent = Intent(this, UmirayVpnService::class.java)
                        .setAction(UmirayVpnService.ACTION_START)
                    try {
                        startForegroundService(intent)
                    } catch (e: RuntimeException) {
                        Log.w("UmirayTileService", "Android отклонил запуск VPN: ${e.javaClass.simpleName}")
                        syncTileState(VpnTileState.DISCONNECTED)
                        openApp()
                    }
                }
            }
        }
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pending = PendingIntent.getActivity(
                this, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun syncTileState(state: VpnTileState = UmirayVpnService.tileState()) {
        val tile = qsTile ?: return
        tile.state = if (state == VpnTileState.CONNECTED) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "Umiray VPN"
        tile.subtitle = state.text
        tile.updateTile()
    }
}
