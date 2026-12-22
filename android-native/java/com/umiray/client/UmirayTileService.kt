package com.umiray.client

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Плитка быстрых настроек Android (Quick Settings Tile).
 * Переключает [UmirayVpnService] напрямую БЕЗ запуска WebView / Tauri Activity.
 */
class UmirayTileService : TileService() {

    companion object {
        fun requestSync(context: Context) {
            try {
                requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, UmirayTileService::class.java)
                )
            } catch (_: Exception) {
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        if (UmirayVpnService.isRunning.get()) {
            val stopIntent = Intent(this, UmirayVpnService::class.java)
                .setAction(UmirayVpnService.ACTION_STOP)
            startService(stopIntent)
            updateTile(false)
            return
        }

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            // Пользователь ещё не выдал разрешение VPN — открываем приложение.
            val launchIntent = Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    0,
                    launchIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launchIntent)
            }
            return
        }

        val startIntent = Intent(this, UmirayVpnService::class.java)
            .setAction(UmirayVpnService.ACTION_START)
        startForegroundService(startIntent)
        updateTile(true)
    }

    private fun syncTileState() {
        updateTile(UmirayVpnService.isRunning.get())
    }

    private fun updateTile(active: Boolean) {
        val tile = qsTile ?: return
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "Umiray VPN"
        tile.subtitle = if (active) "Подключено" else "Отключено"
        tile.updateTile()
    }
}
