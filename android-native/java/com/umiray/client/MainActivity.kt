package com.umiray.client

import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.graphics.Color
import android.os.Bundle
import android.view.Surface
import android.webkit.WebView
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  private var lockedOrientation: Int = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge(
      statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
      navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
    )
    super.onCreate(savedInstanceState)
    val saved = savedInstanceState?.getInt(
      KEY_LOCKED_ORIENTATION,
      ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED,
    ) ?: ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
    lockedOrientation = if (saved != ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED) {
      saved
    } else {
      resolveLockedOrientation(
        displayRotation = display?.rotation ?: Surface.ROTATION_0,
        configOrientation = resources.configuration.orientation,
      )
    }
    requestedOrientation = lockedOrientation
    consumeImportIntent(intent, allowImport = savedInstanceState == null)
  }

  override fun onNewIntent(intent: Intent) {
    setIntent(intent)
    super.onNewIntent(intent)
    consumeImportIntent(intent)
  }

  private fun consumeImportIntent(intent: Intent, allowImport: Boolean = true) {
    if (!UmirayImportIntent.isImportAction(intent.action)) return
    try {
      if (allowImport) UmirayImportIntent.receive(this, intent)
    } finally {
      setIntent(Intent(Intent.ACTION_MAIN))
    }
  }

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    UmirayImportIntent.attach(webView)
  }

  override fun onResume() {
    super.onResume()
    UmirayImportIntent.signal()
  }

  override fun onStart() {
    super.onStart()
    SmartDevDiagnostics.recordUiVisibility(applicationContext, true)
  }

  override fun onStop() {
    SmartDevDiagnostics.recordUiVisibility(applicationContext, false)
    super.onStop()
  }

  override fun onSaveInstanceState(outState: Bundle) {
    super.onSaveInstanceState(outState)
    if (lockedOrientation != ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED) {
      outState.putInt(KEY_LOCKED_ORIENTATION, lockedOrientation)
    }
  }

  companion object {
    const val KEY_LOCKED_ORIENTATION = "umiray_locked_orientation"

    fun resolveLockedOrientation(displayRotation: Int, configOrientation: Int): Int {
      return when (configOrientation) {
        Configuration.ORIENTATION_LANDSCAPE -> when (displayRotation) {
          Surface.ROTATION_0, Surface.ROTATION_90 -> ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
          Surface.ROTATION_180, Surface.ROTATION_270 -> ActivityInfo.SCREEN_ORIENTATION_REVERSE_LANDSCAPE
          else -> ActivityInfo.SCREEN_ORIENTATION_LOCKED
        }
        Configuration.ORIENTATION_PORTRAIT -> when (displayRotation) {
          Surface.ROTATION_0, Surface.ROTATION_270 -> ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
          Surface.ROTATION_180, Surface.ROTATION_90 -> ActivityInfo.SCREEN_ORIENTATION_REVERSE_PORTRAIT
          else -> ActivityInfo.SCREEN_ORIENTATION_LOCKED
        }
        else -> ActivityInfo.SCREEN_ORIENTATION_LOCKED
      }
    }
  }
}
