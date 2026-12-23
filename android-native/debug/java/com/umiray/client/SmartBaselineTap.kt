package com.umiray.client

import android.util.Log
import android.webkit.JavascriptInterface

internal class SmartBaselineTap {
    @JavascriptInterface
    fun mark() {
        Log.d("SmartBaseline", "event=tap ns=${System.nanoTime()}")
    }
}
