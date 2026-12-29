package com.umiray.client

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Process
import android.webkit.WebView
import androidx.activity.result.ActivityResult
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import java.lang.ref.WeakReference
import java.net.URI
import java.net.URLDecoder
import org.json.JSONObject

internal object UmirayImportIntent {
    private const val MAX_SHARED_BYTES = 512 * 1024
    private const val MAX_PENDING = 8
    private const val READ_GRANT = Intent.FLAG_GRANT_READ_URI_PERMISSION

    internal data class Request(
        val text: String? = null,
        val name: String? = null,
        val error: String? = null,
    )

    private val pending = ArrayDeque<Request>()
    private var webView: WeakReference<WebView>? = null

    @Synchronized
    fun attach(view: WebView) {
        webView = WeakReference(view)
        signal()
    }

    @Synchronized
    fun signal() {
        if (pending.isEmpty()) return
        val view = webView?.get() ?: return
        view.post {
            if (view.isAttachedToWindow) {
                view.evaluateJavascript("window.dispatchEvent(new Event('umiray:pending-import'))", null)
            }
        }
    }

    @Synchronized
    internal fun take(): Request? = pending.removeFirstOrNull()

    @Synchronized
    private fun enqueue(request: Request) {
        if (pending.size == MAX_PENDING) return
        pending.addLast(request)
        signal()
    }

    internal fun isImportAction(action: String?): Boolean =
        action == Intent.ACTION_VIEW || action == Intent.ACTION_SEND

    internal fun shouldReceive(action: String?, flags: Int): Boolean =
        flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY == 0 && isImportAction(action)

    fun receive(activity: Activity, intent: Intent) {
        if (!shouldReceive(intent.action, intent.flags)) return
        try {
            when {
                intent.action == Intent.ACTION_VIEW -> parseLink(intent.dataString.orEmpty())?.let(::enqueue)
                intent.action == Intent.ACTION_SEND && intent.type == "text/plain" ->
                    enqueue(sanitize(intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()))
                intent.action == Intent.ACTION_SEND && intent.type?.startsWith("image/") == true -> {
                    val uri = sharedImageUri(intent)
                    if (uri?.scheme != "content" || activity.checkUriPermission(
                            uri, Process.myPid(), Process.myUid(), READ_GRANT,
                        ) != PackageManager.PERMISSION_GRANTED
                    ) {
                        enqueue(Request(error = "import_read_failed"))
                        return
                    }
                    val resolver = activity.contentResolver
                    UmirayQrImageDecoder.submit(onBusy = { enqueue(Request(error = "import_read_failed")) }) {
                        try {
                            enqueue(sanitize(UmirayQrImageDecoder.decodeQr(resolver, uri)))
                        } catch (e: UmirayQrImageDecoder.ReadFailure) {
                            enqueue(Request(error = e.code))
                        }
                    }
                }
            }
        } catch (_: RuntimeException) {
            enqueue(Request(error = "unsupported_format"))
        }
    }

    @Suppress("DEPRECATION")
    private fun sharedImageUri(intent: Intent): Uri? =
        (intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM))
            ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri

    internal fun parseLink(raw: String): Request? {
        if (raw.length > MAX_SHARED_BYTES * 3) return Request(error = "payload_too_large")
        return try {
            val uri = URI(raw)
            if (!"umiray".equals(uri.scheme, ignoreCase = true) ||
                !"import".equals(uri.rawAuthority, ignoreCase = true) || uri.rawFragment != null
            ) return null
            val params = mutableMapOf<String, String>()
            for (part in uri.rawQuery.orEmpty().split('&')) {
                val key = part.substringBefore('=')
                if (key in setOf("url", "payload", "name") &&
                    params.put(key, decode(part.substringAfter('=', ""))) != null
                ) return Request(error = "unsupported_format")
            }
            val path = uri.rawPath.orEmpty().removePrefix("/")
            val payload = params["payload"]
            val url = params["url"]
            if (listOfNotNull(url, payload, path.takeIf { it.isNotEmpty() }).size != 1) {
                return Request(error = "unsupported_format")
            }
            if (url != null && !url.startsWith("https://", true) && !url.startsWith("http://", true)) {
                return Request(error = "unsupported_format")
            }
            sanitize(url ?: payload ?: decode(path), params["name"])
        } catch (_: IllegalArgumentException) {
            Request(error = "unsupported_format")
        } catch (_: java.net.URISyntaxException) {
            Request(error = "unsupported_format")
        }
    }

    private fun decode(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")

    private fun sanitize(raw: String?, name: String? = null): Request {
        if (raw != null && (raw.length > MAX_SHARED_BYTES || raw.toByteArray(Charsets.UTF_8).size > MAX_SHARED_BYTES)) {
            return Request(error = "payload_too_large")
        }
        val text = raw?.trimStart('\uFEFF')?.trim()
        if (text.isNullOrEmpty() || text.any { it == '\uFFFD' || (it.isISOControl() && it !in "\r\n\t") }) {
            return Request(error = "unsupported_format")
        }
        val title = name?.take(256)
            ?.filterNot { it.isISOControl() || Character.getType(it) == Character.FORMAT.toInt() }
            ?.trim()?.trimEnd { Character.isHighSurrogate(it) }?.takeIf { it.isNotEmpty() }
        return Request(text, title)
    }

    fun resolvePending(invoke: Invoke) {
        val request = take()
        val data = request?.let {
            JSONObject().put("text", it.text ?: JSONObject.NULL)
                .put("name", it.name ?: JSONObject.NULL).put("error", it.error ?: JSONObject.NULL)
        }
        resolve(invoke, data ?: JSONObject.NULL)
    }

    fun launchPicker(invoke: Invoke, launch: () -> Unit) {
        try {
            launch()
        } catch (_: RuntimeException) {
            resolvePickerError(invoke, "import_read_failed")
        }
    }

    fun resolvePicker(activity: Activity, invoke: Invoke, result: ActivityResult, image: Boolean) {
        if (result.resultCode != Activity.RESULT_OK) {
            resolve(invoke, JSONObject().put("cancelled", true).put("text", JSONObject.NULL))
            return
        }
        val uri = result.data?.data
        if (uri?.scheme != "content") {
            resolvePickerError(invoke, "import_read_failed")
            return
        }
        val resolver = activity.contentResolver
        UmirayQrImageDecoder.submit(onBusy = { resolvePickerError(invoke, "import_read_failed") }) {
            try {
                val text = if (image) UmirayQrImageDecoder.decodeQr(resolver, uri)
                    else UmirayQrImageDecoder.readText(resolver, uri)
                resolve(invoke, JSONObject().put("cancelled", false).put("text", text))
            } catch (e: UmirayQrImageDecoder.ReadFailure) {
                resolvePickerError(invoke, e.code)
            }
        }
    }

    private fun resolvePickerError(invoke: Invoke, code: String) {
        resolve(invoke, JSONObject().put("cancelled", false).put("error", code))
    }

    private fun resolve(invoke: Invoke, data: Any) {
        invoke.resolve(JSObject().put("raw_json", JSONObject().put("ok", true).put("data", data).toString()))
    }
}
