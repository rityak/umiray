package com.umiray.client

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.util.Log
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal fun handleSubscriptionUpdateResult(
    operation: String,
    raw: String,
    reloadSmartPolicy: () -> Unit,
): JSONObject? {
    when (operation) {
        "fetch_subscription_url", "refresh_subscription", "replace_source_url", "refresh_all_subscriptions" -> Unit
        else -> return null
    }
    val result = JSONObject(raw)
    if (result.optBoolean("ok")) {
        val batch = result.optJSONObject("data")
        // Ответ 304 тоже может обновить имя подписки.
        if (operation != "refresh_all_subscriptions" ||
            (batch != null && (batch.optInt("refreshed") > 0 || batch.optInt("not_modified") > 0))
        ) reloadSmartPolicy()
    }
    return result
}

/**
 * Системная фоновая задача `JobScheduler` для автообновления подписок БЕЗ WebView (T-025).
 * Учитывает наличие сети (`NETWORK_TYPE_ANY`) и заряд батареи (`setRequiresBatteryNotLow(true)`).
 */
class UmiraySubUpdateJobService : JobService() {

    companion object {
        private const val TAG = "UmiraySubUpdateJob"
        private const val JOB_ID = 4207
        private val cancellationExecutor = Executors.newSingleThreadScheduledExecutor { task ->
            Thread(task, "umiray-sub-update-cancel").apply { isDaemon = true }
        }

        fun syncSchedule(context: Context) {
            val appCtx = context.applicationContext
            val scheduler = appCtx.getSystemService(JobScheduler::class.java) ?: return
            val settings = UmiraySmartEngine.loadSettings(appCtx)
            if (!settings.subAutoUpdateEnabled) {
                scheduler.cancel(JOB_ID)
                return
            }
            val periodMs = (settings.subAutoUpdateHours.coerceIn(1, 168).toLong() * 3600_000L)
                .coerceAtLeast(15L * 60L * 1000L)
            val existing = scheduler.getPendingJob(JOB_ID)
            if (existing != null && existing.intervalMillis == periodMs) {
                return
            }
            val job = JobInfo.Builder(
                JOB_ID,
                ComponentName(appCtx, UmiraySubUpdateJobService::class.java)
            )
                .setPeriodic(periodMs)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setRequiresBatteryNotLow(true)
                .build()
            val res = scheduler.schedule(job)
            Log.i(TAG, "scheduled periodic subscription update every ${settings.subAutoUpdateHours}h (res=$res)")
        }
    }

    private class Update(val params: JobParameters) {
        val token = UUID.randomUUID().toString()
        val cancelled = AtomicBoolean(false)
        @Volatile var invokingRefresh = false
        var future: Future<*>? = null

        fun cancel() {
            if (!cancelled.compareAndSet(false, true)) return
            future?.cancel(true)
            cancellationExecutor.execute(::requestNativeCancellation)
        }

        private fun requestNativeCancellation() {
            runCatching {
                val response = JSONObject(
                    UmirayNative.invoke("cancel_refresh_all", JSONObject().put("token", token).toString())
                )
                if (invokingRefresh && response.optJSONObject("data")?.optBoolean("cancelled") == false) {
                    // onStopJob мог опередить регистрацию токена на входе в Rust.
                    cancellationExecutor.schedule({ requestNativeCancellation() }, 10L, TimeUnit.MILLISECONDS)
                }
            }.onFailure {
                Log.w(TAG, "Не удалось отменить обновление подписок: ${it.javaClass.simpleName}")
            }
        }
    }

    private val exec = Executors.newSingleThreadExecutor()
    private var active: Update? = null // Только главный поток.

    override fun onStartJob(params: JobParameters): Boolean {
        active?.cancel()
        val update = Update(params)
        active = update
        update.future = exec.submit {
            var retry = false
            try {
                refreshSubscriptions(update)
            } catch (e: Exception) {
                if (!update.cancelled.get()) {
                    Log.w(TAG, "background subscription update failed: ${e.javaClass.simpleName}")
                    retry = true
                }
            } finally {
                mainExecutor.execute {
                    if (active === update && !update.cancelled.get()) {
                        active = null
                        jobFinished(params, retry)
                    }
                }
            }
        }
        return true
    }

    private fun refreshSubscriptions(update: Update) {
        val cancelled = update.cancelled
        if (cancelled.get() || !UmiraySmartEngine.loadSettings(applicationContext).subAutoUpdateEnabled) return
        UmirayNative.ensureInitialized(applicationContext)
        if (cancelled.get()) return
        val snap = JSONObject(UmirayNative.invoke("initial_snapshot", "{}"))
        val rev = snap.optJSONObject("data")?.optLong("revision", -1L) ?: -1L
        if (rev < 1L || cancelled.get()) return

        val args = JSONObject().put("expected_revision", rev).put("cancel_token", update.token).toString()
        update.invokingRefresh = true
        val result = try {
            if (cancelled.get()) return
            UmirayNative.invoke("refresh_all_subscriptions", args)
        } finally {
            update.invokingRefresh = false
        }
        val env = checkNotNull(handleSubscriptionUpdateResult(
            "refresh_all_subscriptions", result, UmirayVpnService::reloadSmartPolicy,
        ))
        if (cancelled.get()) return
        val message = if (env.optBoolean("ok", false)) {
            val data = env.optJSONObject("data")
            val refreshed = data?.optInt("refreshed", 0) ?: 0
            val notMod = data?.optInt("not_modified", 0) ?: 0
            val failed = data?.optJSONArray("failed")?.length() ?: 0
            "фоновое обновление подписок (без WebView): обновлено=$refreshed, без изменений=$notMod, ошибок=$failed"
        } else {
            "фоновое обновление подписок: ${env.optString("error", "ошибка")}"
        }
        if (!cancelled.get()) UmiraySmartEngine.appendLog(applicationContext, "sub", message)
    }

    override fun onStopJob(params: JobParameters): Boolean {
        active?.takeIf { it.params.jobId == params.jobId }?.let {
            it.cancel()
            active = null
        }
        return false
    }

    override fun onDestroy() {
        active?.cancel()
        active = null
        exec.shutdownNow()
        super.onDestroy()
    }
}
