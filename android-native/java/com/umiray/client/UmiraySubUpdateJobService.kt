package com.umiray.client

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.util.Log
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * Системная фоновая задача `JobScheduler` для автообновления подписок БЕЗ WebView (T-025).
 * Учитывает наличие сети (`NETWORK_TYPE_ANY`) и заряд батареи (`setRequiresBatteryNotLow(true)`).
 */
class UmiraySubUpdateJobService : JobService() {

    companion object {
        private const val TAG = "UmiraySubUpdateJob"
        private const val JOB_ID = 4207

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

    private val exec = Executors.newSingleThreadExecutor()

    override fun onStartJob(params: JobParameters): Boolean {
        exec.execute {
            try {
                val settings = UmiraySmartEngine.loadSettings(applicationContext)
                if (!settings.subAutoUpdateEnabled) {
                    jobFinished(params, false)
                    return@execute
                }
                UmirayNative.ensureInitialized(applicationContext)
                val snapRaw = UmirayNative.invoke("initial_snapshot", "{}")
                val rev = JSONObject(snapRaw).optJSONObject("data")?.optLong("revision", -1L) ?: -1L
                if (rev < 1L) {
                    jobFinished(params, false)
                    return@execute
                }
                val resRaw = UmirayNative.invoke(
                    "refresh_all_subscriptions",
                    JSONObject().put("expected_revision", rev).toString()
                )
                val env = JSONObject(resRaw)
                if (env.optBoolean("ok", false)) {
                    val data = env.optJSONObject("data")
                    val refreshed = data?.optInt("refreshed", 0) ?: 0
                    val notMod = data?.optInt("not_modified", 0) ?: 0
                    val failed = data?.optJSONArray("failed")?.length() ?: 0
                    UmiraySmartEngine.appendLog(
                        applicationContext,
                        "sub",
                        "фоновое обновление подписок (без WebView): обновлено=$refreshed, без изменений=$notMod, ошибок=$failed"
                    )
                } else {
                    UmiraySmartEngine.appendLog(
                        applicationContext,
                        "sub",
                        "фоновое обновление подписок: ${env.optString("error", "ошибка")}"
                    )
                }
                jobFinished(params, false)
            } catch (e: Exception) {
                Log.w(TAG, "background subscription update failed: ${e.message}")
                jobFinished(params, true)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        return true
    }
}
