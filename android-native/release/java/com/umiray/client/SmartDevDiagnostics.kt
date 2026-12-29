package com.umiray.client

import android.content.Context

/**
 * Пустая заглушка для release-сборок: локальная телеметрия Smart полностью исключена из release.
 */
object SmartDevDiagnostics {
    fun initProcess(context: Context, reason: String = "service_create") {}

    fun recordNetworkChange(
        context: Context,
        netGen: Long,
        netKind: String,
        networkKey: String,
        validated: Boolean,
        metered: Boolean,
        routeChanged: Boolean,
    ) {}

    fun recordVpnState(
        context: Context,
        sessionGen: Long,
        state: String,
        nodeId: String? = null,
        errorCategory: String? = null,
    ) {}

    fun recordTunnelReload(context: Context, sessionGen: Long, netGen: Long, reason: String) {}

    fun recordUiVisibility(context: Context, visible: Boolean) {}

    fun recordSmartStart(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        trigger: String,
        checkDepth: String,
        effectiveDepth: String,
        manualMode: Boolean,
        autoSwitch: Boolean,
        autoCheck: Boolean,
        activeNodeId: String?,
    ) {}

    fun recordProbeResult(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        attempt: Long,
        nodeId: String?,
        target: String,
        verified: Boolean,
        httpStatus: Int?,
        bytesRead: Int,
        targetBytes: Int,
        tlsMs: Int?,
        firstByteMs: Int?,
        bytes16kMs: Int?,
        bytes32kMs: Int?,
        elapsedMs: Int,
        maxIdleMs: Int,
        errorCategory: String?,
        cached: Boolean = false,
        failureStage: ProbeFailureStage? = null,
        repeatFirstByteMs: Int? = null,
        checkDepth: String? = null,
        effectiveDepth: String? = null,
    ) {}

    fun recordSmartDecision(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        decision: String,
        activeNodeId: String?,
        targetNodeId: String?,
        reasonCategory: String,
        bytesSpentHour: Long,
        winnerBytesHour: Long,
        budgetHour: Long,
        budgetLimited: Boolean,
        consecFailures: Int,
        candidatesChecked: Int,
        candidatesAdmitted: Int,
    ) {}

    fun recordSwitchPhase(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        phase: String,
        fromNodeId: String?,
        toNodeId: String?,
        errorCategory: String? = null,
        elapsedMs: Int? = null,
    ) {}

    fun recordRecoveryVerified(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        runId: Long,
        nodeId: String?,
        bytesRead: Int,
        elapsedMs: Int,
    ) {}

    fun recordDnsEvent(
        context: Context,
        sessionGen: Long,
        netGen: Long,
        scope: String,
        netKind: String,
        networkKey: String,
        nodeId: String?,
        outcome: String,
        elapsedMs: Int,
        count: Int,
    ) {}

    fun flush() {}

    fun clear(context: Context) {}
}
