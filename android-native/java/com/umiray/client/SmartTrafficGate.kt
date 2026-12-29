package com.umiray.client

/** Подсказывает, когда нужен снимок пользовательских потоков TUN. */
internal class SmartTrafficGate {
    private var rx = -1L
    private var tx = -1L
    private var peak = 0L
    private var waiting = false
    private var probeEpoch: Long? = null

    @Synchronized
    fun reset() {
        rx = -1L
        tx = -1L
        peak = 0L
        waiting = false
        probeEpoch = null
    }

    @Synchronized
    fun quietWindow(epoch: Long?): Boolean {
        val quiet = epoch != null && epoch == probeEpoch
        probeEpoch = epoch
        return quiet
    }

    @Synchronized
    fun needsConnections(received: Long, sent: Long, idle: Boolean): Boolean {
        if (idle || received < 0 || sent < 0) {
            reset()
            return false
        }
        val down = received - rx
        val up = sent - tx
        val initial = rx < 0 || down < 0 || up < 0
        rx = received
        tx = sent
        if (initial) {
            peak = 0
            waiting = false
            return false
        }
        peak = maxOf(peak, down)
        // Окна 4–7 с. Запас до 1/4 пика покрывает порог 1/8 после нормализации.
        // Для единственного короткого GET важен и следующий отсчёт без новых отправок.
        val outstanding = down == 0L && (up > 0 || waiting)
        waiting = down == 0L && up > 0
        return outstanding || (up >= 512 && down <= peak / 4)
    }

    companion object {
        fun hasRequiredFlowEvidence(required: Boolean, count: Int?): Boolean =
            !required || (count != null && count > 0)

        // При недоступных счётчиках сохраняем пользовательское расписание.
        fun allowScheduled(previous: Long, current: Long, idle: Boolean): Boolean =
            !idle && (previous < 0 || current < 0 || current > previous)
    }
}
