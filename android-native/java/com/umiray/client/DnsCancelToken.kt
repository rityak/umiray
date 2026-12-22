package com.umiray.client

import java.util.concurrent.atomic.AtomicBoolean

/**
 * Токен мгновенной отмены сетевых DNS-операций (UDP, DoH, системный DnsResolver).
 * При вызове [cancel] немедленно закрывает все зарегистрированные сокеты/соединения,
 * разблокируя ожидающие `receive()` / `read()` без ожидания полного таймаута.
 */
class DnsCancelToken {
    private val cancelled = AtomicBoolean(false)
    private val lock = Any()
    private val callbacks = LinkedHashMap<Int, () -> Unit>()
    private var nextId = 1

    fun isCancelled(): Boolean = cancelled.get()

    /**
     * Регистрирует обработчик закрытия ресурса. Если токен уже отменён — вызывает его сразу.
     * Возвращает функцию снятия регистрации для вызова в `finally`.
     */
    fun register(onCancel: () -> Unit): () -> Unit {
        var runNow = false
        var id = 0
        synchronized(lock) {
            if (cancelled.get()) {
                runNow = true
            } else {
                id = nextId++
                callbacks[id] = onCancel
            }
        }
        if (runNow) {
            try {
                onCancel()
            } catch (_: Exception) {
            }
            return {}
        }
        return {
            synchronized(lock) {
                callbacks.remove(id)
            }
        }
    }

    fun cancel() {
        if (!cancelled.compareAndSet(false, true)) return
        val snapshot: List<() -> Unit> = synchronized(lock) {
            val list = callbacks.values.toList()
            callbacks.clear()
            list
        }
        for (cb in snapshot) {
            try {
                cb()
            } catch (_: Exception) {
            }
        }
    }
}
