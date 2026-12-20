//! Подключение целиком: ядро плюс всё, что вокруг него, — и надзор за тем, чтобы оно
//! не исчезло само (D-057).
//!
//! Запуск ядра — это не только спавн процесса: псевдоним наводится по направлению (D-056),
//! адрес прописывается в систему (D-047), значок в трее догоняет. Автоподъём после падения
//! обязан делать ровно то же самое, иначе поднятое ядро окажется без выбранного узла
//! и без системного прокси — «работает», но не туда. Поэтому запуск живёт здесь целиком,
//! а команда его только зовёт (D-030).
//!
//! Из чего он состоит, здесь больше не написано: шаги лежат реестром в `app/lifecycle.rs`
//! (D-101), а отсюда фаза только запускается. Новый участник запуска — запись там,
//! и ни одной правки здесь.
//!
//! Ядер несколько, трафик держит одно, и следит за этим клиент, а не ядра (D-154): перед
//! подъёмом выбранного остальные гасятся штатно, под тем же замком перехода (D-134).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tauri::{AppHandle, Manager};

use crate::app::lifecycle::Lifecycle;
use crate::app::lifecycle::Phase;
use crate::app::state::AppState;
use crate::app::status::Status;
use crate::app::tray::Tray;
use crate::config::mode::Mode;
use crate::core::mihomo::build::Build;
use crate::core::mihomo::Mihomo;
use crate::core::{EngineId, Ports};
use crate::diag::config::DryRun;
use crate::error::{AppError, Result};
use crate::render::effective::ConfigRenderer;
use crate::system::elevation::Elevation;

/// Как часто спрашиваем, живо ли ядро. Опрос из окна для этого не годится: окно прячется
/// в трей (D-046), а надзор обязан работать и без него.
const TICK: Duration = Duration::from_secs(1);
/// Сколько подъёмов подряд. Больше — значит ядро не встаёт вообще: неудачный запуск
/// возвращается за доли секунды, и повторять его бесконечно значит прятать поломку.
const LIMIT: u32 = 3;
/// Сколько тактов ядро должно прожить, чтобы подъём считался удачным и счётчик попыток
/// обнулился. В тактах, а не в секундах: правило так проверяется целиком, не ожидая минуту.
const HEALTHY: u32 = 60;
/// Сколько строк прошлой жизни ядра вернуть в лог после подъёма. Запуск чистит кольцо,
/// а причина падения — именно в них.
const FAREWELL: usize = 3;

/// Расписание повторов автоподключения при временной сетевой ошибке (T-218):
/// 1, 2, 4, 8, 15 и далее 30 секунд в пределах 2 минут.
const AUTOCONNECT_BACKOFF_SECS: &[u64] = &[1, 2, 4, 8, 15, 30];
const AUTOCONNECT_BUDGET: Duration = Duration::from_secs(120);

/// Подключение (D-155). Владеет замком перехода: один переход за раз, и замок охватывает
/// не только процесс, но и обвязку вокруг него — иначе параллельные запуск и остановка
/// успевают рассинхронизировать ядро, системный прокси и брандмауэр (D-134).
#[derive(Default)]
pub struct Connection {
    transition: tokio::sync::Mutex<()>,
    shutting_down: AtomicBool,
    autoconnect_gen: AtomicU64,
    autoconnect_waiting_net: AtomicBool,
}

pub type Transition<'a> = tokio::sync::MutexGuard<'a, ()>;

impl Connection {
    /// Замок перехода — для тех, кто меняет то же, что и переход: брандмауэр, файл ядра,
    /// каталог данных при сбросе.
    pub async fn lock(&self) -> Transition<'_> {
        self.transition.lock().await
    }

    /// Поднять выбранное ядро и всё, что при нём. Отдаёт статус, каким его увидит окно.
    ///
    /// Отказ «до»-шага уезжает наружу как есть: вариант ошибки — это кнопка, которую покажет
    /// окно (D-028).
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Отменить активный цикл повторов автоподключения и сбросить ожидание смены сети (T-218).
    pub fn cancel_autoconnect(&self) {
        self.autoconnect_gen.fetch_add(1, Ordering::SeqCst);
        self.autoconnect_waiting_net.store(false, Ordering::SeqCst);
    }

    /// Забрать флаг ожидания смены сети после исчерпания 2-минутного лимита повторов (T-218).
    pub fn take_waiting_net_autoconnect(&self) -> bool {
        self.autoconnect_waiting_net.swap(false, Ordering::SeqCst)
    }

    /// Автоподключение с ограниченными повторами (1, 2, 4, 8, 15, 30 с в пределах 2 минут)
    /// под общим замком переходов (T-218). Не переключает QD на Miray самостоятельно.
    pub async fn run_autoconnect(&self, app: &AppHandle, state: &AppState) {
        if self.is_shutting_down() || !state.settings.get().auto_connect {
            return;
        }
        let gen = self.autoconnect_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.autoconnect_waiting_net.store(false, Ordering::SeqCst);
        let target = state.settings.get().engine;
        let overall_start = Instant::now();

        let is_cancelled = || {
            self.is_shutting_down()
                || self.autoconnect_gen.load(Ordering::SeqCst) != gen
                || state.settings.get().engine != target
        };

        // Если для mihomo нет ни одного сохранённого узла, но есть подписка — сначала
        // получаем конфигурацию через служебную сеть (T-218 п. 2).
        if target == EngineId::Qd && !state.qd.has_saved_config() {
            let line = "autoconnect · пропуск — у qd нет сохранённой подписки";
            eprintln!("{line}");
            state.note("info", line);
            return;
        }
        if target == EngineId::Mihomo {
            let sources = crate::nodes::sources::SourceStore::list();
            let has_nodes = sources.iter().any(|s| s.nodes > 0);
            let has_sub = sources.iter().any(|s| s.url.is_some());
            if !has_nodes && has_sub {
                let began = Instant::now();
                let failures = crate::app::refresher::Refresher::refresh_all(state, None).await;
                let msg = if failures.is_empty() {
                    format!(
                        "autoconnect · первичная загрузка подписки · {} мс · ок",
                        began.elapsed().as_millis()
                    )
                } else {
                    format!(
                        "autoconnect · первичная загрузка подписки · {} мс · ошибки: {}",
                        began.elapsed().as_millis(),
                        failures.len()
                    )
                };
                eprintln!("{msg}");
                state.note("info", &msg);
            }
        }

        let mut attempt = 0usize;
        loop {
            if is_cancelled() {
                eprintln!("autoconnect · отменён (ядро={target:?})");
                return;
            }
            attempt += 1;
            let began = Instant::now();
            let outcome = {
                let _transition = self.lock().await;
                if is_cancelled() {
                    eprintln!("autoconnect · отменён под замком (ядро={target:?})");
                    return;
                }
                if state.engine(target).state().on {
                    return;
                }
                if !state.busy().is_empty() {
                    return;
                }
                self.start_locked(app, state, target).await
            };

            let took_ms = began.elapsed().as_millis();
            match outcome {
                Ok(status) => {
                    let line = format!(
                        "autoconnect · попытка {attempt} · {took_ms} мс · ок (ядро={target:?}, защита={:?}, сервис={})",
                        status.protection_state(),
                        crate::system::service_net::ServiceNetwork::route().as_str()
                    );
                    eprintln!("{line}");
                    state.note("info", &line);
                    return;
                }
                Err(why) => {
                    let retryable = is_retryable_autoconnect_error(&why);
                    let line = format!(
                        "autoconnect · попытка {attempt} · {took_ms} мс · отказ (ядро={target:?}, повтор={retryable}): {why}"
                    );
                    eprintln!("{line}");
                    state.note(if retryable { "warning" } else { "error" }, &line);
                    if !retryable {
                        return;
                    }
                    let Some(wait) = next_retry_delay(attempt - 1, overall_start.elapsed()) else {
                        self.autoconnect_waiting_net.store(true, Ordering::SeqCst);
                        let exhausted = format!(
                            "autoconnect · исчерпан лимит 120 с после {attempt} попыток (ядро={target:?}) — ожидание смены сети или ручного подключения"
                        );
                        eprintln!("{exhausted}");
                        state.note("warning", &exhausted);
                        return;
                    };
                    let wake_at = Instant::now() + wait;
                    while Instant::now() < wake_at {
                        if is_cancelled() {
                            eprintln!("autoconnect · ожидание повтора отменено (ядро={target:?})");
                            return;
                        }
                        let step = wake_at
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(200));
                        tokio::time::sleep(step).await;
                    }
                }
            }
        }
    }

    pub async fn start(&self, app: &AppHandle, state: &AppState) -> Result<Status> {
        self.cancel_autoconnect();
        let _transition = self.lock().await;
        self.start_locked(app, state, state.settings.get().engine)
            .await
    }

    pub(crate) async fn start_locked(
        &self,
        app: &AppHandle,
        state: &AppState,
        engine: EngineId,
    ) -> Result<Status> {
        check_exclusive(&state.busy(), engine)?;
        if let Err(why) = Lifecycle::phase(Phase::Start, state, engine).await {
            let _ = state.engine(engine).stop().await;
            let _ = state.proxy.release(state);
            let _ = state.kill_switch.enter_blocked(state);
            self.shown(app, state);
            return Err(why);
        }
        Ok(self.shown(app, state))
    }

    /// Переключить работающее ядро на `target` под единым замком перехода.
    ///
    /// При включённом Kill Switch брандмауэр заранее ставится в переходный замок
    /// (открыт только выход целевого ядра и локальные сети), поэтому между остановкой
    /// прежнего ядра и запуском нового трафик приложений не уходит мимо VPN.
    pub async fn switch(
        &self,
        app: &AppHandle,
        state: &AppState,
        target: EngineId,
    ) -> Result<Status> {
        self.cancel_autoconnect();
        let _transition = self.lock().await;
        let busy = state.busy();
        if busy.is_empty() {
            state.settings.update(|settings| settings.engine = target)?;
            return self.start_locked(app, state, target).await;
        }
        if busy == [target] {
            state.settings.update(|settings| settings.engine = target)?;
            return Ok(self.shown(app, state));
        }

        preflight_switch(state, target)?;

        let previous_engine = state.settings.get().engine;
        let outgoing = busy.iter().copied().find(|&id| id != target);
        let settings = state.settings.get();
        let kill_switch_on = settings.kill_switch && settings.kill_switch_persistent_ack;

        if kill_switch_on {
            state.kill_switch.hold_transition(state, target)?;
        }

        let _ = state.proxy.release(state);
        for &old in &busy {
            if old != target {
                let began = std::time::Instant::now();
                let outcome = state.engine(old).stop().await;
                let (level, text) = Lifecycle::line(
                    "switch",
                    "stop-engine",
                    "остановка прежнего ядра",
                    began.elapsed(),
                    &outcome,
                );
                state.engine(old).log().note(level, &text);
                if let Err(stop_err) = outcome {
                    if kill_switch_on {
                        if state.engine(old).state().on {
                            let _ = state
                                .kill_switch
                                .protect_active(state, old, state.engine(old));
                        } else {
                            let _ = state.kill_switch.enter_blocked(state);
                        }
                    }
                    self.shown(app, state);
                    return Err(stop_err);
                }
            }
        }

        match Lifecycle::phase(Phase::Start, state, target).await {
            Ok(()) => {
                state.settings.update(|settings| settings.engine = target)?;
                Ok(self.shown(app, state))
            }
            Err(start_err) => {
                let _ = state.engine(target).stop().await;
                let _ = state.proxy.release(state);
                state
                    .engine(target)
                    .log()
                    .note("error", &format!("переключение не удалось: {start_err}"));
                let can_rollback = outgoing.is_some()
                    && !matches!(start_err, AppError::NeedsElevation { .. })
                    && !is_auth_refused(&start_err);
                if can_rollback {
                    if let Some(prev) = outgoing {
                        if kill_switch_on {
                            let _ = state.kill_switch.hold_transition(state, prev);
                        }
                        if Lifecycle::phase(Phase::Start, state, prev).await.is_ok() {
                            let _ = state
                                .settings
                                .update(|settings| settings.engine = previous_engine);
                            self.shown(app, state);
                            return Err(with_rollback_note(start_err));
                        }
                        let _ = state.engine(prev).stop().await;
                    }
                }
                if kill_switch_on {
                    let _ = state.kill_switch.enter_blocked(state);
                    self.shown(app, state);
                    return Err(with_killswitch_held_note(start_err));
                }
                self.shown(app, state);
                Err(start_err)
            }
        }
    }

    /// Перезапустить: то же, что выключить и включить, но одним действием и без промежуточного
    /// «Отключено» в окне. Перезапускается работающее ядро, а не выбранное в шапке.
    ///
    /// Нужен там, где изменилось то, что ядро читает **на старте** (D-010): режим (D-060)
    /// и направление вместе с наборами конфигов (D-064).
    pub async fn restart(&self, app: &AppHandle, state: &AppState) -> Result<Status> {
        let _transition = self.lock().await;
        let engine = state
            .running()
            .map_or(state.settings.get().engine, |(id, _)| id);
        self.restart_locked(app, state, engine).await
    }

    async fn restart_locked(
        &self,
        app: &AppHandle,
        state: &AppState,
        engine: EngineId,
    ) -> Result<Status> {
        Lifecycle::phase(Phase::Restart, state, engine).await?;
        self.start_locked(app, state, engine).await
    }

    /// Довести правку до работающего ядра (D-102, D-143).
    ///
    /// Перезагрузкой, если правка такая, что доедет (S-020): PID тот же. Если не доедет
    /// (`tun.enable`, `mixed-port`) — перезапуском: без него выбранное просто не работает.
    ///
    /// Изменилось хоть что-то, что ядро видит, — все открытые соединения обрываются
    /// (D-143). Иначе они доживали бы по прежнему маршруту: человек переключил выход,
    /// а загрузка, начатая до этого, всё ещё идёт через старый узел или мимо VPN.
    ///
    /// Ядро не работает — ничего: файл лежит на диске и уедет следующим запуском.
    pub async fn apply(&self, app: &AppHandle, state: &AppState) -> Result<Status> {
        self.change(app, state, || Ok(())).await
    }

    /// Изменить то, что читает mihomo, — и довести до живого ядра. Одно действие под одним
    /// замком: правка документа, направления, встроенного набора, UDP или источника. Порядок
    /// тот же везде — сначала файлы, потом ядро: сорвалась запись — ядро осталось работать
    /// по-старому, и это честнее, чем применить полуприменённое.
    pub async fn change(
        &self,
        app: &AppHandle,
        state: &AppState,
        change: impl FnOnce() -> Result<()>,
    ) -> Result<Status> {
        let _transition = self.lock().await;
        change()?;
        self.apply_locked(app, state).await
    }

    pub(crate) async fn apply_locked(&self, app: &AppHandle, state: &AppState) -> Result<Status> {
        let Some(launched) = state.mihomo.launched() else {
            return Ok(self.shown(app, state));
        };
        // Порт служебного входа — у работающего ядра: свежий сделал бы конфиги разными
        // на ровном месте.
        let effective = crate::render::effective::ConfigRenderer::effective(
            &state.routing.document(state)?,
            state.mihomo.probe_port(),
        )?;
        let changed = match crate::core::mihomo::apply::Apply::needed(&launched, &effective.yaml)? {
            Some(crate::core::mihomo::apply::Apply::Restart(_)) => {
                // Права — до остановки: иначе TUN без них гасил бы VPN, который работал.
                crate::core::mihomo::Mihomo::check_privileges(
                    effective.mode,
                    crate::system::elevation::Elevation::is_elevated(),
                )?;
                return self.restart_locked(app, state, EngineId::Mihomo).await;
            }
            Some(crate::core::mihomo::apply::Apply::Reload) => {
                state.mihomo.apply(&effective).await?;
                true
            }
            None => false,
        };
        // Выбранный узел в конфиг не попадает: он — цель псевдонима, и меняется через API
        // ядра. Без этой строки нажатие по строке таблицы меняло настройку, сравнение
        // конфигов не находило разницы, и трафик продолжал идти через прежний узел.
        let moved = state.routing.point_alias(state).await?;
        if changed || moved {
            state.mihomo.close_connections().await?;
        }
        Ok(self.shown(app, state))
    }

    /// Режим перехвата (D-060) — и довести его до живого ядра (D-143).
    ///
    /// `TUN` против `Proxy` — это адаптер, и доезжает он перезапуском; `System` против
    /// `Proxy` — запись в реестр, конфиг у них один. Во втором случае соединения рвём сами:
    /// браузер, который ходил через системный прокси, иначе так и ходил бы через ядро.
    pub async fn set_mode(
        &self,
        app: &AppHandle,
        state: &AppState,
        choice: crate::app::mode::Choice,
    ) -> Result<Status> {
        let _transition = self.lock().await;
        if choice != crate::app::mode::Choice::Tun && state.settings.get().kill_switch {
            return Err(AppError::invalid(
                "Kill Switch требует режим TUN. Выключите Kill Switch или останьтесь в TUN.",
            ));
        }
        let running = state.mihomo.status().running;
        // Права — до записи режима и до снятия системного прокси (B-041): отказ на полпути
        // оставлял ядро в Proxy без прокси в Windows, TUN в конфиге и зелёное окно —
        // браузер ходил мимо VPN. Остановленному ядру права не нужны: их спросит запуск.
        if running {
            crate::core::mihomo::Mihomo::check_privileges(
                choice.core(),
                crate::system::elevation::Elevation::is_elevated(),
            )?;
        }
        crate::app::mode::Choice::set(state, choice)?;
        if !running {
            return Ok(self.shown(app, state));
        }
        if choice == crate::app::mode::Choice::System {
            state.proxy.engage(state, &state.mihomo)?;
        } else {
            state.proxy.release(state)?;
        }
        let current = self.apply_locked(app, state).await?;
        // Между System и Proxy конфиг не меняется, и `apply` рвать не станет. Повторный
        // обрыв после перезагрузки ничего не стоит: соединений к этому моменту уже нет.
        state.mihomo.close_connections().await?;
        Ok(current)
    }

    /// Остановка по чужой воле: нажали кнопку питания, вышли из приложения, надзор сдался.
    /// Для ядра это не падение — после неё оно само не поднимется.
    ///
    /// Гасятся все, кто держит трафик или должен. Никого — всё равно снять обвязку
    /// выбранного: залипший прокси или запрет снимаются тем же нажатием.
    ///
    /// Остановка проходит все шаги, включая уборку после ошибки. Отказ получает окно.
    pub async fn stop(&self, app: &AppHandle, state: &AppState) -> Result<Status> {
        self.cancel_autoconnect();
        let _transition = self.lock().await;
        self.stop_locked(app, state).await
    }

    pub(crate) async fn stop_locked(&self, app: &AppHandle, state: &AppState) -> Result<Status> {
        let mut busy = state.busy();
        if busy.is_empty() {
            busy.push(state.settings.get().engine);
        }
        let mut result = Ok(());
        for engine in busy {
            result = result.and(Lifecycle::phase(Phase::Stop, state, engine).await);
        }
        let status = self.shown(app, state);
        result.map(|()| status)
    }

    /// Keep start/restart and the tray blocked until the installer has taken over.
    pub async fn stop_for_update<'a>(
        &'a self,
        app: &AppHandle,
        state: &AppState,
    ) -> Result<Transition<'a>> {
        let transition = self.lock().await;
        self.stop_locked(app, state).await?;
        let settings = state.settings.get();
        let permanent_ks = settings.kill_switch && settings.kill_switch_persistent_ack;
        update_safe(
            !state.busy().is_empty(),
            settings.proxy_backup.is_some(),
            !permanent_ks && settings.kill_switch_backup.is_some(),
        )?;
        Ok(transition)
    }

    /// Штатное завершение приложения (один раз за жизнь процесса):
    /// гасит все ядра, включая фоновый процесс API QD, удерживает `Blocked` либо
    /// снимает Kill Switch (если пользователь выбрал выход с выключением защиты),
    /// возвращает системный прокси, освобождает нативный QD и останавливает брокер Linux.
    pub async fn shutdown_for_exit(
        &self,
        app: &AppHandle,
        state: &AppState,
        disable_kill_switch: bool,
    ) -> Result<()> {
        self.cancel_autoconnect();
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let _transition = self.lock().await;
        if disable_kill_switch {
            if let Err(why) = state.kill_switch.release_and_disable(state) {
                self.shutting_down.store(false, Ordering::SeqCst);
                self.shown(app, state);
                return Err(why);
            }
        }
        let mut busy = state.busy();
        if busy.is_empty() {
            busy.push(state.settings.get().engine);
        }
        for engine in busy {
            let _ = Lifecycle::phase(Phase::Stop, state, engine).await;
        }
        let _ = state.qd.shutdown().await;
        if !disable_kill_switch {
            let _ = state.kill_switch.enter_blocked_for_exit(state);
        } else {
            crate::system::service_net::ServiceNetwork::shutdown();
        }
        let _ = state.proxy.release(state);
        let _ = state.native_qd.release_on_exit(state).await;
        #[cfg(target_os = "linux")]
        crate::system::broker::shutdown();
        Ok(())
    }

    /// Скачать ядро. Отдаёт версию. Пока ядро держит трафик, файл занят — сначала отключаемся.
    pub async fn install(&self, state: &AppState, engine: EngineId) -> Result<String> {
        let _transition = self.lock().await;
        let engine = state.engine(engine);
        if engine.installing_blocked() {
            return Err(crate::error::AppError::invalid(
                "Сначала отключитесь: работающее ядро нельзя заменить",
            ));
        }
        engine.install().await
    }

    /// Сменить сборку mihomo (D-194). Её нет на диске — скачать: выбор без файла молча
    /// работал бы запасной. Работает mihomo другой сборкой — поднять заново: трафик держит
    /// то, что выбрано. Скачать не вышло — выбор остаётся, отказ уезжает в окно.
    pub async fn build(&self, app: &AppHandle, state: &AppState, build: Build) -> Result<Status> {
        let _transition = self.lock().await;
        build.choose()?;
        if !build.present() {
            state.engine(EngineId::Mihomo).install().await?;
        }
        let running = state.mihomo.running_build();
        if running.is_some() && running != Some(Build::current()) {
            return self.restart_locked(app, state, EngineId::Mihomo).await;
        }
        Ok(self.shown(app, state))
    }

    /// Статус плюс значок: они меняются вместе, и разъезжаться им нельзя. Значок правим сразу,
    /// не дожидаясь следующего опроса: полторы секунды со старым после нажатия читаются
    /// как «не сработало».
    pub fn shown(&self, app: &AppHandle, state: &AppState) -> Status {
        let current = Status::gather(state);
        Tray::refresh(app, current.look(), current.protection_state());
        current
    }

    /// Питание из трея: одно действие в обе стороны, как и кнопка в шапке (D-060).
    ///
    /// Своего окна у трея нет, поэтому об отказе рассказывает лог ядра — та же дорога,
    /// по которой отчитывается надзор: это единственное место, которое видно и тогда,
    /// когда окно спрятано.
    pub fn toggle(app: &AppHandle) {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let state = app.state::<AppState>();
            if !state.busy().is_empty() {
                if let Err(why) = state.connection.stop(&app, &state).await {
                    state.note("error", &format!("остановка из трея не удалась: {why}"));
                }
            } else if let Err(why) = state.connection.start(&app, &state).await {
                state.note("error", &format!("запуск из трея не удался: {why}"));
            }
        });
    }

    /// Выключение Kill Switch из меню трея.
    pub fn disable_kill_switch(app: &AppHandle) {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let state = app.state::<AppState>();
            if let Err(why) = state.kill_switch.set(&app, &state, false).await {
                state.note(
                    "error",
                    &format!("выключение Kill Switch из трея не удалось: {why}"),
                );
            }
        });
    }

    /// Надзор: ядро, умершее не по нашей команде, поднимается заново (D-057) — любое (D-154).
    ///
    /// Отдельная задача, а не проверка внутри опроса статуса, ровно по той же причине, что
    /// и у `refresher`: работать она обязана независимо от того, открыто ли окно.
    pub fn watch(app: AppHandle) {
        tauri::async_runtime::spawn(async move {
            let mut watch = Watch::default();
            let mut seen = Vec::new();
            let mut last_recovering = Vec::new();
            loop {
                tokio::time::sleep(TICK).await;
                let state = app.state::<AppState>();
                let connection = &state.connection;
                if connection.is_shutting_down() {
                    break;
                }
                for engine in EngineId::ALL {
                    let _ = state.engine(engine).refresh().await;
                }
                let now = EngineId::ALL.map(|engine| (engine, state.engine(engine).state()));
                let recovering = now
                    .iter()
                    .filter(|(_, engine)| engine.recovering)
                    .map(|(id, _)| *id)
                    .collect::<Vec<_>>();
                for &engine in &recovering {
                    if !last_recovering.contains(&engine) {
                        state.kill_switch.enter_recovering(
                            &state,
                            engine,
                            "туннель потерян, выполняется восстановление",
                        );
                    }
                }
                last_recovering = recovering;
                // Ядро сменило состояние само — значок догоняет, даже если окно спрятано.
                let on: Vec<_> = now.iter().map(|(_, engine)| engine.on).collect();
                if on != seen {
                    connection.shown(&app, &state);
                    seen = on;
                }
                let crashed = now
                    .iter()
                    .find(|(_, engine)| engine.crashed())
                    .map(|(id, _)| *id);
                if let Some(engine) = crashed {
                    if state.kill_switch.status(&state).state
                        == crate::system::killswitch::ProtectionState::Protected
                    {
                        state.kill_switch.enter_recovering(
                            &state,
                            engine,
                            "процесс ядра аварийно завершился",
                        );
                    }
                }
                match (watch.step(crashed.is_some()), crashed) {
                    (Step::Idle, _) | (_, None) => continue,
                    (Step::GiveUp, Some(engine)) => {
                        state.engine(engine).log().note(
                            "error",
                            &format!("ядро не встало с {LIMIT} попыток — автоподъём остановлен"),
                        );
                        // Штатная остановка, а не просто «перестали пробовать»: иначе в реестре
                        // остался бы наш адрес, а в трее — цветной значок при мёртвом ядре.
                        let _ = connection.stop(&app, &state).await;
                    }
                    (Step::Raise, Some(engine)) => {
                        let log = state.engine(engine).log();
                        // Хвост снимаем до подъёма: он чистит кольцо лога вместе с причиной
                        // падения.
                        let farewell = log.tail(FAREWELL);
                        let attempt = format!("ядро упало — подъём {}/{LIMIT}", watch.attempts);
                        match connection.recover(&app, &state, engine).await {
                            Ok(_) => {
                                log.note("error", &format!("{attempt}; перед падением:"));
                                log.recall(farewell);
                            }
                            Err(why) => log.note("error", &format!("{attempt}: {why}")),
                        }
                    }
                }
            }
        });
    }

    /// Подъём после падения повторно проверяет намерение уже под общим замком. Если между
    /// тактом сторожа и этой строкой нажали Off, устаревший подъём ничего не делает.
    async fn recover(&self, app: &AppHandle, state: &AppState, engine: EngineId) -> Result<Status> {
        let _transition = self.lock().await;
        if !state.engine(engine).state().crashed() {
            return Ok(self.shown(app, state));
        }
        self.start_locked(app, state, engine).await
    }
}

/// Предварительная проверка готовности целевого ядра до снятия активного подключения.
fn preflight_switch(state: &AppState, target: EngineId) -> Result<Option<String>> {
    let settings = state.settings.get();
    if settings.kill_switch && settings.kill_switch_persistent_ack {
        crate::app::killswitch::KillSwitch::check_compatibility(state, target)?;
    }
    match target {
        EngineId::Mihomo => {
            let core = Mihomo::binary();
            if !core.exists() {
                return Err(AppError::CoreMissing {
                    path: core.display().to_string(),
                });
            }
            let effective = ConfigRenderer::effective(&state.routing.document(state)?, None)?;
            Mihomo::check_privileges(effective.mode, Elevation::is_elevated())?;
            let said = DryRun::accepts(&effective.yaml)?;
            if !said.ok {
                return Err(AppError::CoreFailed {
                    message: format!("Ядро не приняло собранный конфиг: {}", said.complaint()),
                    log: said.lines,
                });
            }
            if let Some(port) = effective.port {
                let address = Ports::proxy_address(&effective.yaml, port)?;
                if let Err(why) = Ports::vacant(address) {
                    let holder = crate::system::net::NetInfo::port_owner(port)
                        .map(|who| format!(" — его держит {who}"))
                        .unwrap_or_default();
                    return Err(AppError::CoreFailed {
                        message: format!(
                            "Порт {port} уже занят{holder}. Закройте ту программу или смените порт \
                             в «Настройки» → «Настройки mihomo» → «Локальный прокси»."
                        ),
                        log: vec![format!("{address}: {why}")],
                    });
                }
            }
            Ok((effective.mode == Mode::Tun)
                .then_some(effective.device)
                .flatten())
        }
        EngineId::Qd => {
            if !state.qd.present() {
                return Err(AppError::invalid("qd ещё не скачан"));
            }
            if !Elevation::is_elevated() {
                return Err(AppError::NeedsElevation {
                    message: Elevation::qd_missing(),
                });
            }
            Ok(None)
        }
    }
}

/// Расписание повторов автоподключения (1, 2, 4, 8, 15, далее 30 с в пределах 120 с, T-218).
pub fn next_retry_delay(failure_index: usize, elapsed: Duration) -> Option<Duration> {
    if elapsed >= AUTOCONNECT_BUDGET {
        return None;
    }
    let secs = AUTOCONNECT_BACKOFF_SECS
        .get(failure_index)
        .copied()
        .unwrap_or(30);
    let remaining = AUTOCONNECT_BUDGET.saturating_sub(elapsed);
    Some(Duration::from_secs(secs).min(remaining))
}

/// Ошибки прав, подписки, отсутствующего бинаря и целостности/валидации не повторяются (T-218).
pub fn is_retryable_autoconnect_error(err: &AppError) -> bool {
    if is_auth_refused(err) {
        return false;
    }
    match err {
        AppError::NeedsElevation { .. }
        | AppError::Subscription { .. }
        | AppError::CoreMissing { .. }
        | AppError::Invalid(_) => false,
        AppError::Network(_) | AppError::Io(_) => true,
        AppError::CoreFailed { message, .. } => {
            let lower = message.to_ascii_lowercase();
            !(lower.contains("не приняло собранный конфиг")
                || lower.contains("контрольная сумма")
                || lower.contains("несовместим с постоянным kill switch")
                || lower.contains("занято другим")
                || lower.contains("уже занят"))
        }
    }
}

fn is_auth_refused(err: &AppError) -> bool {
    let text = err.to_string();
    text.contains("Запрос прав отклонён")
        || text.contains("Система не дала прав")
        || text.contains("Запуск с правами администратора отклонён")
}

fn annotate_error(err: AppError, suffix: &str) -> AppError {
    match err {
        AppError::CoreMissing { path } => AppError::CoreMissing { path },
        AppError::NeedsElevation { message } => AppError::NeedsElevation {
            message: format!("{message} ({suffix})"),
        },
        AppError::CoreFailed { message, log } => AppError::CoreFailed {
            message: format!("{message} ({suffix})"),
            log,
        },
        AppError::Subscription { message, notices } => AppError::Subscription {
            message: format!("{message} ({suffix})"),
            notices,
        },
        AppError::Invalid(message) => AppError::Invalid(format!("{message} ({suffix})")),
        AppError::Network(message) => AppError::Network(format!("{message} ({suffix})")),
        AppError::Io(message) => AppError::Io(format!("{message} ({suffix})")),
    }
}

fn with_rollback_note(err: AppError) -> AppError {
    annotate_error(err, "прежнее подключение восстановлено")
}

fn with_killswitch_held_note(err: AppError) -> AppError {
    annotate_error(err, "Kill Switch продолжает блокировать выход в сеть")
}

/// Смена ядра требует явной остановки при обычном `start` (D-206). Переключение
/// вживую идёт через `Connection::switch`.
fn check_exclusive(busy: &[EngineId], engine: EngineId) -> Result<()> {
    if busy.iter().any(|id| *id != engine) {
        return Err(crate::error::AppError::invalid(
            "Перед сменой ядра отключите текущее подключение",
        ));
    }
    Ok(())
}

fn update_safe(running: bool, proxy_backup: bool, kill_switch_backup: bool) -> Result<()> {
    if running || proxy_backup || kill_switch_backup {
        return Err(crate::error::AppError::invalid(
            "Stopping the core did not restore networking. The update was not installed.",
        ));
    }
    Ok(())
}

/// Что надзору делать на этом такте.
#[derive(Debug, PartialEq)]
enum Step {
    /// Ядро живо или выключено по команде — оба случая не наше дело.
    Idle,
    Raise,
    /// Не встаёт: остановиться штатно и замолчать до следующего нажатия.
    GiveUp,
}

/// Память надзора между тактами. Отдельно от самого цикла, потому что правило здесь одно,
/// а проверить его внутри цикла нечем: тот живёт вокруг настоящего ядра.
///
/// Одна на все ядра: трафик держит одно, и падать по очереди им не с чего.
#[derive(Default)]
struct Watch {
    /// Подъёмов подряд, ни один из которых не прожил `HEALTHY`.
    attempts: u32,
    /// Тактов подряд, что ядро не падало.
    alive: u32,
}

impl Watch {
    fn step(&mut self, crashed: bool) -> Step {
        if !crashed {
            self.alive += 1;
            if self.alive >= HEALTHY {
                self.attempts = 0;
            }
            return Step::Idle;
        }
        self.alive = 0;
        if self.attempts >= LIMIT {
            return Step::GiveUp;
        }
        self.attempts += 1;
        Step::Raise
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autoconnect_backoff_and_retry_classification_match_t218() {
        let expected = [1, 2, 4, 8, 15, 30, 30, 30];
        let mut elapsed = Duration::ZERO;
        for (idx, want_secs) in expected.iter().enumerate() {
            let delay = next_retry_delay(idx, elapsed).unwrap();
            assert_eq!(delay, Duration::from_secs(*want_secs));
            elapsed += delay;
        }
        assert_eq!(next_retry_delay(10, Duration::from_secs(120)), None);
        assert_eq!(
            next_retry_delay(5, Duration::from_secs(110)),
            Some(Duration::from_secs(10))
        );

        assert!(is_retryable_autoconnect_error(&AppError::network(
            "DNS timeout"
        )));
        assert!(is_retryable_autoconnect_error(&AppError::io(
            "socket reset"
        )));
        assert!(is_retryable_autoconnect_error(&AppError::CoreFailed {
            message: "qd не подтвердил поднятие туннеля".into(),
            log: vec![],
        }));

        assert!(!is_retryable_autoconnect_error(&AppError::NeedsElevation {
            message: "нужен pkexec".into(),
        }));
        assert!(!is_retryable_autoconnect_error(&AppError::Subscription {
            message: "404".into(),
            notices: vec![],
        }));
        assert!(!is_retryable_autoconnect_error(&AppError::CoreMissing {
            path: "/tmp/qd".into(),
        }));
        assert!(!is_retryable_autoconnect_error(&AppError::invalid(
            "Контрольная сумма не совпала"
        )));
        assert!(!is_retryable_autoconnect_error(&AppError::CoreFailed {
            message: "Запрос прав отклонён — подключение не поднято.".into(),
            log: vec![],
        }));
    }

    #[test]
    fn switch_error_notes_preserve_kind_details_and_detect_auth_refusal() {
        assert!(is_auth_refused(&AppError::CoreFailed {
            message: "Запрос прав отклонён — подключение не поднято.".into(),
            log: vec![],
        }));
        assert!(is_auth_refused(&AppError::io(
            "Система не дала прав: denied"
        )));
        assert!(!is_auth_refused(&AppError::invalid("nothing imported yet")));

        let rolled_back = with_rollback_note(AppError::CoreFailed {
            message: "qd не запустился".into(),
            log: vec!["строка 1".into()],
        });
        assert_eq!(rolled_back.kind(), "coreFailed");
        assert_eq!(rolled_back.details(), ["строка 1"]);
        assert!(rolled_back
            .to_string()
            .contains("прежнее подключение восстановлено"));

        let held = with_killswitch_held_note(AppError::invalid("таймаут"));
        assert_eq!(held.kind(), "invalid");
        assert!(held
            .to_string()
            .contains("Kill Switch продолжает блокировать выход в сеть"));
    }

    #[test]
    fn switching_requires_explicit_stop_in_both_directions() {
        use EngineId::{Mihomo, Qd};
        assert!(check_exclusive(&[Mihomo], Qd).is_err());
        assert!(check_exclusive(&[Qd], Mihomo).is_err());
        assert!(check_exclusive(&[Mihomo, Qd], Qd).is_err());
        assert!(check_exclusive(&[Qd], Qd).is_ok());
        assert!(check_exclusive(&[], Mihomo).is_ok());
    }

    #[test]
    fn updates_require_a_stopped_core_and_restored_network() {
        assert!(update_safe(false, false, false).is_ok());
        for flags in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert!(update_safe(flags.0, flags.1, flags.2).is_err());
        }
        // Постоянный Kill Switch (D-207) не мешает обновлению.
        let permanent_ks = true;
        let kill_switch_backup = true;
        assert!(update_safe(false, false, !permanent_ks && kill_switch_backup).is_ok());
    }

    fn quiet(watch: &mut Watch, ticks: u32) {
        for _ in 0..ticks {
            assert_eq!(watch.step(false), Step::Idle);
        }
    }

    #[test]
    fn a_core_that_did_not_fall_is_left_alone() {
        let mut watch = Watch::default();
        quiet(&mut watch, 5);
        assert_eq!(watch.attempts, 0, "живое ядро попыток не тратит");
    }

    #[test]
    fn a_core_that_never_comes_back_stops_being_raised() {
        let mut watch = Watch::default();
        for attempt in 1..=LIMIT {
            assert_eq!(watch.step(true), Step::Raise, "подъём {attempt}");
        }
        assert_eq!(watch.step(true), Step::GiveUp, "четвёртого подъёма нет");
        assert_eq!(watch.step(true), Step::GiveUp, "и дальше тоже нет");
    }

    /// Иначе редкое падение раз в неделю однажды исчерпало бы лимит и осталось без подъёма.
    #[test]
    fn a_core_that_lived_gets_its_attempts_back() {
        let mut watch = Watch::default();
        watch.step(true);
        watch.step(true);
        quiet(&mut watch, HEALTHY);
        assert_eq!(watch.attempts, 0, "минута жизни списывает попытки");
        for attempt in 1..=LIMIT {
            assert_eq!(
                watch.step(true),
                Step::Raise,
                "снова три попытки: {attempt}"
            );
        }
    }

    /// Сдались — но не навсегда: ядро выключено, такты идут, и через минуту счётчик чист.
    #[test]
    fn giving_up_is_not_forever() {
        let mut watch = Watch::default();
        for _ in 0..=LIMIT {
            watch.step(true);
        }
        quiet(&mut watch, HEALTHY);
        assert_eq!(watch.step(true), Step::Raise);
    }
}
