//! Независимый контроллер постоянного Kill Switch (D-073, D-155, D-207).
//!
//! В новой модели (D-207) включённый Kill Switch блокирует выход в интернет постоянно —
//! без ядра, при ручном отключении VPN, при аварии, смене ядер, полном выходе из приложения
//! и после перезагрузки (на Linux через `systemd` + `nftables`). Единственное штатное
//! действие, возвращающее свободный интернет, — явное выключение Kill Switch.
//!
//! Состояние защиты (`ProtectionStatus`) живёт в единственном владельце и никогда не
//! выводится из наличия `kill_switch_backup` в базе: подтверждением служит живая проверка
//! правил ОС (`Firewall::verify`).

use std::sync::Mutex;

use serde::Serialize;
use tauri::AppHandle;

use crate::app::engine::Engine;
use crate::app::mode::Choice;
use crate::app::notice::{Notice, FIREWALL};
use crate::app::state::AppState;
use crate::app::status::Status;
use crate::core::EngineId;
use crate::error::{AppError, Result};
use crate::paths::Paths;
use crate::system::features::{Feature, Features};
use crate::system::killswitch::{
    Backup, Firewall, Policy, PolicyKind, ProtectionState, CORE_MARK, QD_MARK,
};
use crate::system::service_net::{ServiceNetwork, ServiceRoute};

const GUIDE: &str = include_str!("../../../KILLSWITCH.txt");

/// Снимок фактического состояния защиты для окна, шапки и трея (D-207).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionStatus {
    pub enabled: bool,
    pub state: ProtectionState,
    pub engine: Option<EngineId>,
    pub verified: bool,
    pub reboot_persistent: bool,
    pub needs_persistent_ack: bool,
    pub generation: u64,
    pub reason: Option<String>,
    pub allow_lan: bool,
    pub allow_qd_nodes: bool,
    pub allow_service_traffic: bool,
}

impl Default for ProtectionStatus {
    fn default() -> Self {
        Self {
            enabled: false,
            state: ProtectionState::Disabled,
            engine: None,
            verified: false,
            reboot_persistent: false,
            needs_persistent_ack: false,
            generation: 0,
            reason: None,
            allow_lan: true,
            allow_qd_nodes: true,
            allow_service_traffic: false,
        }
    }
}

impl ProtectionStatus {
    /// Действительно ли прямо сейчас подтверждена блокирующая или защитная политика ОС.
    pub fn is_enforcing(&self) -> bool {
        self.verified
            && matches!(
                self.state,
                ProtectionState::Blocked
                    | ProtectionState::Connecting
                    | ProtectionState::Protected
                    | ProtectionState::Switching
                    | ProtectionState::Recovering
            )
    }
}

#[derive(Debug, Clone, Default)]
struct Inner {
    status: ProtectionStatus,
    expected: Option<Policy>,
}

/// Единый владелец жизненного цикла Kill Switch.
#[derive(Default)]
pub struct KillSwitch {
    inner: Mutex<Inner>,
}

impl KillSwitch {
    /// Положить аварийную инструкцию `KILLSWITCH.txt` в корень каталога клиента.
    /// Пишется только если файла нет или его текст обновился.
    pub fn write_guide() -> std::io::Result<()> {
        Paths::ensure_root()?;
        let path = Paths::killswitch_guide();
        if std::fs::read_to_string(&path).ok().as_deref() == Some(GUIDE) {
            return Ok(());
        }
        std::fs::write(path, GUIDE)
    }

    /// Актуальное состояние защиты для `Status`, шапки и трея.
    pub fn status(&self, state: &AppState) -> ProtectionStatus {
        let settings = state.settings.get();
        let mut status = self.inner.lock().unwrap().status.clone();
        status.enabled = settings.kill_switch;
        status.allow_lan = settings.kill_switch_allow_lan;
        status.allow_qd_nodes = settings.kill_switch_allow_qd_nodes;
        status.allow_service_traffic = settings.kill_switch_allow_service_traffic;
        status.needs_persistent_ack = settings.kill_switch && !settings.kill_switch_persistent_ack;
        if !Features::has(Feature::KillSwitch) {
            status.state = ProtectionState::Unsupported;
            status.verified = false;
            status.reboot_persistent = false;
        }
        status
    }

    /// Должен ли выход из приложения предупреждать о сохраняющейся блокировке интернета.
    pub fn blocks_after_exit(&self, state: &AppState) -> bool {
        let settings = state.settings.get();
        settings.kill_switch
            && settings.kill_switch_persistent_ack
            && Features::has(Feature::KillSwitch)
    }

    /// Проверить совместимость цели (`engine` и текущего режима) с постоянным Kill Switch.
    pub fn check_compatibility(state: &AppState, engine: EngineId) -> Result<()> {
        if !Features::has(Feature::KillSwitch) {
            return Err(AppError::invalid(
                "Kill Switch не поддерживается на этой платформе",
            ));
        }
        match engine {
            EngineId::Mihomo => {
                if Choice::get(state) != Choice::Tun {
                    return Err(AppError::invalid(
                        "Kill Switch требует режим TUN. Переключитесь в TUN или выключите Kill Switch.",
                    ));
                }
            }
            EngineId::Qd => {
                #[cfg(not(target_os = "linux"))]
                return Err(AppError::invalid(
                    "Постоянный Kill Switch для QD на этой платформе пока недоступен до реализации WFP.",
                ));
                #[cfg(target_os = "linux")]
                if !Features::has(Feature::QdKillSwitch) {
                    return Err(AppError::invalid(
                        "Постоянный Kill Switch для QD недоступен на этой системе.",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Подготовка перед запуском ядра (`Phase::Start`, `When::Before`):
    /// ставит минимальную политику `Connecting` и проверяет её в ОС до спавна процесса.
    pub fn prepare_connect(&self, state: &AppState, engine: EngineId) -> Result<()> {
        let settings = state.settings.get();
        if !settings.kill_switch || !settings.kill_switch_persistent_ack {
            ServiceNetwork::set_policy(ProtectionState::Disabled, false, false);
            return Ok(());
        }
        Self::check_compatibility(state, engine)?;
        let service_cgroup = prepare_service_cgroup(
            ProtectionState::Connecting,
            settings.kill_switch_allow_service_traffic,
            false,
        );
        let policy = Policy {
            kind: state.engine(engine).kill_switch_connect_policy_kind(),
            allow_lan: settings.kill_switch_allow_lan,
            allow_qd_nodes: settings.kill_switch_allow_qd_nodes,
            service_cgroup,
        };
        let generation =
            self.begin_transition(ProtectionState::Connecting, Some(engine), &settings);
        if let Err(why) = self.apply_and_verify(
            state,
            &policy,
            ProtectionState::Connecting,
            Some(engine),
            generation,
        ) {
            // При неудаче не позволяем ядру стартовать; стараемся оставить систему в Blocked.
            let _ = self.enter_blocked_inner(state, Some(why.to_string()), true);
            return Err(why);
        }
        Ok(())
    }

    /// Переход к рабочей политике активного ядра (`Phase::Start`, `When::Before` после запуска).
    /// Ошибка применения или проверки отменяет старт — без ложного статуса защиты.
    pub fn protect_active(
        &self,
        state: &AppState,
        engine_id: EngineId,
        engine: &dyn Engine,
    ) -> Result<()> {
        let settings = state.settings.get();
        if !settings.kill_switch || !settings.kill_switch_persistent_ack {
            ServiceNetwork::set_policy(ProtectionState::Disabled, false, false);
            return Ok(());
        }
        let Some(kind) = engine.kill_switch_policy_kind() else {
            let reason = "Выбранный режим перехвата несовместим с постоянным Kill Switch";
            let _ = self.enter_blocked_inner(state, Some(reason.into()), true);
            return Err(AppError::invalid(reason));
        };
        // Переход в `Protected` закрывает прямой служебный воркер и переводит загрузки на VPN.
        ServiceNetwork::set_policy(
            ProtectionState::Protected,
            settings.kill_switch_allow_service_traffic,
            false,
        );
        let policy = Policy {
            kind,
            allow_lan: settings.kill_switch_allow_lan,
            allow_qd_nodes: settings.kill_switch_allow_qd_nodes,
            service_cgroup: None,
        };
        let generation =
            self.begin_transition(ProtectionState::Applying, Some(engine_id), &settings);
        if let Err(why) = self.apply_and_verify(
            state,
            &policy,
            ProtectionState::Protected,
            Some(engine_id),
            generation,
        ) {
            let _ = self.enter_blocked_inner(state, Some(why.to_string()), true);
            return Err(why);
        }
        Ok(())
    }

    /// Переходный замок перед перезапуском или переключением ядер (до остановки старого).
    pub fn hold_transition(&self, state: &AppState, target: EngineId) -> Result<()> {
        let settings = state.settings.get();
        if !settings.kill_switch || !settings.kill_switch_persistent_ack {
            return Ok(());
        }
        Self::check_compatibility(state, target)?;
        ServiceNetwork::set_policy(
            ProtectionState::Switching,
            settings.kill_switch_allow_service_traffic,
            false,
        );
        let (core, mark) = match target {
            EngineId::Mihomo => (state.mihomo.binary().display().to_string(), CORE_MARK),
            EngineId::Qd => (state.qd.binary().display().to_string(), QD_MARK),
        };
        let policy = Policy {
            kind: PolicyKind::Transition { core, mark },
            allow_lan: settings.kill_switch_allow_lan,
            allow_qd_nodes: settings.kill_switch_allow_qd_nodes,
            service_cgroup: None,
        };
        let generation = self.begin_transition(ProtectionState::Switching, Some(target), &settings);
        self.apply_and_verify(
            state,
            &policy,
            ProtectionState::Switching,
            Some(target),
            generation,
        )
    }

    /// Переход в базовую блокировку `Blocked` (отключение VPN, авария).
    pub fn enter_blocked(&self, state: &AppState) -> Result<()> {
        let settings = state.settings.get();
        if !settings.kill_switch || !settings.kill_switch_persistent_ack {
            ServiceNetwork::set_policy(ProtectionState::Disabled, false, false);
            return Ok(());
        }
        self.enter_blocked_inner(state, None, true)
    }

    /// Переход в строгую базовую блокировку `Blocked` при выходе из приложения:
    /// временное исключение служебного воркера снимается полностью (T-215, T-218).
    pub fn enter_blocked_for_exit(&self, state: &AppState) -> Result<()> {
        ServiceNetwork::shutdown();
        let settings = state.settings.get();
        if !settings.kill_switch || !settings.kill_switch_persistent_ack {
            return Ok(());
        }
        self.enter_blocked_inner(state, None, false)
    }

    fn enter_blocked_inner(
        &self,
        state: &AppState,
        reason: Option<String>,
        allow_service: bool,
    ) -> Result<()> {
        let settings = state.settings.get();
        let service_cgroup = if allow_service {
            prepare_service_cgroup(
                ProtectionState::Blocked,
                settings.kill_switch_allow_service_traffic,
                false,
            )
        } else {
            ServiceNetwork::set_policy(ProtectionState::Blocked, false, false);
            None
        };
        let policy = Policy::blocked_with_service(
            settings.kill_switch_allow_lan,
            settings.kill_switch_allow_qd_nodes,
            service_cgroup,
        );
        if reason.is_none() {
            let inner = self.inner.lock().unwrap();
            if inner.status.state == ProtectionState::Blocked
                && inner.status.verified
                && inner.expected.as_ref() == Some(&policy)
            {
                return Ok(());
            }
        }
        let generation = self.begin_transition(ProtectionState::Applying, None, &settings);
        let res = self.apply_and_verify(state, &policy, ProtectionState::Blocked, None, generation);
        if res.is_ok() {
            if let Some(reason) = reason {
                let mut inner = self.inner.lock().unwrap();
                if inner.status.generation == generation {
                    inner.status.reason = Some(reason);
                }
            }
        }
        res
    }

    /// Потеря туннеля или восстановление ядра: немедленно отзываем временные разрешения
    /// активной сессии (включая IP нод QD) и ставим базовую блокировку `Recovering`.
    /// Служебный прямой доступ разрешается только после подтверждения потери туннеля (T-215).
    pub fn enter_recovering(&self, state: &AppState, engine: EngineId, reason: &str) {
        let settings = state.settings.get();
        if !settings.kill_switch || !settings.kill_switch_persistent_ack {
            return;
        }
        let tunnel_lost = !state.engine(engine).state().on;
        let service_cgroup = prepare_service_cgroup(
            ProtectionState::Recovering,
            settings.kill_switch_allow_service_traffic,
            tunnel_lost,
        );
        let policy = Policy::blocked_with_service(
            settings.kill_switch_allow_lan,
            settings.kill_switch_allow_qd_nodes,
            service_cgroup,
        );
        let generation =
            self.begin_transition(ProtectionState::Recovering, Some(engine), &settings);
        match self.apply_and_verify(
            state,
            &policy,
            ProtectionState::Recovering,
            Some(engine),
            generation,
        ) {
            Ok(()) => {
                let mut inner = self.inner.lock().unwrap();
                if inner.status.generation == generation {
                    inner.status.reason = Some(reason.to_string());
                }
            }
            Err(why) => {
                state.note(
                    "error",
                    &format!("не удалось удержать блокировку при сбое: {why}"),
                );
            }
        }
    }

    /// Сверка при старте приложения (async, после показа окна):
    /// - если Kill Switch выключен — снимает только оставшийся снимок (не трогает чужой firewall);
    /// - если включён, но ещё не подтверждён переход к постоянному режиму (`needs_persistent_ack`) —
    ///   не снимает молча возможную защиту и не ставит автозагрузку блокировки до решения пользователя;
    /// - если включён и подтверждён — проверяет ОС и при необходимости ставит `Blocked`.
    pub async fn reconcile_on_boot(&self, app: &AppHandle, state: &AppState) -> Result<()> {
        let _transition = state.connection.lock().await;
        let settings = state.settings.get();
        if !Features::has(Feature::KillSwitch) {
            self.set_state(
                ProtectionState::Unsupported,
                None,
                false,
                false,
                Some("Kill Switch не поддерживается на этой системе".into()),
                &settings,
            );
            state.connection.shown(app, state);
            return Ok(());
        }
        if !settings.kill_switch {
            let res = self.release_stale(state);
            ServiceNetwork::set_policy(ProtectionState::Disabled, false, false);
            self.set_state(
                ProtectionState::Disabled,
                None,
                false,
                false,
                None,
                &settings,
            );
            state.notices.set(FIREWALL, None);
            state.connection.shown(app, state);
            return res;
        }
        if !settings.kill_switch_persistent_ack {
            ServiceNetwork::set_policy(ProtectionState::Degraded, false, false);
            // Миграция с прежней версии: не включаем постоянную блокировку после выхода/перезагрузки
            // молча и не снимаем уже стоящие правила без явного выбора пользователя.
            let (verified, reboot_persistent, reason) =
                if settings.kill_switch_backup.is_some() && Firewall::can_verify_without_prompt() {
                    let blocked = Policy::blocked(
                        settings.kill_switch_allow_lan,
                        settings.kill_switch_allow_qd_nodes,
                    );
                    match Firewall::verify(&blocked) {
                        Ok(out) => (
                            out.verified,
                            out.reboot_persistent,
                            Some("Подтвердите переход к постоянному Kill Switch".into()),
                        ),
                        Err(why) => (false, false, Some(why.to_string())),
                    }
                } else {
                    (
                        false,
                        false,
                        Some("Подтвердите переход к постоянному Kill Switch".into()),
                    )
                };
            self.set_state(
                ProtectionState::Degraded,
                None,
                verified,
                reboot_persistent,
                reason,
                &settings,
            );
            state.connection.shown(app, state);
            return Ok(());
        }

        // Если служебные соединения запрещены, и загрузочная политика уже точно совпадает
        // с базовой `Blocked` — лишний вызов apply не нужен.
        if !settings.kill_switch_allow_service_traffic && Firewall::can_verify_without_prompt() {
            let blocked = Policy::blocked(
                settings.kill_switch_allow_lan,
                settings.kill_switch_allow_qd_nodes,
            );
            if let Ok(outcome) = Firewall::verify(&blocked) {
                if outcome.verified {
                    ServiceNetwork::set_policy(ProtectionState::Blocked, false, false);
                    let generation = self.next_generation();
                    {
                        let mut inner = self.inner.lock().unwrap();
                        inner.expected = Some(blocked);
                        inner.status = ProtectionStatus {
                            enabled: true,
                            state: ProtectionState::Blocked,
                            engine: None,
                            verified: true,
                            reboot_persistent: outcome.reboot_persistent,
                            needs_persistent_ack: false,
                            generation,
                            reason: None,
                            allow_lan: settings.kill_switch_allow_lan,
                            allow_qd_nodes: settings.kill_switch_allow_qd_nodes,
                            allow_service_traffic: false,
                        };
                    }
                    state.notices.set(FIREWALL, None);
                    crate::app::leftovers::Leftovers::mark(state);
                    state.connection.shown(app, state);
                    return Ok(());
                }
            }
        }
        let res = self.enter_blocked_inner(state, None, true);
        state.connection.shown(app, state);
        res
    }

    /// Периодическая живая проверка правил ОС (без диалога пароля).
    pub async fn periodic_verify(&self, state: &AppState) -> Result<()> {
        let settings = state.settings.get();
        if !settings.kill_switch || !settings.kill_switch_persistent_ack {
            state.notices.set(FIREWALL, None);
            return Ok(());
        }
        if !Firewall::can_verify_without_prompt() {
            return Ok(());
        }
        let _transition = state.connection.lock().await;
        self.verify_locked(state, true)
    }

    /// Явная проверка по кнопке «Проверить снова».
    pub async fn verify_now(&self, app: &AppHandle, state: &AppState) -> Result<Status> {
        let _transition = state.connection.lock().await;
        let settings = state.settings.get();
        if settings.kill_switch && settings.kill_switch_persistent_ack {
            Firewall::invalidate_verify_cache();
            self.verify_locked(state, true)?;
        }
        Ok(state.connection.shown(app, state))
    }

    fn verify_locked(&self, state: &AppState, try_repair: bool) -> Result<()> {
        let settings = state.settings.get();
        let (mut expected, target_state, engine, generation) = {
            let inner = self.inner.lock().unwrap();
            let policy = inner.expected.clone().unwrap_or_else(|| {
                Policy::blocked(
                    settings.kill_switch_allow_lan,
                    settings.kill_switch_allow_qd_nodes,
                )
            });
            let next_state = match inner.status.state {
                ProtectionState::Protected => ProtectionState::Protected,
                ProtectionState::Connecting => ProtectionState::Connecting,
                ProtectionState::Switching => ProtectionState::Switching,
                ProtectionState::Recovering => ProtectionState::Recovering,
                _ => ProtectionState::Blocked,
            };
            (
                policy,
                next_state,
                inner.status.engine,
                inner.status.generation,
            )
        };

        // Если изолированный служебный воркер завершился/упал, снимаем его cgroup из ожидаемой
        // и фактической политики ОС, не оставляя устаревшего исключения (T-215).
        if expected.service_cgroup.is_some()
            && ServiceNetwork::active_direct_cgroup() != expected.service_cgroup
        {
            expected.service_cgroup = None;
            if try_repair
                && self
                    .apply_and_verify(state, &expected, target_state, engine, generation)
                    .is_ok()
            {
                return Ok(());
            }
        }

        let outcome = Firewall::verify(&expected)?;
        if outcome.verified {
            let mut inner = self.inner.lock().unwrap();
            if inner.status.generation == generation {
                inner.status.state = target_state;
                inner.status.verified = true;
                inner.status.reboot_persistent = outcome.reboot_persistent;
                inner.status.reason = None;
            }
            state.notices.set(FIREWALL, None);
            return Ok(());
        }

        let detail = outcome
            .detail
            .clone()
            .unwrap_or_else(|| "Правила Kill Switch не соответствуют ожидаемой политике".into());
        if try_repair {
            state.note(
                "warning",
                &format!("нарушение Kill Switch: {detail} — попытка восстановления"),
            );
            if self
                .apply_and_verify(state, &expected, target_state, engine, generation)
                .is_ok()
            {
                return Ok(());
            }
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.status.generation == generation {
            inner.status.state = ProtectionState::Degraded;
            inner.status.verified = false;
            inner.status.reboot_persistent = false;
            inner.status.reason = Some(detail.clone());
        }
        state.notices.set(
            FIREWALL,
            Some(Notice::plain(format!(
                "Нарушена защита Kill Switch: {detail}"
            ))),
        );
        Ok(())
    }

    /// Снять только оставшийся снимок (когда пользовательский тумблер выключен).
    pub fn release_stale(&self, state: &AppState) -> Result<()> {
        let Some(backup) = state.settings.get().kill_switch_backup else {
            return Ok(());
        };
        Firewall::release(&backup)?;
        remember(state, None)
    }

    /// Явное выключение Kill Switch и полное снятие собственной блокировки.
    /// Возвращает ошибку, если ОС не подтвердила снятие.
    pub fn release_and_disable(&self, state: &AppState) -> Result<()> {
        ServiceNetwork::shutdown();
        let backup = state.settings.get().kill_switch_backup.unwrap_or_default();
        if let Err(why) = Firewall::release(&backup) {
            let settings = state.settings.get();
            ServiceNetwork::set_policy(ProtectionState::Degraded, false, false);
            self.set_state(
                ProtectionState::Degraded,
                None,
                false,
                false,
                Some(format!("Не удалось снять блокировку: {why}")),
                &settings,
            );
            state.notices.set(
                FIREWALL,
                Some(Notice::plain(format!(
                    "Не удалось снять Kill Switch: {why}. Повторите попытку или выполните umiray --killswitch-off."
                ))),
            );
            return Err(why);
        }
        ServiceNetwork::set_policy(ProtectionState::Disabled, false, false);
        state.settings.update(|settings| {
            settings.kill_switch = false;
            settings.kill_switch_backup = None;
        })?;
        crate::app::leftovers::Leftovers::mark(state);
        {
            let mut inner = self.inner.lock().unwrap();
            inner.expected = None;
            inner.status.enabled = false;
            inner.status.state = ProtectionState::Disabled;
            inner.status.engine = None;
            inner.status.verified = false;
            inner.status.reboot_persistent = false;
            inner.status.needs_persistent_ack = false;
            inner.status.reason = None;
            inner.status.generation += 1;
        }
        state.notices.set(FIREWALL, None);
        Ok(())
    }

    /// Тумблер Kill Switch (D-073, D-207):
    /// - включение всегда требует подтверждённой постоянной модели (`persistent_ack = true`),
    ///   проверяет совместимость режима/ядра и немедленно применяет+проверяет политику в ОС;
    /// - выключение снимает блокировку, удаляет автозагрузку на Linux и проверяет результат.
    pub async fn set(&self, app: &AppHandle, state: &AppState, on: bool) -> Result<Status> {
        let _transition = state.connection.lock().await;
        if !on {
            self.release_and_disable(state)?;
            return Ok(state.connection.shown(app, state));
        }

        let target_engine = state
            .running()
            .map(|(id, _)| id)
            .unwrap_or_else(|| state.settings.get().engine);
        Self::check_compatibility(state, target_engine)?;

        let (kind, target_state, active_engine) = match state.running() {
            Some((id, _)) => match state.engine(id).kill_switch_policy_kind() {
                Some(kind) => (kind, ProtectionState::Protected, Some(id)),
                None => {
                    return Err(AppError::invalid(
                        "Текущий режим перехвата несовместим с постоянным Kill Switch",
                    ));
                }
            },
            None => (PolicyKind::Blocked, ProtectionState::Blocked, None),
        };

        let settings = state.settings.get();
        let service_cgroup = if target_state == ProtectionState::Blocked {
            prepare_service_cgroup(
                ProtectionState::Blocked,
                settings.kill_switch_allow_service_traffic,
                false,
            )
        } else {
            ServiceNetwork::set_policy(
                target_state,
                settings.kill_switch_allow_service_traffic,
                false,
            );
            None
        };
        let policy = Policy {
            kind,
            allow_lan: settings.kill_switch_allow_lan,
            allow_qd_nodes: settings.kill_switch_allow_qd_nodes,
            service_cgroup,
        };
        let generation = self.begin_transition(ProtectionState::Applying, active_engine, &settings);

        // Записываем снимок до изменения правил ОС (если он ещё не сохранён).
        let backup = settings.kill_switch_backup.clone().unwrap_or(Backup {
            profiles: Firewall::profiles()?,
            allowed: None,
            policy: Some(policy.clone()),
        });
        remember(state, Some(backup.clone()))?;

        if let Err(why) =
            self.apply_and_verify(state, &policy, target_state, active_engine, generation)
        {
            // Если Kill Switch был выключен до этого нажатия — честно откатываем.
            if !settings.kill_switch {
                let _ = Firewall::release(&backup);
                let _ = remember(state, None);
                self.set_state(
                    ProtectionState::Disabled,
                    None,
                    false,
                    false,
                    Some(why.to_string()),
                    &settings,
                );
            }
            return Err(why);
        }

        state.settings.update(|s| {
            s.kill_switch = true;
            s.kill_switch_persistent_ack = true;
        })?;
        crate::app::leftovers::Leftovers::mark(state);
        Ok(state.connection.shown(app, state))
    }

    /// Обновить опции разрешений (`LAN`, `QD node access` и служебные соединения umiray)
    /// и немедленно переприменить политику с откатом при ошибке ОС (T-217).
    pub async fn set_options(
        &self,
        app: &AppHandle,
        state: &AppState,
        allow_lan: bool,
        allow_qd_nodes: bool,
        allow_service_traffic: bool,
    ) -> Result<Status> {
        let _transition = state.connection.lock().await;
        let prev = state.settings.get();
        state.settings.update(|s| {
            s.kill_switch_allow_lan = allow_lan;
            s.kill_switch_allow_qd_nodes = allow_qd_nodes;
            s.kill_switch_allow_service_traffic = allow_service_traffic;
        })?;

        if !prev.kill_switch || !prev.kill_switch_persistent_ack {
            ServiceNetwork::set_policy(ProtectionState::Disabled, allow_service_traffic, false);
            return Ok(state.connection.shown(app, state));
        }

        let (kind, target_state, engine_id) = match state.running() {
            Some((id, _)) => match state.engine(id).kill_switch_policy_kind() {
                Some(kind) => (kind, ProtectionState::Protected, Some(id)),
                None => (PolicyKind::Blocked, ProtectionState::Blocked, None),
            },
            None => (PolicyKind::Blocked, ProtectionState::Blocked, None),
        };
        let service_cgroup = if target_state == ProtectionState::Blocked {
            prepare_service_cgroup(ProtectionState::Blocked, allow_service_traffic, false)
        } else {
            ServiceNetwork::set_policy(target_state, allow_service_traffic, false);
            None
        };
        let policy = Policy {
            kind,
            allow_lan,
            allow_qd_nodes,
            service_cgroup,
        };
        let settings = state.settings.get();
        let generation = self.begin_transition(ProtectionState::Applying, engine_id, &settings);
        if let Err(why) = self.apply_and_verify(state, &policy, target_state, engine_id, generation)
        {
            // Откатываем настройку, чтобы UI не врал о новых разрешениях.
            let _ = state.settings.update(|s| {
                s.kill_switch_allow_lan = prev.kill_switch_allow_lan;
                s.kill_switch_allow_qd_nodes = prev.kill_switch_allow_qd_nodes;
                s.kill_switch_allow_service_traffic = prev.kill_switch_allow_service_traffic;
            });
            ServiceNetwork::set_policy(target_state, prev.kill_switch_allow_service_traffic, false);
            return Err(why);
        }
        Ok(state.connection.shown(app, state))
    }

    fn next_generation(&self) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        inner.status.generation += 1;
        inner.status.generation
    }

    fn begin_transition(
        &self,
        state_kind: ProtectionState,
        engine: Option<EngineId>,
        settings: &crate::app::settings::Settings,
    ) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        inner.status.generation += 1;
        let generation = inner.status.generation;
        inner.status.enabled = settings.kill_switch;
        inner.status.state = state_kind;
        inner.status.engine = engine;
        inner.status.allow_lan = settings.kill_switch_allow_lan;
        inner.status.allow_qd_nodes = settings.kill_switch_allow_qd_nodes;
        inner.status.allow_service_traffic = settings.kill_switch_allow_service_traffic;
        inner.status.reason = None;
        generation
    }

    fn set_state(
        &self,
        state_kind: ProtectionState,
        engine: Option<EngineId>,
        verified: bool,
        reboot_persistent: bool,
        reason: Option<String>,
        settings: &crate::app::settings::Settings,
    ) {
        let mut inner = self.inner.lock().unwrap();
        inner.status.generation += 1;
        inner.status.enabled = settings.kill_switch;
        inner.status.state = state_kind;
        inner.status.engine = engine;
        inner.status.verified = verified;
        inner.status.reboot_persistent = reboot_persistent;
        inner.status.needs_persistent_ack =
            settings.kill_switch && !settings.kill_switch_persistent_ack;
        inner.status.reason = reason;
        inner.status.allow_lan = settings.kill_switch_allow_lan;
        inner.status.allow_qd_nodes = settings.kill_switch_allow_qd_nodes;
        inner.status.allow_service_traffic = settings.kill_switch_allow_service_traffic;
    }

    fn apply_and_verify(
        &self,
        state: &AppState,
        policy: &Policy,
        ok_state: ProtectionState,
        engine: Option<EngineId>,
        generation: u64,
    ) -> Result<()> {
        let settings = state.settings.get();
        let mut backup = settings.kill_switch_backup.unwrap_or(Backup {
            profiles: Firewall::profiles()?,
            allowed: None,
            policy: None,
        });
        backup.policy = Some(policy.clone());
        // Сохраняем снимок до изменения ОС: так восстановление знает, что политика наша.
        remember(state, Some(backup))?;

        if let Err(why) = Firewall::apply(policy) {
            self.mark_degraded(state, generation, &why.to_string());
            return Err(why);
        }
        let outcome = match Firewall::verify(policy) {
            Ok(outcome) => outcome,
            Err(why) => {
                self.mark_degraded(state, generation, &why.to_string());
                return Err(why);
            }
        };
        if !outcome.verified {
            let detail = outcome
                .detail
                .unwrap_or_else(|| "ОС не подтвердила правила Kill Switch".into());
            self.mark_degraded(state, generation, &detail);
            return Err(AppError::io(detail));
        }

        let mut inner = self.inner.lock().unwrap();
        if inner.status.generation != generation {
            return Ok(());
        }
        inner.expected = Some(policy.clone());
        inner.status.state = ok_state;
        inner.status.engine = engine;
        inner.status.verified = true;
        inner.status.reboot_persistent = outcome.reboot_persistent;
        inner.status.needs_persistent_ack = false;
        inner.status.reason = None;
        state.notices.set(FIREWALL, None);
        Ok(())
    }

    fn mark_degraded(&self, state: &AppState, generation: u64, detail: &str) {
        ServiceNetwork::set_policy(ProtectionState::Degraded, false, false);
        let mut inner = self.inner.lock().unwrap();
        if inner.status.generation == generation {
            inner.status.state = ProtectionState::Degraded;
            inner.status.verified = false;
            inner.status.reboot_persistent = false;
            inner.status.reason = Some(detail.to_string());
        }
        state.notices.set(
            FIREWALL,
            Some(Notice::plain(format!(
                "Не удалось подтвердить Kill Switch: {detail}"
            ))),
        );
    }
}

/// Подготовить маршрут `ServiceNetwork` и (на Linux в `DirectIsolated`) получить cgroup v2
/// изолированного воркера. При любой ошибке воркера возвращаем `None` (fail-closed).
fn prepare_service_cgroup(
    state_kind: ProtectionState,
    allow_service_traffic: bool,
    tunnel_lost_confirmed: bool,
) -> Option<String> {
    let route =
        ServiceNetwork::set_policy(state_kind, allow_service_traffic, tunnel_lost_confirmed);
    if route != ServiceRoute::DirectIsolated {
        return None;
    }
    #[cfg(target_os = "linux")]
    match ServiceNetwork::ensure_direct_cgroup() {
        Ok(cg) => cg,
        Err(why) => {
            eprintln!("service-net · изолированный воркер недоступен (fail-closed): {why}");
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    None
}

/// Записать снимок исходного состояния брандмауэра (не является признаком активной защиты).
fn remember(state: &AppState, backup: Option<Backup>) -> Result<()> {
    state
        .settings
        .update(|settings| settings.kill_switch_backup = backup)?;
    crate::app::leftovers::Leftovers::mark(state);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforcing_requires_live_verification_not_backup() {
        let mut status = ProtectionStatus::default();
        assert!(!status.is_enforcing());
        status.enabled = true;
        status.state = ProtectionState::Blocked;
        assert!(
            !status.is_enforcing(),
            "без verified защита не считается активной"
        );
        status.verified = true;
        assert!(status.is_enforcing());
        status.state = ProtectionState::Degraded;
        assert!(!status.is_enforcing());
    }

    #[test]
    fn generation_monotonicity_rejects_stale_updates() {
        let _sandbox = crate::paths::Sandbox::new("ks-generation");
        let ks = KillSwitch::default();
        let settings = crate::app::settings::Settings {
            kill_switch: true,
            kill_switch_persistent_ack: true,
            ..Default::default()
        };
        let gen1 = ks.begin_transition(ProtectionState::Connecting, Some(EngineId::Qd), &settings);
        let gen2 = ks.begin_transition(
            ProtectionState::Switching,
            Some(EngineId::Mihomo),
            &settings,
        );
        assert!(gen2 > gen1);
        ks.inner.lock().unwrap().status.verified = true;
        // Устаревшее поколение не перетирает состояние нового.
        ks.mark_degraded(&AppState::new(), gen1, "stale");
        let inner = ks.inner.lock().unwrap();
        assert_eq!(inner.status.generation, gen2);
        assert_eq!(inner.status.state, ProtectionState::Switching);
        assert!(inner.status.verified);
    }

    #[test]
    fn legacy_enabled_without_ack_sets_needs_persistent_ack() {
        let _sandbox = crate::paths::Sandbox::new("ks-legacy-ack");
        let state = AppState::new();
        state
            .settings
            .update(|s| {
                s.kill_switch = true;
                s.kill_switch_persistent_ack = false;
            })
            .unwrap();
        let status = state.kill_switch.status(&state);
        assert!(status.enabled);
        assert!(status.needs_persistent_ack);
        assert!(!state.kill_switch.blocks_after_exit(&state));
        assert!(!status.is_enforcing());
    }

    #[test]
    fn enter_blocked_is_idempotent_when_already_verified() {
        let _sandbox = crate::paths::Sandbox::new("ks-blocked-idemp");
        let state = AppState::new();
        state
            .settings
            .update(|s| {
                s.kill_switch = true;
                s.kill_switch_persistent_ack = true;
                s.kill_switch_allow_lan = true;
                s.kill_switch_allow_qd_nodes = true;
            })
            .unwrap();
        let policy = Policy::blocked(true, true);
        {
            let mut inner = state.kill_switch.inner.lock().unwrap();
            inner.expected = Some(policy);
            inner.status.state = ProtectionState::Blocked;
            inner.status.verified = true;
            inner.status.generation = 7;
        }
        state.kill_switch.enter_blocked(&state).unwrap();
        let inner = state.kill_switch.inner.lock().unwrap();
        assert_eq!(
            inner.status.generation, 7,
            "повторный enter_blocked не меняет поколение"
        );
    }

    #[test]
    fn emergency_guide_is_written_to_client_root_for_all_platforms() {
        let _sandbox = crate::paths::Sandbox::new("killswitch-guide");
        KillSwitch::write_guide().expect("инструкция пишется в корень каталога клиента");
        let text = std::fs::read_to_string(Paths::killswitch_guide()).unwrap();
        assert!(text.contains("--killswitch-off"));
        assert!(text.contains("Set-NetFirewallProfile"));
        assert!(text.contains("nft delete table inet umiray"));
        assert!(text.contains("pfctl -a com.umiray -F all"));
    }
}
