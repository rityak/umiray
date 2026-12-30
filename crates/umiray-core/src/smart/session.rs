//! Управление сессией, переходами, подтверждением, откатом и наблюдением за зависанием (`umiray-core::smart::session`).
//!
//! Конечный автомат `SmartEngine`:
//! - принимает явные события (`SmartEvent`) и монотонное время (`now_ms`);
//! - возвращает детерминированный список команд (`Vec<SmartCommand>`);
//! - гарантирует одинаковые решения при запуске из окна и из фоновой службы без WebView.

use crate::smart::history::ObservationHistory;
use crate::smart::passive_observer::PassiveObserver;
use crate::smart::policy::{
    allows_auto_switch, allows_background_checks, allows_progress_watcher, allows_winner_speed,
    classify_observation, compute_backoff_ms, compute_policy, effective_depth, is_network_ready,
    smart_node_allowed, ACTIVE_TX_PROGRESS_THRESHOLD_BYTES, FAILOVER_COOLDOWN_MS, MAX_SLOW_256K_MS,
    MAX_SLOW_TRANSFER_MS, PING_TIMEOUT_MS, SERVICE_TIMEOUT_MS, STALL_IDLE_MS,
    STALL_WATCH_CONSECUTIVE_TICKS, TRANSFER_64K_BYTES,
};
use crate::smart::progress::{HealthyRoute, PartialProgress};
use crate::smart::selection::{
    build_candidate_queue, evaluate_node, rank_evaluations, NodeEvaluation,
};
use crate::smart::types::{
    experiment_pair_variant, EffectiveCheckDepth, NetworkKind, NetworkState, NodeDescriptor,
    ProbeObservation, ProbeOutcome, ProbeTarget, SelectionTrigger, ServiceKind, SmartCommand,
    SmartDecisionSummary, SmartEvent, SmartSettings, SmartStateView, TrafficCounters,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const ACTIVE_CONFIRM_DELAY_MS: u64 = 3_000;
const PARTIAL_RECHECK_MS: u64 = 300_000;
const OPTIONAL_SERVICE_WINDOW_MS: u64 = 12_000;
const PROBE_RESULT_GRACE_MS: u64 = 2_000;
const EXECUTOR_TIMEOUT_MS: u64 = 15_000;
const ROLLBACK_TIMEOUT_MS: u64 = 45_000;
const ACCOUNTING_WINDOW_MS: u64 = 3_600_000;

#[derive(Debug, Clone)]
struct PendingProbe {
    session_gen: u64,
    network_gen: u64,
    run_id: u64,
    node: NodeDescriptor,
    target: ProbeTarget,
    issued_at_ms: u64,
    experiment_pair: bool,
    checks_active_route: bool,
}

impl PendingProbe {
    fn matches(&self, obs: &ProbeObservation, verify: bool) -> bool {
        self.session_gen == obs.session_gen
            && self.network_gen == obs.network_gen
            && self.run_id == obs.run_id
            && self.node.id == obs.node_id
            && self.node.revision == obs.node_revision
            && self.target == obs.target
            && verify == (self.target == ProbeTarget::VerifyActiveRoute)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunMode {
    StartupOrRefresh,
    BackgroundFailover,
}

#[derive(Debug, Clone)]
enum Phase {
    Idle,
    /// Пока нет кандидатов с завершённой короткой пробой.
    PingOrdering {
        queue: VecDeque<NodeDescriptor>,
        run_id: u64,
        trigger: SelectionTrigger,
        depth: EffectiveCheckDepth,
    },
    /// Последовательная проверка контрольной передачи 64 КиБ по очереди кандидатов.
    ProbingTransfer {
        run_id: u64,
        mode: RunMode,
        trigger: SelectionTrigger,
        depth: EffectiveCheckDepth,
        queue: VecDeque<NodeDescriptor>,
    },
    /// Усиленный режим: проверка сервисов и/или 256 КиБ для финалистов.
    EnhancedChecks {
        run_id: u64,
        mode: RunMode,
        depth: EffectiveCheckDepth,
        pending_probes: VecDeque<(NodeDescriptor, ProbeTarget)>,
        service_deadline_ms: Option<u64>,
        remaining_queue: VecDeque<NodeDescriptor>,
    },
    /// Вторая контрольная проверка 64 КиБ для резервного кандидата перед автосменой.
    ConfirmingCandidate {
        run_id: u64,
        mode: RunMode,
        depth: EffectiveCheckDepth,
        trigger: SelectionTrigger,
        candidate: NodeDescriptor,
        remaining_queue: VecDeque<NodeDescriptor>,
    },
    /// Применение выбранного узла на `smart_auto`.
    ApplyingSwitch {
        run_id: u64,
        candidate: NodeDescriptor,
        previous_id: Option<String>,
        reason: String,
    },
    /// Независимая проверка рабочего маршрута после смены.
    VerifyingSwitch {
        run_id: u64,
        candidate_id: String,
        previous_id: Option<String>,
        reason: String,
    },
    /// Сохранение нового выбора с проверкой ревизии профиля.
    PersistingSwitch {
        run_id: u64,
        candidate_id: String,
        previous_id: Option<String>,
        reason: String,
    },
    /// Измерение после фиксации решения. Отказ не влияет на маршрутизацию.
    MeasuringWinner {
        run_id: u64,
    },
    /// Откат к предыдущему выходу при провале проверки или конфликте ревизии.
    RollingBack {
        run_id: u64,
        to_node_id: String,
        reason: String,
    },
}

impl Phase {
    fn name(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::MeasuringWinner { .. } => "measuring_winner",
            Self::PingOrdering { .. } => "ping_ordering",
            Self::ProbingTransfer { .. } => "probing_transfer",
            Self::EnhancedChecks { .. } => "enhanced_checks",
            Self::ConfirmingCandidate { .. } => "confirming_candidate",
            Self::ApplyingSwitch { .. } => "applying_switch",
            Self::VerifyingSwitch { .. } => "verifying_switch",
            Self::PersistingSwitch { .. } => "persisting_switch",
            Self::RollingBack { .. } => "rolling_back",
        }
    }

    fn label_ru(&self) -> &'static str {
        match self {
            Self::Idle => "",
            Self::MeasuringWinner { .. } => "скорость выбранного сервера · 4 МиБ…",
            Self::PingOrdering { .. } => "оценка очерёдности…",
            Self::ProbingTransfer { .. } => "проверка передачи 64 КиБ…",
            Self::EnhancedChecks { .. } => "проверка финалистов…",
            Self::ConfirmingCandidate { .. } => "подтверждение кандидата…",
            Self::ApplyingSwitch { .. } => "переключение сервера…",
            Self::VerifyingSwitch { .. } => "проверка рабочего маршрута…",
            Self::PersistingSwitch { .. } => "сохранение выбора…",
            Self::RollingBack { .. } => "откат к прежнему серверу…",
        }
    }

    fn run_id(&self) -> Option<u64> {
        match self {
            Self::Idle => None,
            Self::MeasuringWinner { run_id }
            | Self::PingOrdering { run_id, .. }
            | Self::ProbingTransfer { run_id, .. }
            | Self::EnhancedChecks { run_id, .. }
            | Self::ConfirmingCandidate { run_id, .. }
            | Self::ApplyingSwitch { run_id, .. }
            | Self::VerifyingSwitch { run_id, .. }
            | Self::PersistingSwitch { run_id, .. }
            | Self::RollingBack { run_id, .. } => Some(*run_id),
        }
    }
}

/// Самостоятельный экземпляр модуля Smart.
#[derive(Debug, Clone)]
pub struct SmartEngine {
    settings: SmartSettings,
    network: NetworkState,
    nodes: Vec<NodeDescriptor>,
    active_node_id: Option<String>,
    profile_revision: u64,
    connected: bool,
    manual_mode: bool,
    session_gen: u64,
    next_run_id: u64,
    next_attempt_id: u64,
    phase: Phase,
    phase_deadline_ms: u64,
    startup_limit_ms: Option<u64>,
    startup_deadline_ms: Option<u64>,
    // Первый резерв подтверждён, оставшиеся пробы выполняются с низким приоритетом.
    discovery_ready: bool,
    // Очередь сохраняется до подтверждения и фиксации нового рабочего маршрута.
    discovery_queue: VecDeque<NodeDescriptor>,
    optional_service_deadline_ms: Option<u64>,
    run_profile_revision: u64,
    run_trigger: Option<SelectionTrigger>,
    checked_nodes: BTreeSet<String>,
    finalists: BTreeSet<String>,
    ping_backlog: VecDeque<NodeDescriptor>,
    extended_nodes: BTreeSet<String>,
    last_failed_attempts: BTreeMap<String, u64>,
    budget_limited: bool,
    require_extended: bool,
    pending_probes: BTreeMap<u64, PendingProbe>,
    history: ObservationHistory,
    startup_transfer: Option<(u64, ProbeObservation)>,
    recovered_initial_route: bool,
    consecutive_active_failures: u8,
    mass_failure_streak: u8,
    cooldown_until_ms: u64,
    backoff_until_ms: u64,
    next_retry_id: u64,
    retry: Option<(u64, u64, SelectionTrigger)>,
    progress_watch_enabled: bool,
    passive_observer: PassiveObserver,
    partial_progress: PartialProgress,
    healthy_route: HealthyRoute,
    next_partial_check_ms: u64,
    slow_active_bulk: bool,
    last_counters: Option<TrafficCounters>,
    stalled_traffic_ticks: u8,
    #[cfg(test)]
    pub(super) observe_stalls_only: bool,
    outstanding_traffic: bool,
    last_decision: SmartDecisionSummary,
}

impl Default for SmartEngine {
    fn default() -> Self {
        Self::new(SmartSettings::default())
    }
}

impl SmartEngine {
    pub fn new(settings: SmartSettings) -> Self {
        Self {
            settings: settings.normalized(),
            network: NetworkState::default(),
            nodes: Vec::new(),
            active_node_id: None,
            profile_revision: 1,
            connected: false,
            manual_mode: false,
            session_gen: 0,
            next_run_id: 1,
            next_attempt_id: 1,
            phase: Phase::Idle,
            phase_deadline_ms: 0,
            startup_limit_ms: match option_env!("UMIRAY_SMART_STARTUP_WINDOW")
                .filter(|_| cfg!(debug_assertions))
            {
                Some("15") => Some(15_000),
                Some("30") => Some(30_000),
                Some("off") => None,
                _ => Some(30_000),
            },
            startup_deadline_ms: None,
            discovery_ready: false,
            discovery_queue: VecDeque::new(),
            optional_service_deadline_ms: None,
            run_profile_revision: 0,
            run_trigger: None,
            checked_nodes: BTreeSet::new(),
            finalists: BTreeSet::new(),
            ping_backlog: VecDeque::new(),
            extended_nodes: BTreeSet::new(),
            last_failed_attempts: BTreeMap::new(),
            budget_limited: false,
            require_extended: false,
            pending_probes: BTreeMap::new(),
            history: ObservationHistory::new(),
            startup_transfer: None,
            recovered_initial_route: false,
            consecutive_active_failures: 0,
            mass_failure_streak: 0,
            cooldown_until_ms: 0,
            backoff_until_ms: 0,
            next_retry_id: 1,
            retry: None,
            progress_watch_enabled: false,
            passive_observer: PassiveObserver::default(),
            partial_progress: PartialProgress::default(),
            healthy_route: HealthyRoute::default(),
            next_partial_check_ms: 0,
            slow_active_bulk: false,
            last_counters: None,
            stalled_traffic_ticks: 0,
            #[cfg(test)]
            observe_stalls_only: false,
            outstanding_traffic: false,
            last_decision: SmartDecisionSummary::Idle,
        }
    }

    pub fn settings(&self) -> &SmartSettings {
        &self.settings
    }

    pub fn effective_depth(&self) -> EffectiveCheckDepth {
        effective_depth(self.settings.check_depth, self.network.kind)
    }

    /// Единая точка входа событий. Всегда возвращает список команд для исполнителя.
    pub fn handle_event(&mut self, event: SmartEvent, now_ms: u64) -> Vec<SmartCommand> {
        self.passive_observer.advance_clock(now_ms);
        let mut cmds = Vec::new();
        match event {
            SmartEvent::RetryDue { retry_id } => {
                if let Some((id, due, trigger)) = self.retry {
                    if retry_id == id && now_ms >= due {
                        self.retry = None;
                        if self.settings.auto_check_enabled && matches!(self.phase, Phase::Idle) {
                            self.handle_start_selection(trigger, now_ms, &mut cmds);
                        }
                    }
                }
            }
            SmartEvent::UpdateSettings { settings } => {
                let previous = std::mem::replace(&mut self.settings, settings.normalized());
                let previous_depth = effective_depth(previous.check_depth, self.network.kind);
                let background_disabled = previous.auto_check_enabled
                    && !self.settings.auto_check_enabled
                    && (self.discovery_ready
                        || self.run_trigger.is_some_and(Self::is_background_trigger));
                let rights_revoked =
                    previous.auto_switch_enabled && !self.settings.auto_switch_enabled;
                let automatic_speed_disabled = previous.auto_winner_speed_test
                    && !self.settings.auto_winner_speed_test
                    && matches!(self.phase, Phase::MeasuringWinner { .. })
                    && self.run_trigger != Some(SelectionTrigger::ManualWinnerSpeed);
                if previous_depth != self.effective_depth()
                    || automatic_speed_disabled
                    || background_disabled
                    || rights_revoked
                    || previous.services() != self.settings.services()
                    || previous.lte_filter != self.settings.lte_filter
                {
                    self.cancel_inflight_if_needed("изменены настройки подбора", now_ms, &mut cmds);
                }
                self.sync_progress_watcher(&mut cmds);
            }
            SmartEvent::SyncNodes {
                nodes,
                active_node_id,
                profile_revision,
            } => {
                let changed = self.nodes != nodes
                    || self.profile_revision != profile_revision
                    || self.active_node_id != active_node_id;
                let active_revision = |catalog: &[NodeDescriptor]| {
                    catalog
                        .iter()
                        .find(|node| Some(&node.id) == active_node_id.as_ref())
                        .map(|node| node.revision)
                };
                if self.active_node_id != active_node_id
                    || self.profile_revision != profile_revision
                    || active_revision(&self.nodes) != active_revision(&nodes)
                {
                    self.passive_observer.reset();
                }
                self.last_failed_attempts.retain(|id, _| {
                    let old = self.nodes.iter().find(|node| &node.id == id);
                    old.is_some() && old == nodes.iter().find(|node| &node.id == id)
                });
                self.nodes = nodes;
                self.profile_revision = profile_revision;
                self.active_node_id = active_node_id;
                if self
                    .startup_transfer
                    .as_ref()
                    .is_some_and(|(_, observation)| {
                        !self.nodes.iter().any(|node| {
                            node.id == observation.node_id
                                && node.revision == observation.node_revision
                                && self.node_allowed(node)
                        })
                    })
                {
                    self.startup_transfer = None;
                }
                if changed {
                    self.consecutive_active_failures = 0;
                    self.healthy_route = HealthyRoute::default();
                    self.partial_progress = PartialProgress::default();
                    self.history.retain_nodes(&self.nodes);
                    self.cancel_inflight_if_needed(
                        "изменился профиль или каталог узлов",
                        now_ms,
                        &mut cmds,
                    );
                }
            }
            SmartEvent::NetworkChanged { network } => {
                let prev_depth = self.effective_depth();
                let prev_gen = self.network.generation;
                let prev_kind = self.network.kind;
                let key_changed = self.network.key != network.key;
                let prev_wifi = self.unmetered_wifi();
                if self.network != network {
                    self.passive_observer.reset();
                    self.healthy_route = HealthyRoute::default();
                    self.partial_progress = PartialProgress::default();
                }
                self.network = network;
                let next_depth = self.effective_depth();

                let gen_changed = self.network.generation != prev_gen;
                let kind_changed = self.network.kind != prev_kind;

                if key_changed || kind_changed {
                    self.history.clear_samples();
                }
                if gen_changed || key_changed || kind_changed {
                    self.startup_transfer = None;
                    self.history
                        .purge_before_network_gen(self.network.generation);
                    self.last_failed_attempts.clear();
                    self.finalists.clear();
                    self.budget_limited = false;
                    self.consecutive_active_failures = 0;
                    self.mass_failure_streak = 0;
                    self.backoff_until_ms = 0;
                    self.next_partial_check_ms = 0;
                    self.reset_traffic_watch();
                }

                if !is_network_ready(&self.network) {
                    self.cancel_inflight_if_needed("сеть недоступна", now_ms, &mut cmds);
                    if matches!(self.phase, Phase::Idle)
                        && !matches!(self.last_decision, SmartDecisionSummary::Failed { .. })
                    {
                        self.last_decision = SmartDecisionSummary::WaitForNetwork;
                    }
                } else if gen_changed
                    || key_changed
                    || prev_depth != next_depth
                    || kind_changed
                    || (prev_wifi && !self.unmetered_wifi())
                {
                    // Смена сети или глубины отменяет незавершённые пробы, но НЕ переключает сервер
                    // и НЕ перезапускает туннель сама по себе (D-019).
                    self.cancel_inflight_if_needed(
                        "смена активной сети/глубины",
                        now_ms,
                        &mut cmds,
                    );
                    cmds.push(SmartCommand::LogEvent {
                        category: "smart".to_string(),
                        message: format!(
                            "сеть обновлена: {:?} (gen={}, глубина={:?})",
                            self.network.kind, self.network.generation, next_depth
                        ),
                    });
                }
                self.sync_progress_watcher(&mut cmds);
            }
            SmartEvent::VpnConnected {
                session_gen,
                active_node_id,
                profile_revision,
            } => {
                let new_session = !self.connected || self.session_gen != session_gen;
                let profile_changed = self.profile_revision != profile_revision
                    || self.active_node_id != active_node_id;
                if new_session || profile_changed {
                    self.passive_observer.reset();
                }
                if new_session {
                    self.end_session_run("новая сессия VPN", &mut cmds);
                    self.recovered_initial_route = false;
                    self.next_partial_check_ms = 0;
                    self.history.clear_samples();
                    self.consecutive_active_failures = 0;
                    self.reset_traffic_watch();
                }
                self.connected = true;
                self.session_gen = session_gen;
                self.profile_revision = profile_revision;
                self.active_node_id = active_node_id;
                if !new_session && profile_changed {
                    self.healthy_route = HealthyRoute::default();
                    self.partial_progress = PartialProgress::default();
                    self.cancel_inflight_if_needed(
                        "изменился активный профиль VPN",
                        now_ms,
                        &mut cmds,
                    );
                }
                self.sync_progress_watcher(&mut cmds);
            }
            SmartEvent::StartupTransfer { observation } => {
                self.history
                    .record_spent_bytes(observation.bytes_read as u64, now_ms);
                if !self.connected
                    && matches!(self.network.kind, NetworkKind::Cellular | NetworkKind::Wifi)
                    && observation.network_gen == self.network.generation
                    && observation.target == ProbeTarget::Transfer64K
                    && matches!(
                        super::classify_observation(&observation),
                        ProbeOutcome::Ready | ProbeOutcome::Slow
                    )
                {
                    self.startup_transfer = Some((now_ms, observation));
                }
            }
            SmartEvent::VpnDisconnected => {
                self.passive_observer.reset();
                self.startup_transfer = None;
                self.recovered_initial_route = false;
                self.connected = false;
                self.end_session_run("туннель остановлен", &mut cmds);
                self.consecutive_active_failures = 0;
                self.reset_traffic_watch();
                self.sync_progress_watcher(&mut cmds);
            }
            SmartEvent::ManualModeChanged { manual_mode } => {
                self.startup_transfer = None;
                self.manual_mode = manual_mode;
                if manual_mode {
                    self.passive_observer.reset();
                    self.cancel_inflight_if_needed("переход в ручной режим", now_ms, &mut cmds);
                }
                self.sync_progress_watcher(&mut cmds);
            }
            SmartEvent::ManualNodeSelected {
                node_id,
                profile_revision,
            } => {
                self.startup_transfer = None;
                self.passive_observer.reset();
                self.active_node_id = Some(node_id.clone());
                self.profile_revision = profile_revision;
                self.consecutive_active_failures = 0;
                self.reset_traffic_watch();
                self.last_decision = SmartDecisionSummary::Keep {
                    node_id,
                    reason: "выбран пользователем".to_string(),
                };
                self.cancel_inflight_if_needed("ручной выбор сервера", now_ms, &mut cmds);
            }
            SmartEvent::SmartNodeSwitchConfirmed {
                node_id,
                profile_revision,
            } => {
                if self.active_node_id.as_ref() == Some(&node_id)
                    && self.profile_revision == profile_revision
                {
                    self.passive_observer.reset();
                }
                if self.settings.auto_winner_speed_test {
                    self.measure_selected_node(
                        &node_id,
                        profile_revision,
                        SelectionTrigger::SmartUserSelected,
                        now_ms,
                        &mut cmds,
                    );
                }
            }
            SmartEvent::CancelSelection { reason } => {
                self.cancel_inflight_if_needed(&reason, now_ms, &mut cmds);
            }
            SmartEvent::StartSelection { trigger } => {
                self.handle_start_selection(trigger, now_ms, &mut cmds);
            }
            SmartEvent::TrafficSample { counters } => {
                self.handle_traffic_sample(counters, now_ms, &mut cmds);
            }
            SmartEvent::FlowTelemetry(sample) => {
                if self.connected
                    && !self.manual_mode
                    && self.active_node_id.is_some()
                    && is_network_ready(&self.network)
                    && !matches!(
                        self.phase,
                        Phase::ApplyingSwitch { .. }
                            | Phase::VerifyingSwitch { .. }
                            | Phase::PersistingSwitch { .. }
                            | Phase::RollingBack { .. }
                    )
                {
                    self.passive_observer.observe(
                        sample,
                        now_ms,
                        matches!(self.phase, Phase::Idle),
                    );
                }
                return cmds;
            }
            SmartEvent::ProbeResult { observation } => {
                self.handle_probe_result(observation, false, now_ms, &mut cmds);
            }
            SmartEvent::ExperimentPairResult {
                telegram,
                cloudflare,
                cloudflare_64k,
                account_only,
            } => {
                self.handle_experiment_pair(
                    telegram,
                    cloudflare,
                    cloudflare_64k,
                    account_only,
                    now_ms,
                    &mut cmds,
                );
            }
            SmartEvent::SwitchApplied {
                run_id,
                node_id,
                success,
                error,
            } => {
                self.handle_switch_applied(run_id, node_id, success, error, now_ms, &mut cmds);
            }
            SmartEvent::PostSwitchVerifyResult {
                run_id,
                node_id,
                observation,
            } => {
                self.handle_post_switch_verify(run_id, node_id, observation, now_ms, &mut cmds);
            }
            SmartEvent::PersistResult {
                run_id,
                node_id,
                new_revision,
                success,
                revision_conflict,
                error,
            } => {
                self.handle_persist_result(
                    run_id,
                    node_id,
                    new_revision,
                    success,
                    revision_conflict,
                    error,
                    now_ms,
                    &mut cmds,
                );
            }
            SmartEvent::RollbackResult {
                run_id,
                restored_node_id,
                success,
                error,
            } => {
                self.handle_rollback_result(
                    run_id,
                    restored_node_id,
                    success,
                    error,
                    now_ms,
                    &mut cmds,
                );
            }
            SmartEvent::AccountTransfer { bytes } => {
                self.history.record_spent_bytes(bytes, now_ms);
            }
            SmartEvent::ExecutorFailed { run_id, error } => {
                if self.phase.run_id() == Some(run_id) {
                    if matches!(self.phase, Phase::RollingBack { .. }) {
                        self.handle_rollback_result(
                            run_id,
                            None,
                            false,
                            Some(error),
                            now_ms,
                            &mut cmds,
                        );
                    } else {
                        self.cancel_inflight_if_needed(&error, now_ms, &mut cmds);
                        if matches!(self.phase, Phase::Idle) {
                            self.report_failure("executor_failed", &error, &mut cmds);
                        }
                    }
                }
            }
            SmartEvent::Tick => {
                self.expire_phase(now_ms, &mut cmds);
                self.sync_progress_watcher(&mut cmds);
            }
        }
        let lte_policy = self.settings.lte_filter.policy;
        let network = self.network.kind;
        self.finalists.retain(|id| {
            self.nodes
                .iter()
                .any(|node| node.id == *id && smart_node_allowed(node, lte_policy, network))
        });
        if !matches!(self.phase, Phase::Idle) {
            self.partial_progress = PartialProgress::default();
        }
        cmds
    }

    fn node_allowed(&self, node: &NodeDescriptor) -> bool {
        smart_node_allowed(node, self.settings.lte_filter.policy, self.network.kind)
    }

    fn node_id_allowed(&self, id: &str) -> bool {
        self.nodes
            .iter()
            .any(|node| node.id == id && self.node_allowed(node))
    }

    fn rollback_target_allowed(&self, id: &str) -> bool {
        self.nodes.iter().find(|node| node.id == id).map_or(
            // Ручной выбор может прийти до синхронизации каталога.
            self.settings.lte_filter.policy == super::LteNodePolicy::Off,
            |node| self.node_allowed(node),
        )
    }

    fn no_eligible_nodes(&self) -> bool {
        self.nodes.iter().any(|node| node.compatible)
            && !self.nodes.iter().any(|node| self.node_allowed(node))
    }

    /// Возвращает актуальный обезличенный снимок состояния для UI и диагностики.
    pub fn state_view(&mut self, now_ms: u64) -> SmartStateView {
        let depth = self.effective_depth();
        let policy = compute_policy(
            &self.settings,
            &self.network,
            self.connected,
            self.manual_mode,
        );
        let enabled_services = if policy.allow_service_probes {
            self.settings.services().enabled_services()
        } else {
            Vec::new()
        };
        let mut evals: Vec<NodeEvaluation> = self
            .nodes
            .iter()
            .filter(|n| self.node_allowed(n))
            .map(|n| {
                evaluate_node(
                    n,
                    &self.history,
                    self.network.generation,
                    now_ms,
                    &enabled_services,
                )
            })
            .collect();
        rank_evaluations(&mut evals, depth);
        let mut ranked_nodes: Vec<_> = evals.iter().map(|e| e.to_view(depth)).collect();
        // Во время обхода показываем только уже прошедшие выходы текущего запуска.
        // Фоновая проверка одного сервера сохраняет состав последней выборки.
        let collecting = matches!(
            self.phase,
            Phase::ProbingTransfer {
                mode: RunMode::StartupOrRefresh,
                ..
            } | Phase::ConfirmingCandidate {
                mode: RunMode::StartupOrRefresh,
                ..
            } | Phase::PingOrdering { .. }
        );
        let bounded_survey = self.startup_deadline().is_some();
        for (row, evaluation) in ranked_nodes.iter_mut().zip(&evals) {
            row.cf_download_ok &= self.connected;
            let active = self.active_node_id.as_ref() == Some(&row.node_id);
            let eligible = if bounded_survey && !active {
                evaluation.is_confirmed_for_failover(depth)
            } else {
                row.admitted
            };
            row.finalist = eligible
                && if collecting {
                    self.checked_nodes.contains(&row.node_id)
                } else {
                    self.finalists.contains(&row.node_id) || active
                };
            if self.connected && row.finalist && !self.manual_mode {
                if let Some(node) = self.nodes.iter().find(|node| node.id == row.node_id) {
                    row.repeat_first_byte_ms = [ServiceKind::Youtube, ServiceKind::Cloudflare]
                        .into_iter()
                        .filter(|service| enabled_services.contains(service))
                        .filter_map(|service| {
                            self.history.latest(
                                self.network.generation,
                                &node.id,
                                node.revision,
                                ProbeTarget::Service { service },
                                now_ms,
                            )
                        })
                        .filter(|entry| {
                            entry.obs.http_status == Some(204)
                                && matches!(entry.outcome, ProbeOutcome::Ready | ProbeOutcome::Slow)
                        })
                        .max_by_key(|entry| entry.obs.attempt)
                        .and_then(|entry| entry.obs.repeat_first_byte_ms)
                        .filter(|ms| *ms > 0);
                }
            }
        }
        if self.connected && self.unmetered_wifi() && !self.manual_mode {
            if let Some(row) = ranked_nodes
                .iter_mut()
                .find(|row| row.admitted && Some(&row.node_id) == self.active_node_id.as_ref())
            {
                if let Some(node) = self.nodes.iter().find(|n| n.id == row.node_id) {
                    let latest = |target| {
                        self.history.latest(
                            self.network.generation,
                            &node.id,
                            node.revision,
                            target,
                            now_ms,
                        )
                    };
                    row.winner_speed_kbps = latest(ProbeTarget::WinnerSpeed)
                        .filter(|rate| {
                            latest(ProbeTarget::Transfer64K)
                                .is_some_and(|check| rate.obs.attempt > check.obs.attempt)
                        })
                        .and_then(crate::smart::selection::body_speed_kbps);
                }
            }
        }

        SmartStateView {
            no_eligible_nodes: self.no_eligible_nodes(),
            excluded_lte_count: self
                .nodes
                .iter()
                .filter(|node| node.compatible && !self.node_allowed(node))
                .count(),
            lte_policy: self.settings.lte_filter.policy,
            phase: self.phase.name().to_string(),
            startup_remaining_ms: self
                .startup_deadline()
                .map(|deadline| deadline.saturating_sub(now_ms)),
            phase_label: self.phase.label_ru().to_string(),
            check_depth_setting: self.settings.check_depth,
            effective_depth: depth,
            network_kind: self.network.kind,
            network_key: self.network.key.clone(),
            network_generation: self.network.generation,
            session_generation: self.session_gen,
            run_id: self
                .phase
                .run_id()
                .unwrap_or(self.next_run_id.saturating_sub(1)),
            connected: self.connected,
            manual_mode: self.manual_mode,
            progress_watch_enabled: self.progress_watch_enabled,
            passive_observer: self.passive_observer.view(now_ms),
            active_node_id: self.active_node_id.clone(),
            consecutive_active_failures: self.consecutive_active_failures,
            cooling_down: now_ms < self.cooldown_until_ms,
            backoff_active: now_ms < self.backoff_until_ms,
            bytes_spent_hour: self.history.bytes_spent_last_hour(now_ms),
            winner_bytes_spent_hour: self.history.winner_bytes_last_hour(now_ms),
            bytes_budget_hour: policy.hourly_byte_budget,
            budget_limited: self.budget_limited,
            last_decision: self.last_decision.clone(),
            ranked_nodes,
        }
    }

    fn alloc_run_id(&mut self) -> u64 {
        let id = self.next_run_id;
        self.next_run_id = self.next_run_id.saturating_add(1);
        id
    }

    fn alloc_attempt(&mut self) -> u64 {
        let id = self.next_attempt_id;
        self.next_attempt_id = self.next_attempt_id.saturating_add(1);
        id
    }

    fn sync_progress_watcher(&mut self, cmds: &mut Vec<SmartCommand>) {
        let want = allows_progress_watcher(
            &self.settings,
            &self.network,
            self.connected,
            self.manual_mode,
        );
        if want != self.progress_watch_enabled {
            self.progress_watch_enabled = want;
            if !want {
                self.reset_traffic_watch();
            }
            cmds.push(SmartCommand::UpdateProgressWatch { enabled: want });
        }
    }

    /// Исполнитель проверяет срок непосредственно перед PUT даже без очередного Tick.
    pub fn can_apply(&self, run_id: u64, node_id: &str, now_ms: u64) -> bool {
        now_ms < self.phase_deadline_ms && self.matches_pending_apply(run_id, node_id)
    }

    fn matches_pending_apply(&self, run_id: u64, node_id: &str) -> bool {
        self.switch_authorized()
            && self.node_id_allowed(node_id)
            && matches!(&self.phase, Phase::ApplyingSwitch { run_id: current, candidate, .. }
                if *current == run_id && candidate.id == node_id)
    }

    pub fn can_persist(
        &self,
        run_id: u64,
        node_id: &str,
        expected_revision: u64,
        now_ms: u64,
    ) -> bool {
        now_ms < self.phase_deadline_ms
            && self.switch_authorized()
            && self.node_id_allowed(node_id)
            && self.run_profile_revision == expected_revision
            && matches!(&self.phase, Phase::PersistingSwitch { run_id: current, candidate_id, .. }
                if *current == run_id && candidate_id == node_id)
    }

    pub fn can_rollback(&self, run_id: u64, session_gen: u64) -> bool {
        self.connected
            && self.session_gen == session_gen
            && self.run_profile_revision == self.profile_revision
            && matches!(&self.phase, Phase::RollingBack { run_id: current, to_node_id, .. }
                if *current == run_id && self.rollback_target_allowed(to_node_id))
    }

    fn switch_authorized(&self) -> bool {
        self.connected
            && is_network_ready(&self.network)
            && allows_auto_switch(&self.settings, self.manual_mode)
            && self.profile_revision == self.run_profile_revision
            && (!self.run_trigger.is_some_and(Self::is_background_trigger)
                || self.settings.auto_check_enabled)
    }

    fn is_background_trigger(trigger: SelectionTrigger) -> bool {
        matches!(
            trigger,
            SelectionTrigger::BackgroundTick | SelectionTrigger::StallSuspected
        )
    }

    fn end_session_run(&mut self, reason: &str, cmds: &mut Vec<SmartCommand>) {
        self.retry = None;
        self.discovery_ready = false;
        self.discovery_queue.clear();
        if let Some(run_id) = self.phase.run_id() {
            cmds.push(SmartCommand::CancelInflightProbes {
                run_id,
                reason: reason.into(),
            });
            self.phase = Phase::Idle;
        }
    }

    fn cancel_inflight_if_needed(
        &mut self,
        reason: &str,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        self.retry = None;
        let Some(run_id) = self.phase.run_id() else {
            return;
        };
        match &self.phase {
            Phase::RollingBack { to_node_id, .. } => {
                if !self.rollback_target_allowed(to_node_id)
                    || self.active_node_id.as_ref() != Some(to_node_id)
                    || self.profile_revision != self.run_profile_revision
                {
                    let replacement = self.alloc_run_id();
                    self.trigger_rollback_or_fail(replacement, reason.into(), now_ms, cmds);
                }
            }
            Phase::ApplyingSwitch { .. }
            | Phase::VerifyingSwitch { .. }
            | Phase::PersistingSwitch { .. } => {
                cmds.push(SmartCommand::CancelInflightProbes {
                    run_id,
                    reason: reason.into(),
                });
                self.trigger_rollback_or_fail(run_id, reason.into(), now_ms, cmds);
            }
            _ => self.end_session_run(reason, cmds),
        }
    }

    fn startup_deadline(&self) -> Option<u64> {
        match self.phase {
            Phase::PingOrdering { .. }
            | Phase::ProbingTransfer { .. }
            | Phase::ConfirmingCandidate { .. }
            | Phase::EnhancedChecks { .. } => self.startup_deadline_ms,
            _ => None,
        }
    }

    fn expire_startup(&mut self, now_ms: u64, cmds: &mut Vec<SmartCommand>) -> bool {
        if !self
            .startup_deadline()
            .is_some_and(|deadline| now_ms >= deadline)
        {
            return false;
        }
        let reason = "истёк срок подбора после подключения";
        let ready = self.discovery_ready;
        self.end_session_run(reason, cmds);
        self.ping_backlog.clear();
        if let Some(active) = self.active_node_id.clone() {
            self.finalists = self
                .checked_evaluations(self.effective_depth(), now_ms)
                .into_iter()
                .filter(|candidate| {
                    candidate.node_id != active
                        && candidate.is_confirmed_for_failover(self.effective_depth())
                })
                .take(4)
                .map(|candidate| candidate.node_id)
                .collect();
            if !ready {
                self.keep(active, reason);
            }
            let run_id = self.alloc_run_id();
            self.measure_winner(run_id, now_ms, cmds);
        }
        true
    }

    fn expire_phase(&mut self, now_ms: u64, cmds: &mut Vec<SmartCommand>) {
        let Some(run_id) = self.phase.run_id() else {
            return;
        };
        if self.expire_startup(now_ms, cmds) || now_ms < self.phase_deadline_ms {
            return;
        }
        let reason = "истекло время ожидания исполнителя";
        if self.discovery_ready {
            self.end_session_run(reason, cmds);
            let replacement = self.alloc_run_id();
            self.measure_winner(replacement, now_ms, cmds);
            return;
        }
        match self.phase {
            Phase::MeasuringWinner { .. } => self.end_session_run(reason, cmds),
            Phase::EnhancedChecks {
                service_deadline_ms: Some(_),
                mode,
                depth,
                ref mut remaining_queue,
                ..
            } => {
                let queue = std::mem::take(remaining_queue);
                self.end_session_run(reason, cmds);
                let replacement = self.alloc_run_id();
                self.finalize_decision(replacement, mode, depth, queue, now_ms, cmds);
            }
            Phase::PingOrdering {
                trigger,
                depth,
                ref mut queue,
                ..
            } => {
                let queue = std::mem::take(queue);
                self.pending_probes
                    .retain(|_, probe| probe.run_id != run_id);
                self.start_transfer_phase(
                    run_id,
                    RunMode::StartupOrRefresh,
                    trigger,
                    depth,
                    queue,
                    now_ms,
                    cmds,
                );
            }
            Phase::RollingBack { .. } => {
                self.handle_rollback_result(run_id, None, false, Some(reason.into()), now_ms, cmds);
            }
            _ => {
                self.cancel_inflight_if_needed(reason, now_ms, cmds);
                if matches!(self.phase, Phase::Idle) {
                    self.enter_backoff(now_ms, reason, cmds);
                }
            }
        }
    }

    fn reset_traffic_watch(&mut self) {
        self.healthy_route = HealthyRoute::default();
        self.partial_progress = PartialProgress::default();
        self.last_counters = None;
        self.stalled_traffic_ticks = 0;
        self.outstanding_traffic = false;
    }

    fn handle_traffic_sample(
        &mut self,
        counters: TrafficCounters,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        if !allows_progress_watcher(
            &self.settings,
            &self.network,
            self.connected,
            self.manual_mode,
        ) {
            self.reset_traffic_watch();
            return;
        }
        let mut sample = counters;
        sample.progress = sample.progress.filter(|p| {
            matches!(self.phase, Phase::Idle)
                && self.active_node_id.is_some()
                && p.session_gen == self.session_gen
                && p.network_gen == self.network.generation
        });
        let partial = self.partial_progress.observe(sample, now_ms);
        if partial {
            cmds.push(SmartCommand::PartialDegradationObserved);
        }
        let Some(prev) = self.last_counters.replace(counters) else {
            return;
        };
        let rx_delta = counters.rx_bytes.saturating_sub(prev.rx_bytes);
        let tx_delta = counters.tx_bytes.saturating_sub(prev.tx_bytes);
        // После реального возобновления передачи новое зависание проверяем сразу.
        // Не принимаем трафик собственных проб за прогресс приложения.
        if rx_delta >= TRANSFER_64K_BYTES as u64
            && sample
                .progress
                .zip(prev.progress)
                .is_some_and(|(new, old)| {
                    new.probe_epoch == old.probe_epoch
                        && new.session_gen == old.session_gen
                        && new.network_gen == old.network_gen
                })
        {
            self.healthy_route = HealthyRoute::default();
        }
        let active_request = tx_delta >= ACTIVE_TX_PROGRESS_THRESHOLD_BYTES
            || (counters.active_connections > 0 && (tx_delta > 0 || self.outstanding_traffic));
        self.outstanding_traffic = !counters.device_idle
            && (counters.interactive || tx_delta >= ACTIVE_TX_PROGRESS_THRESHOLD_BYTES)
            && counters.rx_bytes >= prev.rx_bytes
            && counters.tx_bytes >= prev.tx_bytes
            && active_request
            && rx_delta == 0;
        self.stalled_traffic_ticks = if self.outstanding_traffic {
            self.stalled_traffic_ticks.saturating_add(1)
        } else {
            0
        };
        let stalled = self.stalled_traffic_ticks >= STALL_WATCH_CONSECUTIVE_TICKS;
        // При таком приросте TX Android заново опрашивает пользовательские соединения.
        // Сами счётчики не доказывают, что приложение ждёт ответ.
        let recheck = partial
            && counters.active_connections > 0
            && tx_delta >= ACTIVE_TX_PROGRESS_THRESHOLD_BYTES
            && now_ms >= self.next_partial_check_ms
            && now_ms >= self.cooldown_until_ms;
        if (stalled || recheck)
            && !self.healthy_route.waiting(now_ms)
            && (matches!(self.phase, Phase::Idle) || self.discovery_ready)
            && now_ms >= self.backoff_until_ms
        {
            self.stalled_traffic_ticks = 0;
            self.outstanding_traffic = false;
            #[cfg(test)]
            if self.observe_stalls_only {
                return;
            }
            #[cfg(all(target_os = "android", debug_assertions))]
            if option_env!("UMIRAY_SMART_OBSERVE_ONLY") == Some("1") {
                return;
            }
            if !stalled {
                self.next_partial_check_ms = now_ms.saturating_add(PARTIAL_RECHECK_MS);
            }
            cmds.push(SmartCommand::LogEvent {
                category: "smart".to_string(),
                message: format!(
                    "подозрение на деградацию передачи (tx_delta={tx_delta}, rx_delta={rx_delta}, conns={}) — запускаем проверку текущего выхода",
                    counters.active_connections
                ),
            });
            self.handle_start_selection(SelectionTrigger::StallSuspected, now_ms, cmds);
        }
    }

    fn handle_start_selection(
        &mut self,
        trigger: SelectionTrigger,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        let commands_before_expiry = cmds.len();
        self.expire_phase(now_ms, cmds);
        if cmds.len() != commands_before_expiry {
            return;
        }
        if !self.connected || !is_network_ready(&self.network) {
            if matches!(self.phase, Phase::Idle) {
                self.last_decision = SmartDecisionSummary::WaitForNetwork;
            }
            return;
        }

        if self.no_eligible_nodes() {
            return;
        }
        if trigger == SelectionTrigger::ManualWinnerSpeed {
            if let Some(node_id) = self.active_node_id.clone() {
                self.measure_selected_node(&node_id, self.profile_revision, trigger, now_ms, cmds);
            }
            return;
        }
        if trigger == SelectionTrigger::SmartUserSelected {
            return;
        }
        let is_bg = Self::is_background_trigger(trigger);
        if is_bg {
            if (!matches!(self.phase, Phase::Idle) && !self.discovery_ready)
                || now_ms < self.backoff_until_ms
                || self.healthy_route.waiting(now_ms)
                || !allows_background_checks(
                    &self.settings,
                    &self.network,
                    self.connected,
                    self.manual_mode,
                )
                || (trigger == SelectionTrigger::StallSuspected
                    && self.effective_depth() != EffectiveCheckDepth::Enhanced)
            {
                return;
            }
            if self.discovery_ready {
                self.end_session_run("проверка рабочего маршрута", cmds);
            }
        } else {
            self.cancel_inflight_if_needed("новый запуск подбора", now_ms, cmds);
            if !matches!(self.phase, Phase::Idle) {
                return;
            }
            if self.manual_mode && trigger == SelectionTrigger::Startup {
                if let Some(node_id) = self.active_node_id.clone() {
                    self.last_decision = SmartDecisionSummary::Keep {
                        node_id,
                        reason: "ручной режим".into(),
                    };
                }
                return;
            }
            if trigger == SelectionTrigger::InitialVerifyFailed
                && !allows_auto_switch(&self.settings, self.manual_mode)
            {
                self.report_failure(
                    "initial_verify_failed",
                    "Рабочий маршрут не прошёл стартовую проверку",
                    cmds,
                );
                return;
            }
        }

        let policy = compute_policy(
            &self.settings,
            &self.network,
            self.connected,
            self.manual_mode,
        );
        let mode = if is_bg {
            RunMode::BackgroundFailover
        } else {
            RunMode::StartupOrRefresh
        };
        let mut queue = self.candidate_queue(
            trigger,
            if is_bg {
                policy.max_background_reserves + 1
            } else {
                policy.max_startup_candidates
            },
            now_ms,
        );
        let missing_active = is_bg
            && !self
                .nodes
                .iter()
                .any(|node| node.compatible && Some(&node.id) == self.active_node_id.as_ref());
        if queue.is_empty() || missing_active {
            if !is_bg {
                self.report_failure(
                    "no_candidates",
                    "Нет совместимых серверов для умного подбора",
                    cmds,
                );
            }
            return;
        }

        self.retry = None;
        let run_id = self.alloc_run_id();
        self.run_profile_revision = self.profile_revision;
        self.run_trigger = Some(trigger);
        if !is_bg {
            self.healthy_route = HealthyRoute::default();
        }
        self.startup_deadline_ms = None;
        self.optional_service_deadline_ms = None;
        self.checked_nodes.clear();
        self.extended_nodes.clear();
        self.budget_limited = false;
        self.require_extended = trigger == SelectionTrigger::StallSuspected;
        self.slow_active_bulk = false;
        self.pending_probes
            .retain(|_, probe| now_ms.saturating_sub(probe.issued_at_ms) <= ACCOUNTING_WINDOW_MS);

        self.ping_backlog.clear();
        if matches!(
            trigger,
            SelectionTrigger::Startup | SelectionTrigger::ManualRefresh
        ) {
            self.finalists.clear();
            self.ping_backlog = queue
                .iter()
                .filter(|n| {
                    trigger == SelectionTrigger::ManualRefresh
                        || (!self.direct_startup_transfer(n, now_ms)
                            && self
                                .history
                                .latest(
                                    self.network.generation,
                                    &n.id,
                                    n.revision,
                                    ProbeTarget::Ping,
                                    now_ms,
                                )
                                .is_none())
                })
                .cloned()
                .collect();
        }
        // Только первый запуск в той же сессии, на той же сети и версии узла.
        // Задержку и прогресс берём из уже выполненного GET.
        if let Some((at, mut obs)) = self.startup_transfer.take() {
            if trigger == SelectionTrigger::Startup
                && matches!(self.network.kind, NetworkKind::Cellular | NetworkKind::Wifi)
                && now_ms.checked_sub(at).is_some_and(|age| age <= 10_000)
                && obs.session_gen == self.session_gen
                && obs.network_gen == self.network.generation
                && self.active_node_id.as_ref() == Some(&obs.node_id)
                && queue.first().is_some_and(|node| {
                    node.id == obs.node_id && node.revision == obs.node_revision
                })
            {
                self.startup_deadline_ms =
                    self.startup_limit_ms.map(|limit| at.saturating_add(limit));
                obs.run_id = run_id;
                obs.attempt = self.alloc_attempt();
                self.checked_nodes.insert(obs.node_id.clone());
                self.history.record_reputation(
                    &obs.node_id,
                    obs.node_revision,
                    self.network.kind,
                    classify_observation(&obs),
                    at,
                );
                self.history.record_prepaid(obs, at);
                queue.remove(0);
                if queue.is_empty() {
                    self.ping_backlog.clear();
                }
            }
        }
        self.start_transfer_phase(
            run_id,
            mode,
            trigger,
            policy.effective_depth,
            queue.into(),
            now_ms,
            cmds,
        );
    }

    fn direct_startup_transfer(&self, node: &NodeDescriptor, now_ms: u64) -> bool {
        self.active_node_id.as_ref() == Some(&node.id)
            || self.history.reputation(node, self.network.kind, now_ms) == Some(true)
    }

    fn candidate_queue(
        &self,
        trigger: SelectionTrigger,
        limit: usize,
        now_ms: u64,
    ) -> Vec<NodeDescriptor> {
        let mut queue = build_candidate_queue(
            &self.nodes,
            &self.history,
            self.network.generation,
            now_ms,
            self.active_node_id.as_deref(),
            trigger != SelectionTrigger::InitialVerifyFailed,
            self.settings.keep_high_ping,
            self.nodes.len(),
            self.settings.lte_filter.policy,
            self.network.kind,
        );
        queue.sort_by_key(|node| {
            let reputation = self.history.reputation(node, self.network.kind, now_ms);
            (
                self.active_node_id.as_ref() != Some(&node.id),
                self.last_failed_attempts.get(&node.id).copied(),
                match reputation {
                    Some(true) if trigger == SelectionTrigger::Startup => 0,
                    Some(false) => 2,
                    _ => 1,
                },
                node.is_ru,
                matches!(
                    trigger,
                    SelectionTrigger::Startup | SelectionTrigger::ManualRefresh
                ) && self
                    .history
                    .latest(
                        self.network.generation,
                        &node.id,
                        node.revision,
                        ProbeTarget::Transfer64K,
                        now_ms,
                    )
                    .is_some(),
            )
        });
        if self.network.kind == NetworkKind::Cellular
            && (Self::is_background_trigger(trigger)
                || trigger == SelectionTrigger::InitialVerifyFailed)
        {
            if let Some(active) = self
                .nodes
                .iter()
                .find(|node| Some(&node.id) == self.active_node_id.as_ref())
            {
                let first_reserve =
                    usize::from(queue.first().is_some_and(|node| node.id == active.id));
                if first_reserve < limit {
                    if let Some(index) = queue.iter().position(|node| node.is_lte != active.is_lte)
                    {
                        if index >= limit {
                            let alternate = queue.remove(index);
                            queue.insert(limit - 1, alternate);
                        }
                    }
                }
            }
        }
        queue.truncate(limit);
        queue
    }

    fn start_transfer_phase(
        &mut self,
        run_id: u64,
        mode: RunMode,
        trigger: SelectionTrigger,
        depth: EffectiveCheckDepth,
        queue: VecDeque<NodeDescriptor>,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        self.phase = Phase::ProbingTransfer {
            run_id,
            mode,
            trigger,
            depth,
            queue,
        };
        if !self.expire_startup(now_ms, cmds) {
            self.dispatch_next_transfer_probe(now_ms, cmds);
        }
    }

    fn evaluation(
        &self,
        node: &NodeDescriptor,
        now_ms: u64,
        services: &[ServiceKind],
    ) -> NodeEvaluation {
        evaluate_node(
            node,
            &self.history,
            self.network.generation,
            now_ms,
            services,
        )
    }

    /// Разовая пара A/B не меняет рейтинг. Резервируем оба тела даже при отмене
    /// второй пробы и оставляем место для проверки переключения и отката.
    pub fn reserve_service_comparison(&mut self, service: ServiceKind, now_ms: u64) -> bool {
        if !self.connected
            || !matches!(self.phase, Phase::Idle)
            || !self
                .settings
                .services()
                .enabled_services()
                .contains(&service)
        {
            return false;
        }
        let cost = 2 * (ProbeTarget::Service { service }).expected_bytes() as u64;
        if !self.can_spend_probe(cost, self.switch_check_cost(), false, now_ms) {
            return false;
        }
        self.history.record_spent_bytes(cost, now_ms);
        true
    }

    fn switch_check_cost(&self) -> u64 {
        // Проверка B и, при отказе B, проверка восстановленного исходного выхода.
        let verify_size = ProbeTarget::VerifyActiveRoute.expected_bytes() as u64;
        if self.active_node_id.is_some() {
            2 * verify_size
        } else {
            verify_size
        }
    }

    fn can_spend(&mut self, cost: u64, now_ms: u64) -> bool {
        self.can_spend_probe(cost, 0, true, now_ms)
    }

    fn can_spend_run_probe(&mut self, cost: u64, follow_up: u64, now_ms: u64) -> bool {
        let recovery = !self.discovery_ready
            && self.run_trigger.is_some_and(|trigger| {
                trigger == SelectionTrigger::InitialVerifyFailed
                    || (Self::is_background_trigger(trigger)
                        && self.consecutive_active_failures > 0)
            });
        // В Recovery проверяем доступность каждой пробы по фактическому остатку.
        // Полную стоимость Verify и отката проверяем перед применением кандидата.
        let follow_up = if recovery { 0 } else { follow_up };
        self.can_spend_probe(cost, follow_up, recovery, now_ms)
    }

    fn can_spend_probe(&mut self, cost: u64, follow_up: u64, emergency: bool, now_ms: u64) -> bool {
        let policy = compute_policy(
            &self.settings,
            &self.network,
            self.connected,
            self.manual_mode,
        );
        let pending_bytes: u64 = self
            .pending_probes
            .values()
            .filter(|probe| {
                probe.target != ProbeTarget::WinnerSpeed
                    && now_ms.saturating_sub(probe.issued_at_ms) <= ACCOUNTING_WINDOW_MS
            })
            .map(|probe| {
                probe.target.expected_bytes() as u64
                    + if probe.experiment_pair {
                        ProbeTarget::ExperimentCloudflare192K.expected_bytes() as u64
                    } else {
                        0
                    }
            })
            .sum();
        let reserve = if emergency {
            0
        } else {
            policy.emergency_reserve_bytes
        };
        // Даже без тела Discovery не запускает новые пробы по достижении границы.
        let cost = if emergency { cost } else { cost.max(1) };
        self.history.can_spend_bytes(
            cost.saturating_add(pending_bytes)
                .saturating_add(follow_up.max(reserve)),
            policy.hourly_byte_budget,
            now_ms,
        )
    }

    fn pending_ping_count(&self, run_id: u64) -> usize {
        self.pending_probes
            .values()
            .filter(|p| p.run_id == run_id && p.target == ProbeTarget::Ping)
            .count()
    }

    fn fill_ping_slots(&mut self, run_id: u64, now_ms: u64, cmds: &mut Vec<SmartCommand>) {
        if self.ping_backlog.is_empty() {
            return;
        }
        let policy = compute_policy(
            &self.settings,
            &self.network,
            self.connected,
            self.manual_mode,
        );
        let busy = self.pending_ping_count(run_id);
        if (busy > 0 && !policy.stream_pings)
            || !self.can_spend_probe(TRANSFER_64K_BYTES as u64, 0, false, now_ms)
        {
            return;
        }
        for _ in busy..policy.ping_batch_size {
            let Some(node) = self.ping_backlog.pop_front() else {
                break;
            };
            self.issue_probe(run_id, node, ProbeTarget::Ping, now_ms, cmds);
        }
    }

    /// В очереди остаются только узлы исходного набора этого запуска.
    /// При наличии готового узла следующая короткая серия идёт одновременно
    /// с одной передачей. Пробы без ответа тоже получают шанс на передачу.
    fn order_survey(&mut self, now_ms: u64, cmds: &mut Vec<SmartCommand>) -> bool {
        let Phase::ProbingTransfer {
            run_id,
            trigger,
            depth,
            queue,
            ..
        } = &mut self.phase
        else {
            return false;
        };
        let (run_id, trigger, depth) = (*run_id, *trigger, *depth);
        if !matches!(
            trigger,
            SelectionTrigger::Startup | SelectionTrigger::ManualRefresh
        ) {
            return true;
        }

        let mut queue = std::mem::take(queue);
        // Выход с подтверждённой историей в голове очереди начинает GET сразу.
        if trigger == SelectionTrigger::Startup
            && queue
                .front()
                .is_some_and(|node| self.direct_startup_transfer(node, now_ms))
        {
            if let Phase::ProbingTransfer { queue: current, .. } = &mut self.phase {
                *current = queue;
            }
            return true;
        }
        self.fill_ping_slots(run_id, now_ms, cmds);
        let waiting = |node: &NodeDescriptor| {
            self.ping_backlog.iter().any(|n| n.id == node.id)
                || self.pending_probes.values().any(|p| {
                    p.run_id == run_id && p.target == ProbeTarget::Ping && p.node.id == node.id
                })
        };
        let (delayed, ready): (Vec<_>, Vec<_>) = queue.drain(..).partition(waiting);
        if ready.is_empty() && !delayed.is_empty() {
            if self.pending_ping_count(run_id) > 0 {
                self.phase = Phase::PingOrdering {
                    run_id,
                    trigger,
                    depth,
                    queue: delayed.into(),
                };
                self.phase_deadline_ms = now_ms.saturating_add(EXECUTOR_TIMEOUT_MS);
                return false;
            }
            self.budget_limited = true;
        } else {
            let mut ordered = build_candidate_queue(
                &ready,
                &self.history,
                self.network.generation,
                now_ms,
                self.active_node_id.as_deref(),
                true,
                self.settings.keep_high_ping,
                ready.len(),
                self.settings.lte_filter.policy,
                self.network.kind,
            );
            if compute_policy(
                &self.settings,
                &self.network,
                self.connected,
                self.manual_mode,
            )
            .stream_pings
            {
                // На домашней сети не задерживаем рабочий ответ ради выхода с неудачным /delay.
                // Такие узлы остаются в очереди и тоже получат проверку тела.
                ordered.sort_by_key(|node| {
                    !self
                        .history
                        .latest(
                            self.network.generation,
                            &node.id,
                            node.revision,
                            ProbeTarget::Ping,
                            now_ms,
                        )
                        .is_some_and(|entry| entry.outcome == ProbeOutcome::Ready)
                });
            }
            ordered.sort_by_key(|node| {
                (
                    trigger == SelectionTrigger::Startup
                        && !self.direct_startup_transfer(node, now_ms),
                    trigger == SelectionTrigger::Startup
                        && self.history.reputation(node, self.network.kind, now_ms) == Some(false),
                    node.is_ru && self.active_node_id.as_ref() != Some(&node.id),
                )
            });
            queue.extend(ordered);
            queue.extend(delayed);
        }
        if let Phase::ProbingTransfer { queue: current, .. } = &mut self.phase {
            *current = queue;
        }
        true
    }

    fn dispatch_next_transfer_probe(&mut self, now_ms: u64, cmds: &mut Vec<SmartCommand>) {
        // При запуске служба уже проверила рабочий маршрут. Собираем четыре
        // подтверждённых резерва. Явное обновление сохраняет полный обход.
        if let Phase::ProbingTransfer {
            run_id,
            trigger: SelectionTrigger::Startup,
            depth,
            mode,
            ..
        } = self.phase
        {
            if self.startup_deadline_ms.is_some() || self.checked_nodes.len() >= 5 {
                let ready = self.checked_evaluations(depth, now_ms);
                let reserves: Vec<_> = ready
                    .iter()
                    .filter(|e| {
                        self.active_node_id.as_ref() != Some(&e.node_id)
                            && e.is_confirmed_for_failover(depth)
                    })
                    .map(|e| e.node_id.clone())
                    .take(4)
                    .collect();
                let active = ready
                    .iter()
                    .find(|e| self.active_node_id.as_ref() == Some(&e.node_id));
                let reserve = ready.iter().find(|e| reserves.first() == Some(&e.node_id));
                if self.startup_deadline_ms.is_some() && !self.discovery_ready {
                    if let Some((active, reserve)) = active.zip(reserve) {
                        if active.latest_64k_outcome == Some(ProbeOutcome::Ready)
                            && (!self.switch_authorized()
                                || ((!active.is_ru || reserve.is_ru)
                                    && (self.network.kind != NetworkKind::Cellular
                                        || Self::active_is_close(active, reserve))))
                        {
                            self.discovery_ready = true;
                            self.last_decision = SmartDecisionSummary::Keep {
                                node_id: active.node_id.clone(),
                                reason: "подтверждён первый резерв".into(),
                            };
                        } else if self.switch_authorized() {
                            let Phase::ProbingTransfer { queue, .. } = &mut self.phase else {
                                unreachable!()
                            };
                            let queue = std::mem::take(queue);
                            self.start_enhanced_or_decide(
                                run_id,
                                mode,
                                SelectionTrigger::Startup,
                                depth,
                                queue,
                                now_ms,
                                cmds,
                            );
                            return;
                        }
                    }
                }
                if self.discovery_ready {
                    self.finalists = reserves.iter().cloned().collect();
                }
                let full = if self.startup_deadline_ms.is_some() {
                    reserves.len() >= 4
                } else {
                    ready.iter().any(|e| {
                        self.active_node_id.as_ref() == Some(&e.node_id)
                            && e.latest_64k_outcome == Some(ProbeOutcome::Ready)
                            && !e.is_ru
                    }) && ready
                        .iter()
                        .filter(|e| !e.is_ru && self.is_eligible(e, mode, depth))
                        .count()
                        >= 5
                };
                if full {
                    self.ping_backlog.clear();
                    self.start_enhanced_or_decide(
                        run_id,
                        mode,
                        SelectionTrigger::Startup,
                        depth,
                        VecDeque::new(),
                        now_ms,
                        cmds,
                    );
                    return;
                }
            }
        }
        while self.order_survey(now_ms, cmds) {
            let Phase::ProbingTransfer {
                run_id,
                mode,
                trigger,
                depth,
                queue,
            } = &mut self.phase
            else {
                return;
            };
            let (run_id, mode, trigger, depth) = (*run_id, *mode, *trigger, *depth);
            // Аварийный запуск по-прежнему завершаем при первом подтверждённом резерве.
            let recovered = trigger == SelectionTrigger::InitialVerifyFailed
                && self.checked_nodes.iter().any(|id| {
                    self.nodes
                        .iter()
                        .find(|node| node.id == *id)
                        .is_some_and(|node| {
                            evaluate_node(node, &self.history, self.network.generation, now_ms, &[])
                                .is_confirmed_for_failover(EffectiveCheckDepth::Basic)
                        })
                });
            let next = if recovered { None } else { queue.pop_front() };
            let Some(desc) = next else {
                self.start_enhanced_or_decide(
                    run_id,
                    mode,
                    trigger,
                    depth,
                    VecDeque::new(),
                    now_ms,
                    cmds,
                );
                return;
            };

            let is_active = self.active_node_id.as_ref() == Some(&desc.id);
            let mut follow_up = 0;
            if !is_active && !self.discovery_ready && self.switch_authorized() {
                if self.evaluation(&desc, now_ms, &[]).transfer_64k_ready_count == 0 {
                    follow_up += TRANSFER_64K_BYTES as u64;
                }
                follow_up += self.switch_check_cost();
                if self.require_extended {
                    follow_up += ProbeTarget::Transfer256K.expected_bytes() as u64;
                }
            }
            let experiment_pair = experiment_pair_variant().filter(|_| {
                !self.discovery_ready
                    && depth == EffectiveCheckDepth::Enhanced
                    && matches!(
                        trigger,
                        SelectionTrigger::Startup | SelectionTrigger::ManualRefresh
                    )
                    && self.settings.check_telegram
                    && self.settings.check_cloudflare
            });
            let experiment_pair = experiment_pair.filter(|_| {
                self.can_spend_run_probe(
                    TRANSFER_64K_BYTES as u64
                        + ProbeTarget::ExperimentCloudflare192K.expected_bytes() as u64,
                    follow_up,
                    now_ms,
                )
            });
            if experiment_pair.is_some()
                || self.can_spend_run_probe(TRANSFER_64K_BYTES as u64, follow_up, now_ms)
            {
                self.issue_probe_with_pair(
                    run_id,
                    desc,
                    ProbeTarget::Transfer64K,
                    now_ms,
                    cmds,
                    experiment_pair,
                );
                return;
            }
            self.budget_limited = true;
        }
    }

    fn issue_probe(
        &mut self,
        run_id: u64,
        node: NodeDescriptor,
        target: ProbeTarget,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        self.issue_probe_with_pair(run_id, node, target, now_ms, cmds, None);
    }

    fn issue_probe_with_pair(
        &mut self,
        run_id: u64,
        node: NodeDescriptor,
        target: ProbeTarget,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
        experiment_pair: Option<&str>,
    ) {
        debug_assert!(self.node_allowed(&node));
        let attempt = self.alloc_attempt();
        let session_gen = self.session_gen;
        let network_gen = self.network.generation;
        let node_id = node.id.clone();
        let node_revision = node.revision;
        let timeout_ms = match target {
            ProbeTarget::Ping => PING_TIMEOUT_MS,
            ProbeTarget::Transfer256K | ProbeTarget::WinnerSpeed => MAX_SLOW_256K_MS,
            _ if target.is_heavy_transfer() => MAX_SLOW_TRANSFER_MS,
            _ => SERVICE_TIMEOUT_MS,
        };
        let timeout_ms = match (&self.phase, target) {
            (
                Phase::EnhancedChecks {
                    service_deadline_ms: Some(deadline),
                    ..
                },
                ProbeTarget::Service { service },
            ) => {
                let deadline = (*deadline).min(self.startup_deadline_ms.unwrap_or(u64::MAX));
                let remaining =
                    deadline.saturating_sub(now_ms.saturating_add(PROBE_RESULT_GRACE_MS)) as u32;
                let limit = if service == ServiceKind::Youtube {
                    PING_TIMEOUT_MS
                } else {
                    timeout_ms
                };
                limit.min(remaining)
            }
            _ => timeout_ms,
        };
        let max_idle_ms = if target == ProbeTarget::Ping {
            PING_TIMEOUT_MS
        } else {
            STALL_IDLE_MS
        };
        // Дополнительный /delay не должен менять срок уже идущей загрузки.
        if target != ProbeTarget::Ping {
            self.phase_deadline_ms =
                now_ms.saturating_add(u64::from(timeout_ms) + PROBE_RESULT_GRACE_MS);
        } else if matches!(self.phase, Phase::PingOrdering { .. }) {
            // При пополнении очереди отсчитываем срок от последней выданной пробы.
            self.phase_deadline_ms = now_ms.saturating_add(EXECUTOR_TIMEOUT_MS);
        }
        let verify_active_route = !self.discovery_ready
            && self.run_trigger.is_some_and(Self::is_background_trigger)
            && self.active_node_id.as_ref() == Some(&node_id)
            && target.is_heavy_transfer();
        self.pending_probes.insert(
            attempt,
            PendingProbe {
                session_gen,
                network_gen,
                run_id,
                node,
                target,
                issued_at_ms: now_ms,
                experiment_pair: experiment_pair.is_some(),
                checks_active_route: verify_active_route
                    && matches!(target, ProbeTarget::Transfer64K | ProbeTarget::Transfer256K),
            },
        );
        if target == ProbeTarget::VerifyActiveRoute {
            cmds.push(SmartCommand::VerifyActiveRoute {
                session_gen,
                network_gen,
                run_id,
                node_id,
                node_revision,
                attempt,
                timeout_ms,
                max_idle_ms,
            });
        } else {
            cmds.push(SmartCommand::RunProbe {
                session_gen,
                network_gen,
                run_id,
                node_id,
                node_revision,
                attempt,
                target,
                timeout_ms,
                max_idle_ms,
                allow_slow_extension: target.is_heavy_transfer(),
                verify_active_route,
                experiment_pair: experiment_pair.map(str::to_owned),
            });
        }
    }

    fn accept_observation(
        &mut self,
        obs: ProbeObservation,
        verify: bool,
        prepaid: bool,
        now_ms: u64,
    ) -> Option<(ProbeOutcome, Option<u64>)> {
        let probe = self.pending_probes.get(&obs.attempt)?;
        if probe.experiment_pair != prepaid || !probe.matches(&obs, verify) {
            return None;
        }
        let active_probe_issued_at_ms = (probe.checks_active_route
            && self.active_node_id.as_ref() == Some(&obs.node_id))
        .then_some(probe.issued_at_ms);
        self.pending_probes.remove(&obs.attempt);
        if self.phase.run_id() != Some(obs.run_id)
            || self.session_gen != obs.session_gen
            || self.network.generation != obs.network_gen
            || self.profile_revision != self.run_profile_revision
            || now_ms >= self.phase_deadline_ms
            || matches!(self.phase, Phase::RollingBack { .. })
        {
            if !prepaid {
                self.history
                    .record_probe_bytes(obs.target, obs.bytes_read as u64, now_ms);
            }
            return None;
        }
        let outcome = if prepaid {
            self.history.record_pair_admission(obs, now_ms)
        } else {
            self.history.record(obs, now_ms)
        };
        Some((outcome, active_probe_issued_at_ms))
    }

    fn handle_experiment_pair(
        &mut self,
        telegram: ProbeObservation,
        cloudflare: ProbeObservation,
        cloudflare_64k: Option<ProbeObservation>,
        account_only: bool,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        let telegram_target = ProbeTarget::Service {
            service: ServiceKind::Telegram,
        };
        if telegram.target != telegram_target
            || cloudflare.target != ProbeTarget::ExperimentCloudflare192K
            || !self
                .pending_probes
                .get(&telegram.attempt)
                .is_some_and(|probe| {
                    probe.experiment_pair
                        && [&telegram, &cloudflare].into_iter().all(|obs| {
                            let mut identity = obs.clone();
                            identity.target = ProbeTarget::Transfer64K;
                            obs.attempt == telegram.attempt && probe.matches(&identity, false)
                        })
                })
        {
            return;
        }

        self.history.record_spent_bytes(
            (telegram.bytes_read as u64).saturating_add(cloudflare.bytes_read as u64),
            now_ms,
        );
        if account_only
            || self.phase.run_id() != Some(telegram.run_id)
            || telegram.session_gen != self.session_gen
            || telegram.network_gen != self.network.generation
            || self.profile_revision != self.run_profile_revision
            || matches!(self.phase, Phase::RollingBack { .. })
        {
            self.pending_probes.remove(&telegram.attempt);
            return;
        }
        let mut admission = telegram.clone();
        if now_ms < self.phase_deadline_ms
            && !self
                .startup_deadline()
                .is_some_and(|deadline| now_ms >= deadline)
        {
            self.history.record_prepaid(telegram.clone(), now_ms);
            self.history.record_prepaid(cloudflare.clone(), now_ms);
            let cloudflare_prefix = cloudflare_64k.filter(|prefix| {
                classify_observation(&cloudflare) == ProbeOutcome::Ready
                    && cloudflare.http_status == Some(200)
                    && prefix.attempt == cloudflare.attempt
                    && self.pending_probes[&prefix.attempt].matches(prefix, false)
                    && prefix.http_status == cloudflare.http_status
                    && prefix.tls_ms == cloudflare.tls_ms
                    && prefix.first_byte_ms == cloudflare.first_byte_ms
                    && prefix.bytes_16k_ms == cloudflare.bytes_16k_ms
                    && prefix.bytes_32k_ms == cloudflare.bytes_32k_ms
                    && prefix.elapsed_ms <= cloudflare.elapsed_ms
                    && prefix.max_idle_ms <= cloudflare.max_idle_ms
                    && classify_observation(prefix) == ProbeOutcome::Ready
            });
            if let Some(prefix) = cloudflare_prefix {
                admission = prefix;
            } else if classify_observation(&telegram) != ProbeOutcome::Ready {
                admission.verified = false;
            }
        }
        admission.target = ProbeTarget::Transfer64K;
        self.handle_probe_result(admission, true, now_ms, cmds);
    }

    fn handle_probe_result(
        &mut self,
        obs: ProbeObservation,
        prepaid: bool,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        let node_id = obs.node_id.clone();
        let run_id = obs.run_id;
        if self.phase.run_id() == Some(run_id) {
            self.expire_startup(now_ms, cmds);
        }
        let attempt = obs.attempt;
        let target = obs.target;
        let node_revision = obs.node_revision;
        let Some((outcome, active_probe_issued_at_ms)) =
            self.accept_observation(obs, false, prepaid, now_ms)
        else {
            if self.phase.run_id() == Some(run_id) {
                self.expire_phase(now_ms, cmds);
            }
            return;
        };

        if target == ProbeTarget::WinnerSpeed {
            self.phase = Phase::Idle;
            return;
        }
        if target == ProbeTarget::Transfer64K {
            self.history.record_reputation(
                &node_id,
                node_revision,
                self.network.kind,
                outcome,
                now_ms,
            );
        }
        if outcome != ProbeOutcome::LocalFailure && target == ProbeTarget::Transfer64K {
            if outcome == ProbeOutcome::Ready {
                self.last_failed_attempts.remove(&node_id);
            } else {
                self.last_failed_attempts.insert(node_id.clone(), attempt);
            }
        } else if outcome != ProbeOutcome::LocalFailure && target == ProbeTarget::Transfer256K {
            self.extended_nodes.insert(node_id.clone());
            if !matches!(outcome, ProbeOutcome::Ready | ProbeOutcome::Slow) {
                self.last_failed_attempts.insert(node_id.clone(), attempt);
            }
        }

        if target == ProbeTarget::Ping {
            let stream = compute_policy(
                &self.settings,
                &self.network,
                self.connected,
                self.manual_mode,
            )
            .stream_pings;
            if stream {
                self.fill_ping_slots(run_id, now_ms, cmds);
            }
            if (stream && outcome == ProbeOutcome::Ready) || self.pending_ping_count(run_id) == 0 {
                if let Phase::PingOrdering {
                    trigger,
                    depth,
                    queue,
                    ..
                } = &mut self.phase
                {
                    let (trigger, depth, queue) = (*trigger, *depth, std::mem::take(queue));
                    self.start_transfer_phase(
                        run_id,
                        RunMode::StartupOrRefresh,
                        trigger,
                        depth,
                        queue,
                        now_ms,
                        cmds,
                    );
                }
            }
            return;
        }

        match &mut self.phase {
            Phase::ProbingTransfer {
                mode,
                trigger,
                depth,
                ..
            } => {
                let (mode, trigger, depth) = (*mode, *trigger, *depth);
                self.checked_nodes.insert(node_id.clone());
                let Some(desc) = self.nodes.iter().find(|node| node.id == node_id).cloned() else {
                    return;
                };
                let is_active = self.active_node_id.as_ref() == Some(&node_id);
                if is_active && mode == RunMode::BackgroundFailover {
                    let transfer_passed =
                        matches!(outcome, ProbeOutcome::Ready | ProbeOutcome::Slow);
                    let needs_bulk = transfer_passed
                        && trigger == SelectionTrigger::StallSuspected
                        && !self.healthy_route.bulk_is_fresh(now_ms);
                    if transfer_passed {
                        self.consecutive_active_failures = 0;
                    }
                    if needs_bulk
                        && self.can_spend_run_probe(
                            ProbeTarget::Transfer256K.expected_bytes() as u64,
                            0,
                            now_ms,
                        )
                    {
                        let Phase::ProbingTransfer { queue, .. } = &mut self.phase else {
                            unreachable!()
                        };
                        let mut remaining_queue = std::mem::take(queue);
                        remaining_queue.retain(|node| node.id != node_id);
                        self.phase = Phase::EnhancedChecks {
                            run_id,
                            mode,
                            depth,
                            pending_probes: VecDeque::new(),
                            service_deadline_ms: None,
                            remaining_queue,
                        };
                        // Итог проверки рабочего выхода определит проба 256 КиБ.
                        if active_probe_issued_at_ms.is_some() {
                            self.passive_observer.advance_clock(now_ms);
                        }
                        self.issue_probe(run_id, desc, ProbeTarget::Transfer256K, now_ms, cmds);
                        return;
                    }
                    if let Some(issued_at_ms) = active_probe_issued_at_ms {
                        self.passive_observer
                            .correlate_health(outcome, issued_at_ms, now_ms);
                    }
                    if outcome == ProbeOutcome::LocalFailure {
                        self.phase = Phase::Idle;
                        if self.consecutive_active_failures > 0 {
                            self.schedule_retry(
                                trigger,
                                now_ms,
                                ACTIVE_CONFIRM_DELAY_MS,
                                "локальное ожидание пробы",
                                cmds,
                            );
                        }
                        return;
                    }
                    if transfer_passed {
                        if needs_bulk {
                            self.budget_limited = true;
                            self.enter_backoff(
                                now_ms,
                                "достигнут часовой бюджет трафика проб",
                                cmds,
                            );
                        } else if trigger == SelectionTrigger::StallSuspected {
                            self.healthy_route.confirmed(now_ms, false);
                            self.keep(
                                node_id,
                                "передача подтверждена, большая проверка ещё актуальна",
                            );
                        } else {
                            self.keep(node_id, "текущий сервер прошёл контрольную передачу");
                        }
                        return;
                    }

                    self.healthy_route = HealthyRoute::default();
                    self.consecutive_active_failures =
                        self.consecutive_active_failures.saturating_add(1);
                    self.require_extended |=
                        depth == EffectiveCheckDepth::Enhanced && outcome == ProbeOutcome::Stalled;
                    if self.consecutive_active_failures < 2 {
                        if trigger == SelectionTrigger::StallSuspected {
                            let Phase::ProbingTransfer { queue, .. } = &mut self.phase else {
                                unreachable!()
                            };
                            queue.push_front(desc);
                        } else {
                            let reason = "единичный сбой, ждём повторного подтверждения";
                            self.keep(node_id, reason);
                            self.schedule_retry(
                                trigger,
                                now_ms,
                                ACTIVE_CONFIRM_DELAY_MS,
                                reason,
                                cmds,
                            );
                            return;
                        }
                    } else if now_ms < self.cooldown_until_ms {
                        self.keep(node_id, "пауза стабилизации после недавней смены");
                        return;
                    }
                } else if !is_active && outcome == ProbeOutcome::Ready {
                    let eval = self.evaluation(&desc, now_ms, &[]);
                    let mut follow_up = 0;
                    if !self.discovery_ready && self.switch_authorized() {
                        follow_up += self.switch_check_cost();
                        if self.require_extended {
                            follow_up += ProbeTarget::Transfer256K.expected_bytes() as u64;
                        }
                    }
                    if eval.needs_confirmation() {
                        if self.can_spend_run_probe(TRANSFER_64K_BYTES as u64, follow_up, now_ms) {
                            let Phase::ProbingTransfer { queue, .. } = &mut self.phase else {
                                unreachable!()
                            };
                            let remaining_queue = std::mem::take(queue);
                            self.phase = Phase::ConfirmingCandidate {
                                run_id,
                                mode,
                                trigger,
                                depth,
                                candidate: desc.clone(),
                                remaining_queue,
                            };
                            self.issue_probe(run_id, desc, ProbeTarget::Transfer64K, now_ms, cmds);
                            return;
                        }
                        self.budget_limited = true;
                    } else if mode == RunMode::BackgroundFailover
                        && eval.is_confirmed_for_failover(EffectiveCheckDepth::Basic)
                    {
                        let Phase::ProbingTransfer { queue, .. } = &mut self.phase else {
                            unreachable!()
                        };
                        let remaining_queue = std::mem::take(queue);
                        self.start_enhanced_or_decide(
                            run_id,
                            mode,
                            trigger,
                            depth,
                            remaining_queue,
                            now_ms,
                            cmds,
                        );
                        return;
                    }
                }

                self.dispatch_next_transfer_probe(now_ms, cmds);
            }
            Phase::ConfirmingCandidate {
                mode,
                trigger,
                depth,
                candidate,
                remaining_queue,
                ..
            } => {
                let (mode, trigger, depth) = (*mode, *trigger, *depth);
                let candidate = candidate.clone();
                let remaining_queue = std::mem::take(remaining_queue);
                if mode == RunMode::BackgroundFailover
                    && self
                        .evaluation(&candidate, now_ms, &[])
                        .is_confirmed_for_failover(EffectiveCheckDepth::Basic)
                {
                    self.start_enhanced_or_decide(
                        run_id,
                        mode,
                        trigger,
                        depth,
                        remaining_queue,
                        now_ms,
                        cmds,
                    );
                } else {
                    self.start_transfer_phase(
                        run_id,
                        mode,
                        trigger,
                        depth,
                        remaining_queue,
                        now_ms,
                        cmds,
                    );
                }
            }
            Phase::EnhancedChecks {
                mode: RunMode::BackgroundFailover,
                remaining_queue,
                ..
            } if self.active_node_id.as_ref() == Some(&node_id) => {
                if let Some(issued_at_ms) = active_probe_issued_at_ms {
                    self.passive_observer
                        .correlate_health(outcome, issued_at_ms, now_ms);
                }
                if outcome == ProbeOutcome::LocalFailure {
                    self.phase = Phase::Idle;
                    self.schedule_retry(
                        SelectionTrigger::StallSuspected,
                        now_ms,
                        ACTIVE_CONFIRM_DELAY_MS,
                        "локальное ожидание пробы",
                        cmds,
                    );
                    return;
                }
                if outcome == ProbeOutcome::Ready {
                    self.consecutive_active_failures = 0;
                    self.healthy_route.confirmed(now_ms, true);
                    self.keep(
                        node_id,
                        "текущий сервер прошёл увеличенную контрольную передачу",
                    );
                    return;
                }
                // Если A всё ещё передаёт данные, такой же медленный B не улучшит связь.
                self.slow_active_bulk = outcome == ProbeOutcome::Slow;
                self.consecutive_active_failures =
                    self.consecutive_active_failures.saturating_add(1);
                if self.consecutive_active_failures < 2 {
                    let Some(desc) = self.nodes.iter().find(|node| node.id == node_id).cloned()
                    else {
                        return;
                    };
                    if self.can_spend_run_probe(target.expected_bytes() as u64, 0, now_ms) {
                        self.issue_probe(run_id, desc, target, now_ms, cmds);
                    } else {
                        self.enter_backoff(now_ms, "достигнут часовой бюджет трафика проб", cmds);
                    }
                } else if now_ms < self.cooldown_until_ms {
                    self.keep(node_id, "пауза стабилизации после недавней смены");
                } else {
                    let queue = std::mem::take(remaining_queue);
                    self.start_transfer_phase(
                        run_id,
                        RunMode::BackgroundFailover,
                        SelectionTrigger::StallSuspected,
                        EffectiveCheckDepth::Enhanced,
                        queue,
                        now_ms,
                        cmds,
                    );
                }
            }
            Phase::EnhancedChecks { .. } => self.dispatch_next_enhanced_probe(now_ms, cmds),
            _ => {}
        }
    }

    fn start_enhanced_or_decide(
        &mut self,
        run_id: u64,
        mode: RunMode,
        trigger: SelectionTrigger,
        depth: EffectiveCheckDepth,
        remaining_queue: VecDeque<NodeDescriptor>,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        let survey = matches!(
            trigger,
            SelectionTrigger::Startup | SelectionTrigger::ManualRefresh
        );
        if !survey && depth == EffectiveCheckDepth::Basic {
            self.finalize_decision(run_id, mode, depth, remaining_queue, now_ms, cmds);
            return;
        }
        let services = self.settings.services().enabled_services();
        let evals = self.checked_evaluations(depth, now_ms);
        let mut finalists: Vec<_> = evals
            .iter()
            .filter(|e| self.is_eligible(e, mode, EffectiveCheckDepth::Basic))
            .filter(|e| {
                mode != RunMode::BackgroundFailover
                    || e.is_confirmed_for_failover(EffectiveCheckDepth::Enhanced)
            })
            .take(if survey { 5 } else { 1 })
            .collect();
        if survey {
            // При равном качестве оставляем место текущему выходу, даже если
            // по одному лишь времени он чуть ниже пятого. Резервы подтверждены дважды.
            if let Some(active) = evals.iter().find(|e| {
                self.active_node_id.as_ref() == Some(&e.node_id) && self.is_eligible(e, mode, depth)
            }) {
                if !finalists.iter().any(|e| e.node_id == active.node_id)
                    && (trigger == SelectionTrigger::Startup
                        || !self.switch_authorized()
                        || finalists
                            .first()
                            .is_some_and(|best| Self::active_is_close(active, best)))
                {
                    finalists.truncate(4);
                    finalists.push(active);
                }
            }
            self.finalists = finalists.iter().map(|e| e.node_id.clone()).collect();
        }
        let need_extended = depth == EffectiveCheckDepth::Enhanced
            && (self.require_extended || survey || self.consecutive_active_failures >= 2);

        let mut pending = VecDeque::new();
        let mut service_probes = VecDeque::new();
        for (index, candidate) in finalists.into_iter().enumerate() {
            let Some(node) = self.nodes.iter().find(|n| n.id == candidate.node_id) else {
                continue;
            };
            if need_extended
                && (self.require_extended || index == 0)
                && !self.extended_nodes.contains(&node.id)
            {
                let target = ProbeTarget::Transfer256K;
                let cached = self.history.latest(
                    self.network.generation,
                    &node.id,
                    node.revision,
                    target,
                    now_ms,
                );
                if self.require_extended || cached.is_none() {
                    pending.push_back((node.clone(), target));
                }
            }
            for &service in &services {
                if service == ServiceKind::Youtube && !survey && experiment_pair_variant().is_some()
                {
                    continue;
                }
                let target = ProbeTarget::Service { service };
                let paired_this_run = service == ServiceKind::Telegram
                    && self
                        .history
                        .latest(
                            self.network.generation,
                            &node.id,
                            node.revision,
                            ProbeTarget::ExperimentCloudflare192K,
                            now_ms,
                        )
                        .is_some_and(|sample| sample.obs.run_id == run_id);
                if (trigger == SelectionTrigger::ManualRefresh && !paired_this_run)
                    || self
                        .history
                        .latest(
                            self.network.generation,
                            &node.id,
                            node.revision,
                            target,
                            now_ms,
                        )
                        .is_none()
                {
                    service_probes.push_back((node.clone(), target));
                }
            }
        }

        pending.append(&mut service_probes);
        self.phase = Phase::EnhancedChecks {
            run_id,
            mode,
            depth,
            pending_probes: pending,
            service_deadline_ms: None,
            remaining_queue,
        };
        self.dispatch_next_enhanced_probe(now_ms, cmds);
    }

    fn dispatch_next_enhanced_probe(&mut self, now_ms: u64, cmds: &mut Vec<SmartCommand>) {
        while let Phase::EnhancedChecks {
            run_id,
            mode,
            depth,
            pending_probes,
            service_deadline_ms,
            remaining_queue,
        } = &mut self.phase
        {
            let (run_id, mode, depth) = (*run_id, *mode, *depth);
            let Some((desc, target)) = pending_probes.pop_front() else {
                let remaining_queue = std::mem::take(remaining_queue);
                self.finalize_decision(run_id, mode, depth, remaining_queue, now_ms, cmds);
                return;
            };
            if target
                == (ProbeTarget::Service {
                    service: ServiceKind::Cloudflare,
                })
                && self
                    .history
                    .has_cloudflare_download(self.network.generation, &desc, now_ms)
            {
                continue;
            }
            if matches!(target, ProbeTarget::Service { .. }) {
                let deadline = *self
                    .optional_service_deadline_ms
                    .get_or_insert_with(|| now_ms.saturating_add(OPTIONAL_SERVICE_WINDOW_MS));
                *service_deadline_ms = Some(deadline);
                let deadline = deadline.min(self.startup_deadline_ms.unwrap_or(u64::MAX));
                if deadline.saturating_sub(now_ms) <= PROBE_RESULT_GRACE_MS {
                    pending_probes.clear();
                    continue;
                }
            }
            let reserve = if self.switch_authorized() {
                self.switch_check_cost()
            } else {
                0
            };
            let cost = target.expected_bytes() as u64;
            let affordable = if matches!(target, ProbeTarget::Service { .. }) {
                self.can_spend_probe(cost, reserve, false, now_ms)
            } else {
                self.can_spend_run_probe(cost, reserve, now_ms)
            };
            if affordable {
                self.issue_probe(run_id, desc, target, now_ms, cmds);
                return;
            }
            self.budget_limited = true;
        }
    }

    fn checked_evaluations(&self, depth: EffectiveCheckDepth, now_ms: u64) -> Vec<NodeEvaluation> {
        let services = if depth == EffectiveCheckDepth::Enhanced {
            self.settings.services().enabled_services()
        } else {
            Vec::new()
        };
        let mut evals: Vec<_> = self
            .nodes
            .iter()
            .filter(|node| self.node_allowed(node) && self.checked_nodes.contains(&node.id))
            .map(|node| self.evaluation(node, now_ms, &services))
            .collect();
        rank_evaluations(&mut evals, depth);
        evals
    }

    fn is_eligible(
        &self,
        eval: &NodeEvaluation,
        mode: RunMode,
        depth: EffectiveCheckDepth,
    ) -> bool {
        let is_active = self.active_node_id.as_deref() == Some(eval.node_id.as_str());
        if is_active {
            return mode == RunMode::StartupOrRefresh && eval.is_admitted_for_startup(depth);
        }
        eval.is_confirmed_for_failover(depth)
            && (depth == EffectiveCheckDepth::Basic
                || !self.require_extended
                || (self.extended_nodes.contains(&eval.node_id)
                    && (eval.transfer_256k_outcome == Some(ProbeOutcome::Ready)
                        || (!self.slow_active_bulk
                            && eval.transfer_256k_outcome == Some(ProbeOutcome::Slow)))))
    }

    fn active_is_close(current: &NodeEvaluation, best: &NodeEvaluation) -> bool {
        current.latest_64k_outcome == Some(ProbeOutcome::Ready)
            && current.transfer_64k_score_ms.unwrap_or(u32::MAX)
                <= best
                    .transfer_64k_score_ms
                    .unwrap_or(u32::MAX)
                    .saturating_add(250)
    }

    fn continue_discovery(
        &mut self,
        run_id: u64,
        queue: VecDeque<NodeDescriptor>,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) -> bool {
        if queue.is_empty()
            || self
                .startup_deadline_ms
                .is_some_and(|deadline| now_ms >= deadline)
        {
            return false;
        }
        let depth = self.effective_depth();
        if self.run_trigger.is_some_and(Self::is_background_trigger) {
            self.optional_service_deadline_ms = None;
        }
        // Режим очереди меняется, а происхождение запуска сохраняется для замера победителя.
        self.run_profile_revision = self.profile_revision;
        self.startup_deadline_ms
            .get_or_insert(now_ms.saturating_add(30_000));
        self.require_extended = false;
        self.discovery_ready = true;
        self.start_transfer_phase(
            run_id,
            RunMode::StartupOrRefresh,
            SelectionTrigger::Startup,
            depth,
            queue,
            now_ms,
            cmds,
        );
        true
    }

    fn finalize_decision(
        &mut self,
        run_id: u64,
        mode: RunMode,
        depth: EffectiveCheckDepth,
        remaining_queue: VecDeque<NodeDescriptor>,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        if self.discovery_ready {
            self.finalists = self
                .checked_evaluations(depth, now_ms)
                .into_iter()
                .filter(|e| {
                    self.active_node_id.as_ref() != Some(&e.node_id)
                        && e.is_confirmed_for_failover(depth)
                })
                .take(4)
                .map(|e| e.node_id)
                .collect();
            self.discovery_ready = false;
            self.phase = Phase::Idle;
            self.measure_winner(run_id, now_ms, cmds);
            return;
        }
        let evals = self.checked_evaluations(depth, now_ms);
        let Some(best) = evals.iter().find(|e| {
            self.is_eligible(e, mode, depth)
                && (mode != RunMode::StartupOrRefresh
                    || self.run_trigger == Some(SelectionTrigger::InitialVerifyFailed)
                    || self.finalists.contains(&e.node_id))
        }) else {
            if (mode == RunMode::BackgroundFailover || self.startup_deadline_ms.is_some())
                && !remaining_queue.is_empty()
            {
                let trigger = self.run_trigger.unwrap_or(SelectionTrigger::BackgroundTick);
                self.start_transfer_phase(
                    run_id,
                    mode,
                    trigger,
                    depth,
                    remaining_queue,
                    now_ms,
                    cmds,
                );
                return;
            }
            let reason = if self.budget_limited {
                "достигнут часовой бюджет трафика проб"
            } else {
                "подтверждённый рабочий сервер не найден"
            };
            self.enter_backoff(now_ms, reason, cmds);
            return;
        };

        if let Some(current) = evals
            .iter()
            .find(|e| self.active_node_id.as_ref() == Some(&e.node_id))
        {
            if current.node_id == best.node_id {
                self.keep(current.node_id.clone(), "текущий сервер прошёл проверку");
                if !self.continue_discovery(run_id, remaining_queue, now_ms, cmds) {
                    self.measure_winner(run_id, now_ms, cmds);
                }
                return;
            }
            if mode == RunMode::StartupOrRefresh
                && self.finalists.contains(&current.node_id)
                && self.is_eligible(current, mode, depth)
                && (!current.is_ru || best.is_ru)
                && (Self::active_is_close(current, best)
                    || (self.run_trigger == Some(SelectionTrigger::Startup)
                        && self.network.kind != NetworkKind::Cellular
                        && current.latest_64k_outcome == Some(ProbeOutcome::Ready)))
                && current
                    .services_checked
                    .saturating_sub(current.services_passed)
                    <= best.services_checked.saturating_sub(best.services_passed)
            {
                self.keep(current.node_id.clone(), "текущий рабочий выход сохранён");
                if !self.continue_discovery(run_id, remaining_queue, now_ms, cmds) {
                    self.measure_winner(run_id, now_ms, cmds);
                }
                return;
            }
        }

        if !self.switch_authorized() {
            let node_id = best.node_id.clone();
            let reason = "обнаружен исправный резерв, автосмена отключена".to_string();
            self.phase = Phase::Idle;
            self.last_decision = SmartDecisionSummary::Recommended {
                node_id: node_id.clone(),
                reason: reason.clone(),
            };
            cmds.push(SmartCommand::NotifyRecommendation { node_id, reason });
            return;
        }
        if !self.can_spend(self.switch_check_cost(), now_ms) {
            self.enter_backoff(now_ms, "достигнут часовой бюджет трафика проб", cmds);
            return;
        }
        let Some(candidate) = self
            .nodes
            .iter()
            .find(|node| node.id == best.node_id)
            .cloned()
        else {
            return;
        };
        self.discovery_queue = remaining_queue;
        self.begin_switch(
            run_id,
            candidate,
            "выбран подтверждённый сервер".into(),
            now_ms,
            cmds,
        );
    }

    fn unmetered_wifi(&self) -> bool {
        self.network.kind == NetworkKind::Wifi && self.network.validated && !self.network.metered
    }

    fn measure_winner(&mut self, run_id: u64, now_ms: u64, cmds: &mut Vec<SmartCommand>) {
        if !self.settings.auto_winner_speed_test
            || !allows_winner_speed(&self.network, self.connected, self.manual_mode)
            || (self.recovered_initial_route && self.run_trigger == Some(SelectionTrigger::Startup))
            || !matches!(
                self.run_trigger,
                Some(SelectionTrigger::Startup | SelectionTrigger::ManualRefresh)
            )
        {
            return;
        }
        let Some(node) = self
            .nodes
            .iter()
            .find(|n| {
                self.node_allowed(n)
                    && Some(&n.id) == self.active_node_id.as_ref()
                    && self.checked_nodes.contains(&n.id)
            })
            .cloned()
        else {
            return;
        };
        // Смена уже сохранена. Длинная проба использует новую ревизию и не вызывает откат.
        self.run_profile_revision = self.profile_revision;
        self.phase = Phase::MeasuringWinner { run_id };
        self.issue_probe(run_id, node, ProbeTarget::WinnerSpeed, now_ms, cmds);
    }

    fn measure_selected_node(
        &mut self,
        node_id: &str,
        profile_revision: u64,
        trigger: SelectionTrigger,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        let explicit = trigger == SelectionTrigger::ManualWinnerSpeed;
        if !allows_winner_speed(&self.network, self.connected, self.manual_mode)
            || self.active_node_id.as_deref() != Some(node_id)
            || self.profile_revision != profile_revision
            || (!explicit && !self.finalists.iter().any(|id| id == node_id))
            || !(matches!(self.phase, Phase::Idle | Phase::MeasuringWinner { .. })
                || explicit && self.discovery_ready)
        {
            return;
        }
        let Some(node) = self
            .nodes
            .iter()
            .find(|n| n.id == node_id && self.node_allowed(n))
            .cloned()
        else {
            return;
        };
        let Some(t64) = self.history.latest(
            self.network.generation,
            &node.id,
            node.revision,
            ProbeTarget::Transfer64K,
            now_ms,
        ) else {
            return;
        };
        if t64.outcome != ProbeOutcome::Ready {
            return;
        }
        let policy = compute_policy(
            &self.settings,
            &self.network,
            self.connected,
            self.manual_mode,
        );
        let enabled_services = if policy.allow_service_probes {
            self.settings.services().enabled_services()
        } else {
            Vec::new()
        };
        let depth = self.effective_depth();
        if !evaluate_node(
            &node,
            &self.history,
            self.network.generation,
            now_ms,
            &enabled_services,
        )
        .is_admitted_for_startup(depth)
        {
            return;
        }
        if self.pending_probes.values().any(|p| {
            p.target == ProbeTarget::WinnerSpeed
                && p.node.id == node_id
                && p.network_gen == self.network.generation
        }) {
            return;
        }
        if !explicit
            && self
                .history
                .latest(
                    self.network.generation,
                    &node.id,
                    node.revision,
                    ProbeTarget::WinnerSpeed,
                    now_ms,
                )
                .is_some_and(|rate| {
                    rate.obs.attempt > t64.obs.attempt
                        && crate::smart::selection::body_speed_kbps(rate).is_some()
                })
        {
            return;
        }
        if self.discovery_ready || matches!(self.phase, Phase::MeasuringWinner { .. }) {
            self.cancel_inflight_if_needed("явный замер выбранного сервера Smart", now_ms, cmds);
        }
        let run_id = self.alloc_run_id();
        self.run_trigger = Some(trigger);
        self.run_profile_revision = self.profile_revision;
        self.phase = Phase::MeasuringWinner { run_id };
        self.issue_probe(run_id, node, ProbeTarget::WinnerSpeed, now_ms, cmds);
    }

    fn keep(&mut self, node_id: String, reason: &str) {
        self.phase = Phase::Idle;
        self.mass_failure_streak = 0;
        self.backoff_until_ms = 0;
        self.last_decision = SmartDecisionSummary::Keep {
            node_id,
            reason: reason.into(),
        };
    }

    fn report_failure(&mut self, code: &str, message: &str, cmds: &mut Vec<SmartCommand>) {
        self.last_decision = SmartDecisionSummary::Failed {
            code: code.into(),
            message: message.into(),
        };
        cmds.push(SmartCommand::ReportFailure {
            code: code.into(),
            message: message.into(),
        });
    }

    fn begin_switch(
        &mut self,
        run_id: u64,
        candidate: NodeDescriptor,
        reason: String,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        self.passive_observer.reset();
        let previous_id = self.active_node_id.clone();
        let node_id = candidate.id.clone();
        self.phase_deadline_ms = now_ms.saturating_add(EXECUTOR_TIMEOUT_MS);
        self.phase = Phase::ApplyingSwitch {
            run_id,
            candidate,
            previous_id: previous_id.clone(),
            reason,
        };
        cmds.push(SmartCommand::ApplyOutbound {
            run_id,
            session_gen: self.session_gen,
            expected_revision: self.run_profile_revision,
            node_id,
            previous_node_id: previous_id,
        });
    }

    fn handle_switch_applied(
        &mut self,
        run_id: u64,
        node_id: String,
        success: bool,
        error: Option<String>,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        if !self.matches_pending_apply(run_id, &node_id) {
            return;
        }
        let Phase::ApplyingSwitch {
            candidate,
            previous_id,
            reason,
            ..
        } = self.phase.clone()
        else {
            return;
        };
        if !success {
            let reason = error.unwrap_or_else(|| "не удалось применить выход".into());
            self.trigger_rollback_or_fail(run_id, reason, now_ms, cmds);
            return;
        }
        if now_ms >= self.phase_deadline_ms || !self.can_spend(self.switch_check_cost(), now_ms) {
            self.trigger_rollback_or_fail(
                run_id,
                "истёк срок операции или исчерпан бюджет трафика".into(),
                now_ms,
                cmds,
            );
            return;
        }

        self.phase = Phase::VerifyingSwitch {
            run_id,
            candidate_id: node_id,
            previous_id,
            reason,
        };
        self.issue_probe(
            run_id,
            candidate,
            ProbeTarget::VerifyActiveRoute,
            now_ms,
            cmds,
        );
    }

    fn handle_post_switch_verify(
        &mut self,
        run_id: u64,
        node_id: String,
        obs: ProbeObservation,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        if obs.run_id != run_id || obs.node_id != node_id {
            return;
        }
        let startup_sample =
            (self.run_trigger == Some(SelectionTrigger::InitialVerifyFailed)).then(|| obs.clone());
        let Some((outcome, _)) = self.accept_observation(obs, true, false, now_ms) else {
            self.expire_phase(now_ms, cmds);
            return;
        };
        let Phase::VerifyingSwitch {
            candidate_id,
            previous_id,
            reason,
            ..
        } = self.phase.clone()
        else {
            return;
        };
        if self.switch_authorized() && matches!(outcome, ProbeOutcome::Ready | ProbeOutcome::Slow) {
            if let Some(mut sample) = startup_sample {
                sample.target = ProbeTarget::Transfer64K;
                self.startup_transfer = Some((now_ms, sample));
            }
            self.phase_deadline_ms = now_ms.saturating_add(EXECUTOR_TIMEOUT_MS);
            self.phase = Phase::PersistingSwitch {
                run_id,
                candidate_id: candidate_id.clone(),
                previous_id,
                reason,
            };
            cmds.push(SmartCommand::PersistSelectedNode {
                run_id,
                node_id: candidate_id,
                expected_revision: self.run_profile_revision,
            });
        } else {
            self.trigger_rollback_or_fail(
                run_id,
                format!("рабочий маршрут после смены не прошёл проверку ({outcome:?})"),
                now_ms,
                cmds,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_persist_result(
        &mut self,
        run_id: u64,
        node_id: String,
        new_revision: Option<u64>,
        success: bool,
        revision_conflict: bool,
        error: Option<String>,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        let (candidate_id, previous_id, reason) = match &self.phase {
            Phase::PersistingSwitch {
                run_id: cur,
                candidate_id,
                previous_id,
                reason,
            } if *cur == run_id && *candidate_id == node_id => {
                (candidate_id.clone(), previous_id.clone(), reason.clone())
            }
            _ => return,
        };

        if let Some(revision) =
            new_revision.filter(|&revision| success && revision > self.run_profile_revision)
        {
            // После публикации VpnService снова запускает Startup в той же сессии.
            if self.run_trigger == Some(SelectionTrigger::InitialVerifyFailed) {
                self.recovered_initial_route = true;
            }
            self.profile_revision = revision;
            self.active_node_id = Some(candidate_id.clone());
            self.healthy_route = HealthyRoute::default();
            self.consecutive_active_failures = 0;
            self.mass_failure_streak = 0;
            self.backoff_until_ms = 0;
            self.cooldown_until_ms = now_ms.saturating_add(FAILOVER_COOLDOWN_MS);
            self.phase = Phase::Idle;
            self.last_decision = SmartDecisionSummary::Switched {
                from: previous_id,
                to: candidate_id.clone(),
                reason: reason.clone(),
            };
            cmds.push(SmartCommand::LogEvent {
                category: "smart".to_string(),
                message: format!("активный выход обновлён: {candidate_id} ({reason})"),
            });
            let reserves = std::mem::take(&mut self.discovery_queue);
            if !self.continue_discovery(run_id, reserves, now_ms, cmds) {
                self.measure_winner(run_id, now_ms, cmds);
            }
            return;
        }

        let err_reason = if revision_conflict {
            "конфликт ревизии при сохранении выбора (более свежий ручной выбор)".to_string()
        } else {
            error.unwrap_or_else(|| "ошибка сохранения выбора".to_string())
        };
        self.trigger_rollback_or_fail(run_id, err_reason, now_ms, cmds);
    }

    fn trigger_rollback_or_fail(
        &mut self,
        run_id: u64,
        reason: String,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        self.discovery_queue.clear();
        self.startup_transfer = None;
        if let Some(current) = self
            .active_node_id
            .clone()
            .filter(|id| self.rollback_target_allowed(id))
        {
            self.run_profile_revision = self.profile_revision;
            self.phase_deadline_ms = now_ms.saturating_add(ROLLBACK_TIMEOUT_MS);
            self.phase = Phase::RollingBack {
                run_id,
                to_node_id: current.clone(),
                reason: reason.clone(),
            };
            cmds.push(SmartCommand::RollbackOutbound {
                run_id,
                session_gen: self.session_gen,
                expected_revision: self.profile_revision,
                to_node_id: current,
                reason,
            });
        } else {
            self.end_session_run(&reason, cmds);
            self.enter_backoff(now_ms, &reason, cmds);
            self.report_failure("switch_failed_no_previous", &reason, cmds);
        }
    }

    fn handle_rollback_result(
        &mut self,
        run_id: u64,
        restored_node_id: Option<String>,
        success: bool,
        error: Option<String>,
        now_ms: u64,
        cmds: &mut Vec<SmartCommand>,
    ) {
        let (to_node_id, reason) = match &self.phase {
            Phase::RollingBack {
                run_id: cur,
                to_node_id,
                reason,
            } if *cur == run_id => (to_node_id.clone(), reason.clone()),
            _ => return,
        };

        self.phase = Phase::Idle;
        self.start_backoff_timer(now_ms, &reason, cmds);

        if success && restored_node_id.as_ref() == Some(&to_node_id) {
            let restored = to_node_id;
            self.last_decision = SmartDecisionSummary::RolledBack {
                to: restored.clone(),
                reason: reason.clone(),
            };
            cmds.push(SmartCommand::LogEvent {
                category: "smart".to_string(),
                message: format!("откат выполнен к {restored}: {reason}"),
            });
        } else {
            let msg = format!(
                "не удалось откатить сервер к {}: {}",
                to_node_id,
                error.unwrap_or_else(|| "неизвестная ошибка".to_string())
            );
            self.last_decision = SmartDecisionSummary::Failed {
                code: "rollback_failed".to_string(),
                message: msg.clone(),
            };
            cmds.push(SmartCommand::ReportFailure {
                code: "rollback_failed".to_string(),
                message: msg,
            });
        }
    }

    fn schedule_retry(
        &mut self,
        trigger: SelectionTrigger,
        now_ms: u64,
        delay_ms: u64,
        reason: &str,
        cmds: &mut Vec<SmartCommand>,
    ) {
        if !self.settings.auto_check_enabled {
            return;
        }
        let retry_id = self.next_retry_id;
        self.next_retry_id = self.next_retry_id.saturating_add(1);
        self.retry = Some((retry_id, now_ms.saturating_add(delay_ms), trigger));
        cmds.push(SmartCommand::ScheduleRetry {
            retry_id,
            delay_ms,
            reason: reason.into(),
        });
    }

    fn start_backoff_timer(
        &mut self,
        now_ms: u64,
        reason: &str,
        cmds: &mut Vec<SmartCommand>,
    ) -> u64 {
        self.mass_failure_streak = self.mass_failure_streak.saturating_add(1);
        let delay = compute_backoff_ms(self.mass_failure_streak);
        self.backoff_until_ms = now_ms.saturating_add(delay);
        if !self.no_eligible_nodes() {
            self.schedule_retry(
                self.run_trigger.unwrap_or(SelectionTrigger::BackgroundTick),
                now_ms,
                delay,
                reason,
                cmds,
            );
        }
        delay
    }

    fn enter_backoff(&mut self, now_ms: u64, reason: &str, cmds: &mut Vec<SmartCommand>) {
        self.phase = Phase::Idle;
        let delay = self.start_backoff_timer(now_ms, reason, cmds);
        self.last_decision = SmartDecisionSummary::Backoff {
            retry_after_ms: delay,
            reason: reason.to_string(),
        };
        cmds.push(SmartCommand::LogEvent {
            category: "smart".to_string(),
            message: format!(
                "сохраняем текущий выход, пауза {} с: {reason}",
                delay / 1000
            ),
        });
    }
}

#[cfg(test)]
mod experiment_tests {
    use super::*;

    #[test]
    fn comparison_reserves_two_bodies_and_protects_recovery() {
        let mut engine = SmartEngine::default();
        engine.connected = true;
        engine.active_node_id = Some("a".into());
        engine.settings.check_telegram = true;
        engine.settings.check_youtube = true;
        engine.settings.check_instagram = false;
        assert!(!engine.reserve_service_comparison(ServiceKind::Instagram, 1));
        assert!(engine.reserve_service_comparison(ServiceKind::Youtube, 1));
        assert_eq!(engine.history.bytes_spent_last_hour(1), 0);
        assert!(engine.reserve_service_comparison(ServiceKind::Telegram, 2));
        assert_eq!(engine.history.bytes_spent_last_hour(2), 131_072);
        let budget = engine.state_view(3).bytes_budget_hour;
        engine.history.record_spent_bytes(budget - 262_144, 3);
        assert!(!engine.reserve_service_comparison(ServiceKind::Telegram, 4));
        assert!(engine.can_spend(engine.switch_check_cost(), 4));
        assert!(engine.reserve_service_comparison(ServiceKind::Telegram, ACCOUNTING_WINDOW_MS + 5));
    }

    #[test]
    fn finalist_reuses_cloudflare_download_and_still_requests_youtube_separately() {
        let mut engine = SmartEngine::default();
        let node = NodeDescriptor {
            id: "finalist".into(),
            revision: 1,
            is_lte: false,
            compatible: true,
            is_ru: false,
        };
        let cloudflare = ProbeTarget::Service {
            service: ServiceKind::Cloudflare,
        };
        let youtube = ProbeTarget::Service {
            service: ServiceKind::Youtube,
        };
        let mut commands = Vec::new();
        engine.issue_probe(1, node.clone(), ProbeTarget::Transfer64K, 0, &mut commands);
        let SmartCommand::RunProbe { attempt, .. } = commands[0] else {
            panic!()
        };
        let transfer = ProbeObservation {
            session_gen: 0,
            network_gen: 0,
            run_id: 1,
            node_id: node.id.clone(),
            node_revision: 1,
            attempt,
            target: ProbeTarget::Transfer64K,
            verified: true,
            http_status: Some(200),
            bytes_read: TRANSFER_64K_BYTES,
            target_bytes: TRANSFER_64K_BYTES,
            tls_ms: None,
            first_byte_ms: None,
            repeat_first_byte_ms: None,
            bytes_16k_ms: None,
            bytes_32k_ms: None,
            body_window_bytes: None,
            body_window_us: None,
            elapsed_ms: 500,
            max_idle_ms: 0,
            failure_stage: None,
            failure_reason: None,
        };
        engine.history.record(transfer.clone(), 500);
        engine.pending_probes.clear();
        engine.phase = Phase::EnhancedChecks {
            run_id: 1,
            mode: RunMode::StartupOrRefresh,
            depth: EffectiveCheckDepth::Enhanced,
            pending_probes: [(node.clone(), cloudflare), (node.clone(), youtube)].into(),
            service_deadline_ms: None,
            remaining_queue: VecDeque::new(),
        };
        commands.clear();
        engine.dispatch_next_enhanced_probe(500, &mut commands);
        assert!(
            matches!(commands.as_slice(), [SmartCommand::RunProbe { target, .. }] if *target == youtube)
        );
        let result =
            engine.evaluation(&node, 500, &[ServiceKind::Cloudflare, ServiceKind::Youtube]);
        assert!(result.cf_download_ok);
        assert_eq!(result.cf_ok, None);
        assert_eq!(result.yt_ok, None);
        assert_eq!(result.services_checked, 0);
        assert_eq!(result.services_passed, 0);

        engine.nodes.push(node.clone());
        engine.network.kind = NetworkKind::Wifi;
        engine.network.validated = true;
        engine.connected = true;
        engine.finalists.insert(node.id.clone());
        engine.history.record(
            ProbeObservation {
                target: youtube,
                http_status: Some(204),
                bytes_read: 0,
                target_bytes: 0,
                first_byte_ms: Some(300),
                repeat_first_byte_ms: Some(40),
                ..transfer.clone()
            },
            500,
        );
        let repeat = |engine: &mut SmartEngine, now| {
            engine.state_view(now).ranked_nodes[0].repeat_first_byte_ms
        };
        assert_eq!(repeat(&mut engine, 500), Some(40));
        engine.finalists.clear();
        assert_eq!(repeat(&mut engine, 500), None);
        engine.finalists.insert(node.id);
        engine.network.generation += 1;
        assert_eq!(repeat(&mut engine, 500), None);
        engine.network.generation -= 1;
        engine.history.record_prepaid(
            ProbeObservation {
                attempt: attempt + 1,
                ..transfer
            },
            600,
        );
        assert_eq!(repeat(&mut engine, 600_501), None);

        assert_eq!(
            engine.history.bytes_spent_last_hour(500),
            TRANSFER_64K_BYTES as u64
        );
    }

    #[test]
    fn optional_service_starts_only_with_time_left_in_shared_window() {
        let node = NodeDescriptor {
            id: "finalist".into(),
            revision: 1,
            is_lte: false,
            compatible: true,
            is_ru: false,
        };
        let youtube = ProbeTarget::Service {
            service: ServiceKind::Youtube,
        };
        for time_left in [2_500, 2_000] {
            let mut engine = SmartEngine::default();
            engine.optional_service_deadline_ms = Some(OPTIONAL_SERVICE_WINDOW_MS);
            engine.phase = Phase::EnhancedChecks {
                run_id: 1,
                mode: RunMode::StartupOrRefresh,
                depth: EffectiveCheckDepth::Enhanced,
                pending_probes: [(node.clone(), youtube)].into(),
                service_deadline_ms: None,
                remaining_queue: VecDeque::new(),
            };
            let mut commands = Vec::new();
            engine.dispatch_next_enhanced_probe(12_000 - time_left, &mut commands);
            if time_left == 2_500 {
                assert!(matches!(commands.as_slice(), [SmartCommand::RunProbe {
                    target, timeout_ms: 500, ..
                }] if *target == youtube));
            } else {
                assert!(!commands
                    .iter()
                    .any(|command| matches!(command, SmartCommand::RunProbe { .. })));
                assert_eq!(
                    engine
                        .evaluation(&node, 12_000, &[ServiceKind::Youtube])
                        .yt_ok,
                    None
                );
            }
        }
    }

    #[test]
    fn explicit_service_settings_override_pair_defaults() {
        let defaults: SmartSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults, SmartSettings::default());
        let explicit: SmartSettings = serde_json::from_str(
            r#"{"check_telegram":false,"check_youtube":true,"check_cloudflare":false}"#,
        )
        .unwrap();
        assert_eq!(
            explicit.services().enabled_services(),
            vec![ServiceKind::Youtube]
        );
    }

    #[test]
    fn experiment_reserves_and_charges_separate_bodies_without_double_confirmation() {
        let cloudflare_target = ProbeTarget::ExperimentCloudflare192K;
        assert_eq!(
            serde_json::to_value(cloudflare_target).unwrap()["kind"],
            "experiment-cloudflare192-k"
        );
        for variant in ["sequential", "parallel"] {
            for (telegram_ok, cf_bytes, has_prefix, changes_network, account_only, ready) in [
                (true, 196_608, true, false, false, 1),
                (false, 196_608, true, false, false, 1),
                (false, 196_608, false, false, false, 0),
                (true, 196_608, false, false, false, 1),
                (true, 16_384, false, false, false, 1),
                (false, 16_384, true, false, false, 0),
                (true, 16_384, false, true, false, 0),
                (true, 196_608, true, false, true, 0),
            ] {
                let mut engine = SmartEngine::default();
                let node = NodeDescriptor {
                    id: "reserve".into(),
                    revision: 1,
                    is_lte: false,
                    compatible: true,
                    is_ru: false,
                };
                engine.run_profile_revision = engine.profile_revision;
                engine.phase = Phase::ProbingTransfer {
                    run_id: 1,
                    mode: RunMode::StartupOrRefresh,
                    trigger: SelectionTrigger::ManualRefresh,
                    depth: EffectiveCheckDepth::Enhanced,
                    queue: VecDeque::new(),
                };
                let mut cmds = Vec::new();
                engine.issue_probe_with_pair(
                    1,
                    node.clone(),
                    ProbeTarget::Transfer64K,
                    10,
                    &mut cmds,
                    Some(variant),
                );
                let SmartCommand::RunProbe { attempt, .. } = cmds[0] else {
                    panic!()
                };
                let policy = compute_policy(&engine.settings, &engine.network, false, false);
                assert!(engine.can_spend(policy.hourly_byte_budget - 262_144, 10));
                assert!(!engine.can_spend(policy.hourly_byte_budget - 262_143, 10));
                let sample = |target: ProbeTarget, bytes_read, verified| ProbeObservation {
                    session_gen: 0,
                    network_gen: 0,
                    run_id: 1,
                    node_id: node.id.clone(),
                    node_revision: 1,
                    attempt,
                    target,
                    verified,
                    http_status: Some(200),
                    bytes_read,
                    target_bytes: target.expected_bytes(),
                    tls_ms: Some(20),
                    first_byte_ms: Some(100),
                    repeat_first_byte_ms: None,
                    bytes_16k_ms: Some(200),
                    bytes_32k_ms: Some(300),
                    body_window_bytes: None,
                    body_window_us: None,
                    elapsed_ms: 500,
                    max_idle_ms: 0,
                    failure_stage: None,
                    failure_reason: None,
                };
                let telegram_bytes = if telegram_ok { 65_536 } else { 32768 };
                let telegram = sample(
                    ProbeTarget::Service {
                        service: ServiceKind::Telegram,
                    },
                    telegram_bytes,
                    telegram_ok,
                );
                let cloudflare = sample(cloudflare_target, cf_bytes, cf_bytes == 196_608);
                let prefix = has_prefix.then(|| {
                    let mut obs = sample(ProbeTarget::Transfer64K, 65_536, true);
                    obs.elapsed_ms = 400;
                    obs.body_window_bytes = Some(57_344);
                    obs.body_window_us = Some(300_000);
                    obs
                });
                if changes_network {
                    engine.network.generation = 1;
                }
                let commands = engine.handle_event(
                    SmartEvent::ExperimentPairResult {
                        telegram: telegram.clone(),
                        cloudflare: cloudflare.clone(),
                        cloudflare_64k: prefix.clone(),
                        account_only,
                    },
                    1000,
                );
                assert!(!commands
                    .iter()
                    .any(|cmd| matches!(cmd, SmartCommand::ApplyOutbound { .. })));
                assert_eq!(
                    engine.evaluation(&node, 1000, &[]).transfer_64k_ready_count,
                    ready
                );
                assert_eq!(
                    engine.evaluation(&node, 1000, &[]).transfer_256k_outcome,
                    None
                );
                let evaluation = engine.evaluation(&node, 1000, &[ServiceKind::Cloudflare]);
                assert_eq!(
                    evaluation.cf_download_ok,
                    cf_bytes == 196_608 && !changes_network && !account_only,
                );
                assert_eq!(evaluation.services_passed, 0);
                assert_eq!(evaluation.services_checked, 0);
                assert!(!engine.evaluation(&node, 1000, &[]).cf_download_ok);
                if ready == 1 {
                    let admitted = engine
                        .history
                        .latest(0, &node.id, node.revision, ProbeTarget::Transfer64K, 1000)
                        .unwrap();
                    let from_prefix = cf_bytes == 196_608 && has_prefix;
                    assert_eq!(admitted.obs.elapsed_ms, if from_prefix { 400 } else { 500 });
                    assert_eq!(
                        admitted.obs.body_window_bytes,
                        from_prefix.then_some(57_344)
                    );
                }
                engine.handle_event(
                    SmartEvent::ExperimentPairResult {
                        telegram,
                        cloudflare,
                        cloudflare_64k: prefix,
                        account_only,
                    },
                    1001,
                );
                assert_eq!(
                    engine.history.bytes_spent_last_hour(1001),
                    (telegram_bytes + cf_bytes) as u64
                );
            }
        }
    }
}
