//! Базовые типы, события, команды и настройки модуля Smart (`umiray-core::smart`, D-019, T-027).
//!
//! Модуль полностью автономен: не зависит от Android, SQLite, сетевого ввода-вывода и системных часов.
//! Все временные метки передаются явно в монотонных миллисекундах (`now_ms: u64`).
//! Идентификаторы узлов — локальные; адреса серверов, URL подписок и секреты сюда не попадают.

use super::lte_filter::{LteNodeFilter, LteNodePolicy};
use serde::{Deserialize, Serialize};

mod node_revision_wire {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum WireRevision {
        Number(u64),
        String(String),
    }

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        match WireRevision::deserialize(deserializer)? {
            WireRevision::Number(value) => Ok(value),
            WireRevision::String(value) => value.parse().map_err(D::Error::custom),
        }
    }
}

/// Пользовательская настройка глубины проверки (D-019, `docs/ux/android.md#5-настройки-android`).
///
/// При десериализации старых настроек без поля `check_depth` автоматически действует `Auto`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckDepthSetting {
    /// По умолчанию: усиленная проверка только на мобильном интернете, на Wi-Fi/Ethernet — базовая.
    #[default]
    Auto,
    /// Дополнительные проверки во всех сетях (не включает отключённые фоновые проверки).
    Always,
    /// Только базовая проверка во всех сетях.
    Off,
}

/// Вычисленная фактическая глубина проверки для текущей активной физической сети.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectiveCheckDepth {
    #[default]
    Basic,
    Enhanced,
}

/// Тип активной физической (не-VPN) сети, через которую работает туннель.
///
/// Сотовая сеть в резерве при активном Wi-Fi сюда не попадает: передаётся именно активный транспорт.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkKind {
    #[default]
    None,
    Cellular,
    Wifi,
    Ethernet,
    Unknown,
}

/// Снимок состояния активной физической сети.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkState {
    #[serde(default)]
    pub kind: NetworkKind,
    /// Монотонно растущее поколение физической сети (инкрементируется при каждой смене сети/подсети).
    #[serde(default)]
    pub generation: u64,
    /// Обезличенный отпечаток сети (`wifi:wlan0:abc123`, `cell:ccmni1:def456`).
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub validated: bool,
    #[serde(default)]
    pub metered: bool,
}

/// Набор сервисов, которые пользователь попросил учитывать в усиленном режиме.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCheckConfig {
    #[serde(default = "default_true")]
    pub telegram: bool,
    #[serde(default = "default_true")]
    pub youtube: bool,
    #[serde(default)]
    pub instagram: bool,
    #[serde(default)]
    pub openai: bool,
    #[serde(default)]
    pub cloudflare: bool,
}

impl Default for ServiceCheckConfig {
    fn default() -> Self {
        Self {
            telegram: true,
            youtube: true,
            instagram: false,
            openai: false,
            cloudflare: false,
        }
    }
}

impl ServiceCheckConfig {
    pub fn enabled_services(&self) -> Vec<ServiceKind> {
        let mut out = Vec::new();
        if self.telegram {
            out.push(ServiceKind::Telegram);
        }
        if self.youtube {
            out.push(ServiceKind::Youtube);
        }
        if self.instagram {
            out.push(ServiceKind::Instagram);
        }
        if self.openai {
            out.push(ServiceKind::OpenAi);
        }
        if self.cloudflare {
            out.push(ServiceKind::Cloudflare);
        }
        out
    }
}

pub(super) fn experiment_pair_variant() -> Option<&'static str> {
    option_env!("UMIRAY_SMART_PAIR").filter(|variant| {
        cfg!(all(target_os = "android", debug_assertions))
            && matches!(*variant, "parallel" | "sequential")
    })
}

fn default_check_youtube() -> bool {
    experiment_pair_variant().is_none()
}

fn default_check_cloudflare() -> bool {
    experiment_pair_variant().is_some()
}

/// Конфигурация модуля Smart с полной обратной совместимостью с `smart_settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartSettings {
    #[serde(default)]
    pub lte_filter: LteNodeFilter,
    /// Глобальная настройка глубины проверки (D-019): `auto` | `always` | `off`.
    #[serde(default)]
    pub check_depth: CheckDepthSetting,
    #[serde(default = "default_true")]
    pub auto_check_enabled: bool,
    #[serde(default = "default_interval_min")]
    pub interval_min: u32,
    #[serde(default = "default_true")]
    pub auto_switch_enabled: bool,
    #[serde(default)]
    pub auto_winner_speed_test: bool,
    #[serde(default = "default_true")]
    pub keep_high_ping: bool,
    #[serde(default = "default_true")]
    pub check_telegram: bool,
    #[serde(default = "default_check_youtube")]
    pub check_youtube: bool,
    #[serde(default)]
    pub check_instagram: bool,
    #[serde(default)]
    pub check_openai: bool,
    #[serde(default = "default_check_cloudflare")]
    pub check_cloudflare: bool,
    #[serde(default = "default_true")]
    pub sub_auto_update_enabled: bool,
    #[serde(default = "default_sub_hours")]
    pub sub_auto_update_hours: u32,
}

fn default_true() -> bool {
    true
}

fn default_interval_min() -> u32 {
    5
}

fn default_sub_hours() -> u32 {
    24
}

impl Default for SmartSettings {
    fn default() -> Self {
        Self {
            lte_filter: LteNodeFilter::default(),
            check_depth: CheckDepthSetting::Auto,
            auto_check_enabled: true,
            interval_min: default_interval_min(),
            auto_switch_enabled: true,
            auto_winner_speed_test: false,
            keep_high_ping: true,
            check_telegram: true,
            check_youtube: default_check_youtube(),
            check_instagram: false,
            check_openai: false,
            check_cloudflare: default_check_cloudflare(),
            sub_auto_update_enabled: true,
            sub_auto_update_hours: default_sub_hours(),
        }
    }
}

impl SmartSettings {
    pub fn normalized(mut self) -> Self {
        self.lte_filter = self.lte_filter.normalized();
        self.interval_min = self.interval_min.clamp(1, 60);
        self.sub_auto_update_hours = self.sub_auto_update_hours.clamp(1, 168);
        self
    }

    pub fn services(&self) -> ServiceCheckConfig {
        ServiceCheckConfig {
            telegram: self.check_telegram,
            youtube: self.check_youtube,
            instagram: self.check_instagram,
            openai: self.check_openai,
            cloudflare: self.check_cloudflare,
        }
    }
}

/// Обезличенное описание узла-кандидата (без адреса, порта и секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDescriptor {
    #[serde(default)]
    pub is_lte: bool,
    pub id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub is_ru: bool,
    #[serde(default = "default_true")]
    pub compatible: bool,
}

/// Проверяемый целевой сервис (отдельный от контрольной передачи CDN).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceKind {
    Telegram,
    Youtube,
    Instagram,
    OpenAi,
    Cloudflare,
}

/// Цель одиночной пробы. Результаты разных целей никогда не смешиваются.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProbeTarget {
    /// Короткий пинг (HEAD/delay) — используется ТОЛЬКО для очерёдности, никогда не даёт допуск.
    Ping,
    /// Основная контрольная передача 64 КиБ по HTTPS.
    Transfer64K,
    /// Расширенная контрольная передача 256 КиБ (усиленный режим, защита от позднего обрыва).
    Transfer256K,
    /// Самостоятельный результат Cloudflare внутри экспериментальной пары.
    ExperimentCloudflare192K,
    /// Отдельный замер скорости выбранного выхода на безлимитном Wi-Fi.
    WinnerSpeed,
    /// Проверка выбранного сервиса у финалиста.
    Service { service: ServiceKind },
    /// Независимая проверка рабочего маршрута после смены выхода.
    VerifyActiveRoute,
}

impl ProbeTarget {
    pub fn expected_bytes(self) -> usize {
        match self {
            Self::Ping => 0,
            Self::Transfer64K | Self::VerifyActiveRoute => 65_536,
            Self::ExperimentCloudflare192K => 196_608,
            Self::Transfer256K => 262_144,
            Self::WinnerSpeed => 4 * 1024 * 1024,
            Self::Service {
                service: ServiceKind::Telegram,
            } => 65_536,
            Self::Service { .. } => 0,
        }
    }

    pub fn is_heavy_transfer(self) -> bool {
        matches!(
            self,
            Self::Transfer64K
                | Self::Transfer256K
                | Self::WinnerSpeed
                | Self::VerifyActiveRoute
                | Self::Service {
                    service: ServiceKind::Telegram
                }
        )
    }
}

/// Итог классификации одной попытки пробы (согласован с S-010).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeOutcome {
    /// Локальное ожидание исполнителя исчерпало срок пробы.
    LocalFailure,
    /// Контрольная передача или проверка сервиса полностью завершена в штатном бюджете.
    Ready,
    /// Передача завершилась с прогрессом, но с продлением бюджета (медленный резерв).
    Slow,
    /// Остановка передачи (пауза без новых байтов >= порога при неполном теле).
    Stalled,
    /// Неполное тело или превышение общего предельного бюджета без доказанной остановки.
    Incomplete,
    /// Нарушение проверки TLS/HTTP/маршрута/целевого объекта или редирект/ошибка транспорта.
    Invalid,
}

/// Обезличенное наблюдение, возвращаемое исполнителем после выполнения одной пробы.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeObservation {
    pub session_gen: u64,
    pub network_gen: u64,
    pub run_id: u64,
    pub node_id: String,
    #[serde(with = "node_revision_wire")]
    pub node_revision: u64,
    pub attempt: u64,
    pub target: ProbeTarget,
    /// Исполнитель подтвердил TLS, HTTP-статус, ожидаемый объект и выбранный выход до/после пробы.
    pub verified: bool,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub bytes_read: usize,
    #[serde(default)]
    pub target_bytes: usize,
    #[serde(default)]
    pub tls_ms: Option<u32>,
    #[serde(default)]
    pub first_byte_ms: Option<u32>,
    #[serde(default)]
    pub repeat_first_byte_ms: Option<u32>,
    #[serde(default)]
    pub bytes_16k_ms: Option<u32>,
    #[serde(default)]
    pub bytes_32k_ms: Option<u32>,
    /// Байты после первой порции тела и время от неё до последней порции.
    #[serde(default)]
    pub body_window_bytes: Option<usize>,
    #[serde(default)]
    pub body_window_us: Option<u64>,
    pub elapsed_ms: u32,
    /// Максимальная пауза между порциями (или пауза после последней порции к моменту обрыва).
    #[serde(default)]
    pub max_idle_ms: u32,
    #[serde(default)]
    pub failure_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_stage: Option<String>,
}

/// Готовые системные счётчики трафика для усиленного наблюдателя прогресса (без чтения доменов).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(default)]
    pub active_connections: u32,
    #[serde(default = "default_true")]
    pub interactive: bool,
    #[serde(default)]
    pub device_idle: bool,
    #[serde(default)]
    pub progress: Option<TrafficProgressSample>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficProgressSample {
    pub elapsed_ms: u64,
    pub probe_epoch: u64,
    pub session_gen: u64,
    pub network_gen: u64,
}

/// Обезличенные агрегаты пользовательских TUN-потоков на текущем выходе.
/// Источник исключает Smart-пробы, DNS, `verify-in` и Direct из всех полей.
///
/// Передаётся в порядке наблюдения, после событий смены сети/выхода только
/// для нового маршрута. Пока есть спрос, источник сообщает изменения спроса
/// и прогресса и может повторно сообщить о продолжающемся зависании.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowTelemetrySample {
    pub active_user_flows: u32,
    /// Новые неудачные попытки соединения с момента предыдущего сообщения.
    /// Первый интервал начинается при подключении или смене маршрута.
    pub failed_dials: u32,
    /// Число потоков, ожидающих полезные данные и не продвигающихся.
    pub flows_without_progress: u32,
    /// Возраст последнего прогресса полезных данных на момент события,
    /// измеренный монотонными часами источника. `None`, если прогресса ещё не было.
    pub ms_since_last_progress: Option<u64>,
    /// Монотонный счётчик прогресса на текущем маршруте. Растёт только
    /// при передаче полезных данных и сохраняется при закрытии потока.
    #[serde(default)]
    pub payload_progress_seq: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassiveObserverPhase {
    #[default]
    Healthy,
    Suspect,
    Confirming,
    Recovering,
    Cooldown,
}

/// Диагностика теневого наблюдателя за время жизни экземпляра Smart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PassiveObserverView {
    pub phase: PassiveObserverPhase,
    pub shadow_mode: bool,
    pub shadow_detections: u32,
    pub shadow_confirmed_stalls: u32,
    pub shadow_false_alarms: u32,
    pub last_detection_reason: Option<String>,
}

impl Default for PassiveObserverView {
    fn default() -> Self {
        Self {
            phase: PassiveObserverPhase::Healthy,
            shadow_mode: true,
            shadow_detections: 0,
            shadow_confirmed_stalls: 0,
            shadow_false_alarms: 0,
            last_detection_reason: None,
        }
    }
}

/// Причина запуска цикла подбора.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SelectionTrigger {
    /// Первичный подбор при подключении.
    Startup,
    /// Явное обновление пользователем (кнопка `↻`).
    ManualRefresh,
    /// Плановая фоновая проверка по таймеру.
    BackgroundTick,
    /// Сигнал отсутствия прогресса при активной передаче (только в усиленном режиме).
    StallSuspected,
    /// Отказ первичной проверки маршрута при старте туннеля.
    InitialVerifyFailed,
    /// Пользователь выбрал финалиста внутри режима Smart (неблокирующий замер 4 МиБ на Wi-Fi).
    SmartUserSelected,
    /// Явный запрос замера текущего рабочего выхода.
    ManualWinnerSpeed,
}

/// Входные события для конечного автомата `SmartEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SmartEvent {
    RetryDue {
        retry_id: u64,
    },
    UpdateSettings {
        settings: SmartSettings,
    },
    SyncNodes {
        nodes: Vec<NodeDescriptor>,
        active_node_id: Option<String>,
        profile_revision: u64,
    },
    NetworkChanged {
        network: NetworkState,
    },
    VpnConnected {
        session_gen: u64,
        active_node_id: Option<String>,
        profile_revision: u64,
    },
    /// Передача на рабочем маршруте перед публикацией новой сессии.
    StartupTransfer {
        observation: ProbeObservation,
    },
    VpnDisconnected,
    ManualModeChanged {
        manual_mode: bool,
    },
    ManualNodeSelected {
        node_id: String,
        profile_revision: u64,
    },
    /// Подтверждён выбор финалиста внутри Smart; при подходящем Wi-Fi запускает замер 4 МиБ.
    SmartNodeSwitchConfirmed {
        node_id: String,
        profile_revision: u64,
    },
    StartSelection {
        trigger: SelectionTrigger,
    },
    CancelSelection {
        reason: String,
    },
    TrafficSample {
        counters: TrafficCounters,
    },
    FlowTelemetry(FlowTelemetrySample),
    ProbeResult {
        observation: ProbeObservation,
    },
    ExperimentPairResult {
        telegram: ProbeObservation,
        cloudflare: ProbeObservation,
        #[serde(default)]
        cloudflare_64k: Option<ProbeObservation>,
        #[serde(default)]
        account_only: bool,
    },
    SwitchApplied {
        run_id: u64,
        node_id: String,
        success: bool,
        #[serde(default)]
        error: Option<String>,
    },
    PostSwitchVerifyResult {
        run_id: u64,
        node_id: String,
        observation: ProbeObservation,
    },
    PersistResult {
        run_id: u64,
        node_id: String,
        new_revision: Option<u64>,
        success: bool,
        #[serde(default)]
        revision_conflict: bool,
        #[serde(default)]
        error: Option<String>,
    },
    RollbackResult {
        run_id: u64,
        restored_node_id: Option<String>,
        success: bool,
        #[serde(default)]
        error: Option<String>,
    },
    AccountTransfer {
        bytes: u64,
    },
    ExecutorFailed {
        run_id: u64,
        error: String,
    },
    Tick,
}

/// Команды, которые `SmartEngine` возвращает исполнителю (Kotlin / desktop service).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SmartCommand {
    ScheduleRetry {
        retry_id: u64,
        delay_ms: u64,
        reason: String,
    },
    PartialDegradationObserved,
    CancelInflightProbes {
        run_id: u64,
        reason: String,
    },
    RunProbe {
        session_gen: u64,
        network_gen: u64,
        run_id: u64,
        node_id: String,
        #[serde(with = "node_revision_wire")]
        node_revision: u64,
        attempt: u64,
        target: ProbeTarget,
        timeout_ms: u32,
        max_idle_ms: u32,
        allow_slow_extension: bool,
        #[serde(default)]
        verify_active_route: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        experiment_pair: Option<String>,
    },
    ApplyOutbound {
        run_id: u64,
        session_gen: u64,
        expected_revision: u64,
        node_id: String,
        previous_node_id: Option<String>,
    },
    VerifyActiveRoute {
        session_gen: u64,
        network_gen: u64,
        run_id: u64,
        node_id: String,
        #[serde(with = "node_revision_wire")]
        node_revision: u64,
        attempt: u64,
        timeout_ms: u32,
        max_idle_ms: u32,
    },
    PersistSelectedNode {
        run_id: u64,
        node_id: String,
        expected_revision: u64,
    },
    RollbackOutbound {
        run_id: u64,
        session_gen: u64,
        expected_revision: u64,
        to_node_id: String,
        reason: String,
    },
    UpdateProgressWatch {
        enabled: bool,
    },
    NotifyRecommendation {
        node_id: String,
        reason: String,
    },
    ReportFailure {
        code: String,
        message: String,
    },
    LogEvent {
        category: String,
        message: String,
    },
}

/// Итоговое решение цикла подбора для UI и диагностики.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SmartDecisionSummary {
    Idle,
    Keep {
        node_id: String,
        reason: String,
    },
    Switched {
        from: Option<String>,
        to: String,
        reason: String,
    },
    Recommended {
        node_id: String,
        reason: String,
    },
    RolledBack {
        to: String,
        reason: String,
    },
    WaitForNetwork,
    Backoff {
        retry_after_ms: u64,
        reason: String,
    },
    Failed {
        code: String,
        message: String,
    },
}

/// Статус одного узла в снимке Smart для отображения в UI (без дублирования расчётов в React).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartNodeView {
    #[serde(default)]
    pub repeat_first_byte_ms: Option<u32>,
    pub node_id: String,
    pub ping_ms: Option<u32>,
    pub transfer_64k_ms: Option<u32>,
    pub transfer_256k_ms: Option<u32>,
    pub speed_kbps: Option<u32>,
    #[serde(default)]
    pub winner_speed_kbps: Option<u32>,
    pub last_outcome: Option<ProbeOutcome>,
    pub ready_count: u8,
    pub sample_count: u8,
    pub services_passed: u8,
    pub services_total: u8,
    pub tg_ok: Option<bool>,
    pub yt_ok: Option<bool>,
    pub ig_ok: Option<bool>,
    pub openai_ok: Option<bool>,
    pub cf_ok: Option<bool>,
    #[serde(default)]
    pub cf_download_ok: bool,
    pub admitted: bool,
    /// Прошёл контрольную передачу и вошёл в последнюю выборку Smart.
    #[serde(default)]
    pub finalist: bool,
}

/// Публичный снимок состояния модуля Smart для FFI / Kotlin / React.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartStateView {
    #[serde(default)]
    pub no_eligible_nodes: bool,
    #[serde(default)]
    pub excluded_lte_count: usize,
    #[serde(default)]
    pub lte_policy: LteNodePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_remaining_ms: Option<u64>,
    pub phase: String,
    pub phase_label: String,
    pub check_depth_setting: CheckDepthSetting,
    pub effective_depth: EffectiveCheckDepth,
    pub network_kind: NetworkKind,
    pub network_key: String,
    pub network_generation: u64,
    pub session_generation: u64,
    pub run_id: u64,
    pub connected: bool,
    pub manual_mode: bool,
    pub progress_watch_enabled: bool,
    #[serde(default)]
    pub passive_observer: PassiveObserverView,
    pub active_node_id: Option<String>,
    pub consecutive_active_failures: u8,
    pub cooling_down: bool,
    pub backoff_active: bool,
    pub bytes_spent_hour: u64,
    /// Отдельный расход пользовательских замеров Wi-Fi, вне бюджета фоновых проверок.
    #[serde(default)]
    pub winner_bytes_spent_hour: u64,
    pub bytes_budget_hour: u64,
    #[serde(default)]
    pub budget_limited: bool,
    pub last_decision: SmartDecisionSummary,
    pub ranked_nodes: Vec<SmartNodeView>,
}
