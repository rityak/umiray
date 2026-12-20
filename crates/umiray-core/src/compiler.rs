//! Контракт компиляторов конфигураций ядер, защищённых нативных полей и деградации групп (D-005, D-016).

use crate::domain::{DnsTarget, EngineKind, GroupStrategy, ProtectionPolicy};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Ключи нативных секций, которые пользователь и MCP не вправе переопределять вручную.
pub const PROTECTED_NATIVE_KEYS: &[&str] = &[
    "external-controller",
    "external-controller-unix",
    "external-controller-pipe",
    "secret",
    "inbounds",
    "listeners",
    "tun",
    "kill-switch",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CompileError {
    #[error("нативная секция пытается перекрыть защищённое поле «{key}»")]
    ProtectedNativeKey { key: String },
    #[error("движок {engine:?} не поддерживает обязательный транспорт «{transport}» в группе «{group}»")]
    UnsupportedTransport {
        engine: EngineKind,
        group: String,
        transport: String,
    },
    #[error("режим QD использует автономный адаптер и не компилируется общим генератором")]
    AutonomousEngineNotCompiled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileWarning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilePlan {
    pub engine: EngineKind,
    pub dns_target: DnsTarget,
    pub disable_engine_firewall: bool,
    pub warnings: Vec<CompileWarning>,
}

/// Проверяет, что редактируемая нативная секция не перекрывает защищённые поля.
pub fn validate_native_override_keys<'a>(
    keys: impl IntoIterator<Item = &'a str>,
) -> Result<(), CompileError> {
    for key in keys {
        let normalized = key.trim().to_ascii_lowercase();
        if PROTECTED_NATIVE_KEYS.contains(&normalized.as_str()) {
            return Err(CompileError::ProtectedNativeKey {
                key: key.to_string(),
            });
        }
    }
    Ok(())
}

/// Разрешает стратегию группы для выбранного ядра с явным предупреждением о деградации (D-016).
pub fn resolve_group_strategy(
    engine: EngineKind,
    group_name: &str,
    strategy: GroupStrategy,
) -> (GroupStrategy, Option<CompileWarning>) {
    if matches!(engine, EngineKind::SingBox)
        && matches!(strategy, GroupStrategy::Fallback | GroupStrategy::LoadBalance)
    {
        return (
            GroupStrategy::UrlTest,
            Some(CompileWarning {
                code: "group_strategy_degraded".to_string(),
                message: format!(
                    "Группа «{group_name}»: стратегия {strategy:?} заменена на UrlTest для sing-box"
                ),
            }),
        );
    }
    (strategy, None)
}

/// Формирует базовый план компиляции для управляемого ядра.
pub fn prepare_compile_plan(
    engine: EngineKind,
    dns_target: DnsTarget,
    protection: &ProtectionPolicy,
) -> Result<CompilePlan, CompileError> {
    if matches!(engine, EngineKind::Qd) {
        return Err(CompileError::AutonomousEngineNotCompiled);
    }
    Ok(CompilePlan {
        engine,
        dns_target,
        disable_engine_firewall: protection.should_disable_engine_firewall(),
        warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{DnsPolicy, KillSwitchMode};

    #[test]
    fn rejects_protected_native_keys() {
        assert_eq!(
            validate_native_override_keys(["log-level", "external-controller"]),
            Err(CompileError::ProtectedNativeKey {
                key: "external-controller".to_string()
            })
        );
        assert!(validate_native_override_keys(["log-level", "ipv6"]).is_ok());
    }

    #[test]
    fn singbox_degrades_fallback_with_explicit_warning() {
        let (resolved, warn) =
            resolve_group_strategy(EngineKind::SingBox, "AUTO", GroupStrategy::Fallback);
        assert_eq!(resolved, GroupStrategy::UrlTest);
        assert!(warn.is_some());

        let (resolved_mihomo, warn_mihomo) =
            resolve_group_strategy(EngineKind::Mihomo, "AUTO", GroupStrategy::Fallback);
        assert_eq!(resolved_mihomo, GroupStrategy::Fallback);
        assert!(warn_mihomo.is_none());
    }

    #[test]
    fn qd_is_rejected_by_generic_compiler_and_fallback_guard_keeps_strict_route() {
        let mut protection = ProtectionPolicy {
            kill_switch_enabled: true,
            mode: KillSwitchMode::ExperimentalFallbackGuard,
            ..ProtectionPolicy::default()
        };
        let target = DnsTarget::Native(DnsPolicy::default());

        assert_eq!(
            prepare_compile_plan(EngineKind::Qd, target.clone(), &protection),
            Err(CompileError::AutonomousEngineNotCompiled)
        );

        let plan = prepare_compile_plan(EngineKind::Mihomo, target.clone(), &protection)
            .expect("mihomo plan");
        assert!(!plan.disable_engine_firewall);

        protection.mode = KillSwitchMode::SingleOwner;
        let strict_plan =
            prepare_compile_plan(EngineKind::Mihomo, target, &protection).expect("mihomo plan");
        assert!(strict_plan.disable_engine_firewall);
    }
}
