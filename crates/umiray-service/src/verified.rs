//! Установка и проверка кандидата до записи ревизии в SQLite.
use super::*;

struct Previous {
    config: CompiledConfig,
    binary: InstalledCoreRecord,
    port: u16,
}

impl ServiceRuntime {
    pub(super) fn change_error(
        &self,
        code: &str,
        message: impl Into<String>,
    ) -> ServiceResponseEnvelope {
        ServiceResponseEnvelope::Error {
            code: code.into(),
            message: message.into(),
            current_revision: Some(self.doc.revision),
        }
    }

    pub(super) fn verify_transfer(&self, config: &CompiledConfig, port: u16) -> TunnelProbeResult {
        if let Some(verify) = &self.tunnel_verifier {
            return verify(config);
        }
        let url = std::env::var("UMIRAY_PROBE_URL")
            .unwrap_or_else(|_| "https://speed.cloudflare.com/__down?bytes=65536".into());
        probe::probe_https_proxy_transfer(port, &url, Duration::from_secs(8))
    }

    fn launch_candidate(
        &mut self,
        config: &CompiledConfig,
        binary: &InstalledCoreRecord,
        port: u16,
    ) -> Result<(), supervisor::SupervisorError> {
        let process = self.supervisor.spawn_core_process(
            &binary.binary_path,
            &binary.binary_sha256,
            config,
            port,
            Duration::from_secs(5),
        )?;
        self.connection = ConnectionState::Connected {
            engine: process.engine(),
            pid: process.pid(),
            mixed_port: port,
            config_sha256: process.config_sha256().into(),
            rulesets_materialized: true,
        };
        self.active_process = Some(process);
        self.live_config = Some((config.clone(), binary.clone()));
        Ok(())
    }

    fn restore(&mut self, previous: Option<Previous>) -> Result<(), ServiceResponseEnvelope> {
        if let Some(old) = previous {
            self.stop_active_process();
            if self
                .launch_candidate(&old.config, &old.binary, old.port)
                .is_err()
            {
                self.connection = ConnectionState::Disconnected;
                return Err(self.change_error(
                    "restore_failed",
                    "Прежнюю конфигурацию запустить не удалось. Соединение отключено.",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn apply_verified(
        &mut self,
        actor: ClientActor,
        revision: Revision,
        mut next: ProfileDocument,
        kind: &str,
        node_id: Option<String>,
    ) -> ServiceResponseEnvelope {
        let Some(conn) = next.active_connection() else {
            return self.change_error(
                "missing_connection",
                "Отсутствует активный профиль подключения",
            );
        };
        let port = conn.vpn_settings.mixed_port;
        let engine = conn.engine;
        let (compiled, previous) = if let Some(process) = &self.active_process {
            let old_port = process.mixed_port();
            if let Some(id) = &node_id {
                if !matches!(&conn.active_target, Some(RuleAction::Node { node_id }) if node_id == id)
                {
                    return self
                        .change_error("inactive_node", "Для проверки выберите изменяемый узел");
                }
            }
            let (compiled, binary, _) =
                match self.prepare_compiled_for_engine(&next, engine, self.last_enable_tun) {
                    Ok(v) => v,
                    Err((code, message)) => return self.change_error(&code, message),
                };
            // Профиль мог измениться без перезапуска. Восстанавливаем именно работавший конфиг.
            let Some((config, binary_old)) = self.live_config.take() else {
                return self.change_error(
                    "missing_live_config",
                    "Не удалось сохранить конфигурацию для отката",
                );
            };
            let old = Previous {
                config,
                binary: binary_old,
                port: old_port,
            };
            self.stop_active_process();
            if self.launch_candidate(&compiled, &binary, port).is_err() {
                if let Err(e) = self.restore(Some(old)) {
                    return e;
                }
                return ServiceResponseEnvelope::ChangeRolledBack {
                    restored_revision: self.doc.revision,
                    reason: "Не удалось запустить кандидат. Прежнее ядро перезапущено".into(),
                    probe: TunnelProbeResult {
                        reachable: false,
                        transferred_bytes: 0,
                        latency_ms: 0,
                        detail: "Ошибка запуска ядра".into(),
                    },
                    idempotent_replay: false,
                };
            }
            (compiled, Some(old))
        } else if self.tunnel_verifier.is_some() {
            // Автономный проверяющий адаптер в тестах не требует установки ядра.
            match compile_profile(&next, &CompileOptions::default()) {
                Ok(config) => (config, None),
                Err(e) => return self.change_error("compile_error", e.to_string()),
            }
        } else {
            return self.change_error(
                "verification_requires_connection",
                "Для проверки настроек сначала подключитесь",
            );
        };
        let probe = self.verify_transfer(&compiled, port);
        if !probe.passes_stall_check() {
            if let Err(e) = self.restore(previous) {
                return e;
            }
            let reason = format!(
                "Проверка не прошла, получено {} Б. Изменение отменено",
                probe.transferred_bytes
            );
            self.record_diag(
                LogLevel::Warn,
                actor.as_str(),
                Some(match kind {
                    "switch_engine" => "engine_switch_stall_rollback",
                    "update_node_technical_verified" => "silent_tcp_stall_rollback",
                    _ => "settings_change_rollback",
                }),
                node_id,
                reason.clone(),
            );
            return ServiceResponseEnvelope::ChangeRolledBack {
                restored_revision: self.doc.revision,
                reason,
                probe,
                idempotent_replay: false,
            };
        }
        let new_rev = match self
            .store
            .save_profile(revision, next.clone(), actor.as_str(), kind)
        {
            Ok(r) => r,
            Err(e) => {
                if let Err(err) = self.restore(previous) {
                    return err;
                }
                return self.change_error("storage_error", e.to_string());
            }
        };
        next.revision = new_rev;
        self.doc = next;
        self.ingest_live_core_logs();
        self.push_event(actor, kind);
        self.record_diag(
            LogLevel::Info,
            actor.as_str(),
            Some(if kind == "switch_engine" {
                "engine_switched_live"
            } else {
                "verified_change_applied"
            }),
            node_id,
            format!(
                "Ревизия {} подтверждена передачей {} Б",
                new_rev.0, probe.transferred_bytes
            ),
        );
        ServiceResponseEnvelope::VerifiedChangeApplied {
            revision: new_rev,
            snapshot: self.snapshot(),
            probe,
            warnings: compiled.plan.warnings,
            idempotent_replay: false,
        }
    }
}
