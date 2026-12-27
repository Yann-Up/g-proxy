use super::*;
use core_manager::settings::CoreSettingsSnapshot;
use core_manager::supervisor::CandidateInput;
use service_ipc::{ServiceCoreState, ServiceStatus};

const UNKNOWN_SETTINGS_NOTE: &str = "候选提交结果未确认（超时或连接异常）：内核当前配置可能与已保存设置不同，已保存值不代表当前生效配置。请刷新服务状态执行对账；服务重启将按服务端已提交快照恢复。";
const PENDING_SETTINGS_NOTE: &str = "服务端仍有正在执行的候选操作（pending），上次设置提交结果尚未确认完成；已保持未确认标记并拒绝持久化旧快照或构造替代候选，请稍后刷新服务状态完成设置对账。";
const PENDING_CANDIDATE_REJECT_MSG: &str = "服务端仍有正在执行的操作（pending），设置提交结果尚未确认完成，已拒绝构造替代候选；请稍后刷新服务状态完成设置对账";

pub(crate) fn non_port_snapshot_eq(a: &CoreSettingsSnapshot, b: &CoreSettingsSnapshot) -> bool {
    a.allow_lan == b.allow_lan
        && a.mode == b.mode
        && a.log_level == b.log_level
        && a.tun_strict_route == b.tun_strict_route
        && a.dns_ipv6 == b.dns_ipv6
        && a.dns_enhanced_mode == b.dns_enhanced_mode
        && a.custom_fake_ip_filter == b.custom_fake_ip_filter
        && a.upstream_dns == b.upstream_dns
}

pub(crate) fn service_committed_matches_candidate(
    st: &ServiceStatus,
    input: &CandidateInput,
) -> Option<CoreSettingsSnapshot> {
    if st.state != ServiceCoreState::Running || st.pending.is_some() {
        return None;
    }
    if st.core_generation.is_none_or(|g| g.is_nil())
        || st.active_config_generation.is_none_or(|g| g.is_nil())
    {
        return None;
    }
    let meta = st.committed.as_ref()?;
    if meta.op_seq != input.op_seq
        || meta.settings_revision != input.settings_revision
        || (input.profile_id.is_some() && meta.profile_id.as_deref() != input.profile_id.as_deref())
        || (input.source_revision.is_some()
            && meta.source_revision.as_deref() != input.source_revision.as_deref())
    {
        return None;
    }
    let mut snap = from_service_core_snapshot(&meta.core_settings_snapshot);
    if !non_port_snapshot_eq(&snap, &input.settings) {
        return None;
    }
    snap.mixed_port = meta.actual_mixed_port;
    snap.controller_port = meta.actual_controller_port;
    if snap.mixed_port < 1024
        || snap.controller_port < 1024
        || snap.mixed_port == snap.controller_port
    {
        return None;
    }
    Some(snap)
}

fn local_committed_matches_candidate(
    meta: &core_manager::transaction::CommittedMetadata,
    input: &CandidateInput,
) -> Option<CoreSettingsSnapshot> {
    if meta.op_seq != input.op_seq
        || meta.settings_revision != input.settings_revision
        || (input.profile_id.is_some() && meta.profile_id.as_deref() != input.profile_id.as_deref())
        || (input.source_revision.is_some()
            && meta.source_revision.as_deref() != input.source_revision.as_deref())
    {
        return None;
    }
    let mut snap = meta.core_settings_snapshot.clone();
    if !non_port_snapshot_eq(&snap, &input.settings) {
        return None;
    }
    snap.mixed_port = meta.actual_mixed_port;
    snap.controller_port = meta.actual_controller_port;
    if snap.mixed_port < 1024
        || snap.controller_port < 1024
        || snap.mixed_port == snap.controller_port
    {
        return None;
    }
    Some(snap)
}

fn snapshot_from_service_committed(st: &ServiceStatus) -> Option<CoreSettingsSnapshot> {
    if st.pending.is_some()
        || !matches!(
            st.state,
            ServiceCoreState::Running | ServiceCoreState::Stopped
        )
        || st.active_config_generation.is_none_or(|g| g.is_nil())
    {
        return None;
    }
    if st.state == ServiceCoreState::Running && st.core_generation.is_none_or(|g| g.is_nil()) {
        return None;
    }
    let meta = st.committed.as_ref()?;
    let mut snap = from_service_core_snapshot(&meta.core_settings_snapshot);
    snap.mixed_port = st.actual_mixed_port.unwrap_or(meta.actual_mixed_port);
    snap.controller_port = st
        .actual_controller_port
        .unwrap_or(meta.actual_controller_port);
    if snap.mixed_port < 1024
        || snap.controller_port < 1024
        || snap.mixed_port == snap.controller_port
    {
        return None;
    }
    Some(snap)
}

impl ActorState {
    pub(crate) async fn persist_verified_committed_settings(
        &mut self,
        snapshot: &CoreSettingsSnapshot,
        profile_id: Option<&str>,
        source_revision: Option<&str>,
    ) -> Result<(), AppError> {
        let mut settings = self.load_settings_from_disk().await?;
        settings.apply_core_settings_snapshot(snapshot);
        self.save_settings_to_disk(settings.clone()).await?;
        self.storage.settings = settings;
        if let Err(err) = self
            .reconcile_profile_metadata(profile_id, source_revision)
            .await
        {
            tracing::warn!(error = %err, "profile metadata reconcile after verified settings commit failed");
        }
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot_clear_unknown();
        self.refresh_profiles_snapshot().await.ok();
        Ok(())
    }

    pub(crate) async fn resolve_uncertain_candidate_commit(
        &mut self,
        input: &CandidateInput,
    ) -> Option<CoreSettingsSnapshot> {
        if self.host.active_host == HostKind::Service {
            if let Ok(st) = self.fetch_service_status_once().await
                && let Some(snap) = service_committed_matches_candidate(&st, input)
            {
                return Some(snap);
            }
            if let Some(cached) = self.host.service_status_cache.as_ref()
                && let Some(snap) = service_committed_matches_candidate(cached, input)
            {
                return Some(snap);
            }
            None
        } else {
            let paths = self.storage.paths.clone();
            let state = tokio::task::spawn_blocking(move || {
                core_manager::transaction::RuntimeStore::from_paths(paths).load_state()
            })
            .await
            .ok()?
            .ok()?;
            if state.active_config_generation.is_none() || state.pending.is_some() {
                return None;
            }
            local_committed_matches_candidate(state.committed_metadata.as_ref()?, input)
        }
    }

    pub(crate) async fn reconcile_uncertain_settings_outcome(&mut self) {
        if !self.snapshot.settings.apply_outcome_unknown {
            return;
        }
        let mut resolved = false;
        let mut pending_operation = false;
        if self.host.active_host == HostKind::Service {
            let st = self.fetch_service_status_once().await.ok();
            if let Some(st) = st.as_ref() {
                pending_operation = st.pending.is_some();
                if !pending_operation
                    && let Some(snap) = snapshot_from_service_committed(st)
                    && let Some(meta) = st.committed.as_ref()
                    && self
                        .persist_verified_committed_settings(
                            &snap,
                            meta.profile_id.as_deref(),
                            meta.source_revision.as_deref(),
                        )
                        .await
                        .is_ok()
                {
                    resolved = true;
                }
            }
        } else {
            let paths = self.storage.paths.clone();
            let reconciled = tokio::task::spawn_blocking(move || {
                core_manager::transaction::reconcile_committed_metadata(&paths, |_, _| Ok(false))
            })
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_some();
            if reconciled {
                self.reload_settings_best_effort().await;
                self.refresh_core_snapshot();
                self.refresh_settings_snapshot_clear_unknown();
                resolved = true;
            }
        }

        if resolved {
            self.publish();
            return;
        }

        self.reload_settings_best_effort().await;
        self.refresh_core_snapshot();
        self.refresh_settings_snapshot();
        self.snapshot.settings.apply_outcome_unknown = true;
        let note = if pending_operation {
            PENDING_SETTINGS_NOTE
        } else {
            "服务端暂无可核对的已提交状态，继续保持设置结果未确认标记；请勿将旧设置视为当前生效配置。"
        };
        self.snapshot.settings.apply_outcome_note = Some(note.to_string());
        self.publish();
    }

    pub(crate) async fn guard_no_unresolved_settings_unknown(&mut self) -> Result<(), AppError> {
        if !self.snapshot.settings.apply_outcome_unknown {
            return Ok(());
        }
        self.reconcile_uncertain_settings_outcome().await;
        if self.snapshot.settings.apply_outcome_unknown {
            let msg = if self.snapshot.settings.apply_outcome_note.as_deref()
                == Some(PENDING_SETTINGS_NOTE)
            {
                PENDING_SETTINGS_NOTE
            } else {
                "上次设置提交结果尚未确认，请先刷新服务状态完成设置对账后再修改设置"
            };
            return Err(AppError::new(AppErrorKind::SettingsInvalid, msg));
        }
        Ok(())
    }

    pub(crate) async fn sync_service_committed_settings_from_status(&mut self, st: &ServiceStatus) {
        let Some(snap) = snapshot_from_service_committed(st) else {
            return;
        };
        let (profile_id, source_rev) = st
            .committed
            .as_ref()
            .map(|m| (m.profile_id.clone(), m.source_revision.clone()))
            .unwrap_or((None, None));
        if let Err(err) = self
            .persist_verified_committed_settings(
                &snap,
                profile_id.as_deref(),
                source_rev.as_deref(),
            )
            .await
        {
            tracing::warn!(error = %err, "settings sync from service committed snapshot failed");
            self.reload_settings_best_effort().await;
            self.refresh_core_snapshot();
            self.refresh_settings_snapshot();
            self.snapshot.settings.apply_outcome_unknown = true;
            self.snapshot.settings.apply_outcome_note = Some(UNKNOWN_SETTINGS_NOTE.to_string());
        }
        self.publish();
    }

    pub(crate) fn mark_unknown_settings_note(&mut self) -> String {
        let note = UNKNOWN_SETTINGS_NOTE.to_string();
        self.snapshot.settings.apply_outcome_unknown = true;
        self.snapshot.settings.apply_outcome_note = Some(note.clone());
        note
    }
}

pub(crate) fn merge_caller_intent_over_reconciled(
    before: &CoreSettingsSnapshot,
    requested: &CoreSettingsSnapshot,
    reconciled: &CoreSettingsSnapshot,
) -> CoreSettingsSnapshot {
    CoreSettingsSnapshot {
        mixed_port: if requested.mixed_port != before.mixed_port {
            requested.mixed_port
        } else {
            reconciled.mixed_port
        },
        controller_port: if requested.controller_port != before.controller_port {
            requested.controller_port
        } else {
            reconciled.controller_port
        },
        allow_lan: if requested.allow_lan != before.allow_lan {
            requested.allow_lan
        } else {
            reconciled.allow_lan
        },
        mode: if requested.mode != before.mode {
            requested.mode.clone()
        } else {
            reconciled.mode.clone()
        },
        log_level: if requested.log_level != before.log_level {
            requested.log_level.clone()
        } else {
            reconciled.log_level.clone()
        },
        tun_strict_route: if requested.tun_strict_route != before.tun_strict_route {
            requested.tun_strict_route
        } else {
            reconciled.tun_strict_route
        },
        dns_ipv6: if requested.dns_ipv6 != before.dns_ipv6 {
            requested.dns_ipv6
        } else {
            reconciled.dns_ipv6
        },
        dns_enhanced_mode: if requested.dns_enhanced_mode != before.dns_enhanced_mode {
            requested.dns_enhanced_mode.clone()
        } else {
            reconciled.dns_enhanced_mode.clone()
        },
        custom_fake_ip_filter: if requested.custom_fake_ip_filter != before.custom_fake_ip_filter {
            requested.custom_fake_ip_filter.clone()
        } else {
            reconciled.custom_fake_ip_filter.clone()
        },
        upstream_dns: if requested.upstream_dns != before.upstream_dns {
            requested.upstream_dns.clone()
        } else {
            reconciled.upstream_dns.clone()
        },
    }
}

impl ActorState {
    async fn verified_local_committed_from_store(
        runtime_store: core_manager::transaction::RuntimeStore,
    ) -> Option<CoreSettingsSnapshot> {
        let state = run_blocking_io(move || {
            runtime_store.load_state().map_err(|e| {
                AppError::with_secrets(AppErrorKind::StorageFailed, e.to_string(), &[])
            })
        })
        .await
        .ok()?;
        state.active_config_generation.as_ref()?;
        let meta = state.committed_metadata?;
        let mut snap = meta.core_settings_snapshot;
        snap.mixed_port = meta.actual_mixed_port;
        snap.controller_port = meta.actual_controller_port;
        if snap.mixed_port < 1024
            || snap.controller_port < 1024
            || snap.mixed_port == snap.controller_port
        {
            return None;
        }
        Some(snap)
    }

    pub(crate) async fn guard_candidate_settings_before_build(
        &mut self,
        target: &CandidateTarget,
        settings_snap: CoreSettingsSnapshot,
    ) -> Result<CoreSettingsSnapshot, AppError> {
        let is_local_emergency_bootstrap =
            matches!(target, CandidateTarget::LocalEmergencyBootstrap);
        if !self.snapshot.settings.apply_outcome_unknown {
            if !is_local_emergency_bootstrap
                && self.host.active_host == HostKind::Service
                && self.host.host_switch.is_none()
                && let Ok(st) = self.fetch_service_status_once().await
                && st.pending.is_some()
            {
                return Err(AppError::new(
                    AppErrorKind::SettingsInvalid,
                    PENDING_CANDIDATE_REJECT_MSG,
                ));
            }
            return Ok(settings_snap);
        }

        if is_local_emergency_bootstrap || self.host.host_switch.is_some() {
            if let Some(verified) =
                Self::verified_local_committed_from_store(self.storage.runtime_store.clone()).await
            {
                return Ok(verified);
            }
            if is_local_emergency_bootstrap {
                let mut safe = settings_snap;
                safe.tun_strict_route = false;
                safe.dns_ipv6 = false;
                safe.dns_enhanced_mode = "fake-ip".to_string();
                safe.custom_fake_ip_filter.clear();
                safe.upstream_dns.clear();
                return Ok(safe);
            }
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "宿主切换恢复缺少已核实的本地已提交快照，拒绝使用未确认持久设置生成候选",
            ));
        }

        let before_snap = self
            .load_settings_from_disk()
            .await?
            .core_settings_snapshot();
        self.reconcile_uncertain_settings_outcome().await;
        if self.snapshot.settings.apply_outcome_unknown {
            if self.snapshot.settings.apply_outcome_note.as_deref() == Some(PENDING_SETTINGS_NOTE) {
                return Err(AppError::new(
                    AppErrorKind::SettingsInvalid,
                    PENDING_SETTINGS_NOTE,
                ));
            }
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "上次设置提交结果尚未确认，已拒绝基于未确认持久设置生成候选；请先刷新服务状态完成设置对账",
            ));
        }
        let reconciled = self.storage.settings.core_settings_snapshot();
        let merged = merge_caller_intent_over_reconciled(&before_snap, &settings_snap, &reconciled);
        merged
            .validate()
            .map_err(|msg| AppError::new(AppErrorKind::SettingsInvalid, msg))?;
        Ok(merged)
    }
}
