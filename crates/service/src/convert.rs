use service_ipc::{CoreSettingsSnapshot, OperationState};

use core_manager::settings::CoreSettingsSnapshot as CmSnapshot;
use core_manager::transaction::{
    CommittedMetadata as CmCommitted, LastOperation as CmLastOperation,
    OperationStatus as CmOperationStatus, PendingOperation as CmPending,
};
use service_ipc::{CommittedMetadata, LastOperation, PendingOperation};
use uuid::Uuid;

pub fn to_cm_snapshot(s: &CoreSettingsSnapshot) -> CmSnapshot {
    CmSnapshot {
        mixed_port: s.mixed_port,
        controller_port: s.controller_port,
        allow_lan: s.allow_lan,
        mode: s.mode.clone(),
        log_level: s.log_level.clone(),
        tun_strict_route: s.tun_strict_route,
        dns_ipv6: s.dns_ipv6,
        dns_enhanced_mode: s.dns_enhanced_mode.clone(),
        custom_fake_ip_filter: s.custom_fake_ip_filter.clone(),
        upstream_dns: s.upstream_dns.clone(),
    }
}

pub fn to_ipc_snapshot(s: &CmSnapshot) -> CoreSettingsSnapshot {
    CoreSettingsSnapshot {
        mixed_port: s.mixed_port,
        controller_port: s.controller_port,
        allow_lan: s.allow_lan,
        mode: s.mode.clone(),
        log_level: s.log_level.clone(),
        tun_strict_route: s.tun_strict_route,
        dns_ipv6: s.dns_ipv6,
        dns_enhanced_mode: s.dns_enhanced_mode.clone(),
        custom_fake_ip_filter: s.custom_fake_ip_filter.clone(),
        upstream_dns: s.upstream_dns.clone(),
    }
}

pub fn to_ipc_committed(c: &CmCommitted) -> Option<CommittedMetadata> {
    Some(CommittedMetadata {
        operation_id: Uuid::parse_str(&c.operation_id).ok()?,
        op_seq: c.op_seq,
        profile_id: c.profile_id.clone(),
        source_revision: c.source_revision.clone(),
        settings_revision: c.settings_revision,
        core_settings_snapshot: to_ipc_snapshot(&c.core_settings_snapshot),
        actual_mixed_port: c.actual_mixed_port,
        actual_controller_port: c.actual_controller_port,
        merge_hash: c.merge_hash.clone(),
    })
}

pub fn to_ipc_pending(p: &CmPending) -> Option<PendingOperation> {
    Some(PendingOperation {
        operation_id: Uuid::parse_str(&p.operation_id).ok()?,
        op_seq: p.op_seq,
        config_generation: Uuid::parse_str(&p.config_generation).ok()?,
        previous_active: p
            .previous_active
            .as_deref()
            .and_then(|v| Uuid::parse_str(v).ok()),
        config_sha256: p.config_sha256.clone(),
        profile_id: p.profile_id.clone(),
        source_revision: p.source_revision.clone(),
        settings_revision: p.settings_revision,
        core_settings_snapshot: to_ipc_snapshot(&p.core_settings_snapshot),
        merge_hash: p.merge_hash.clone(),
        recovery_error: p.recovery_error.clone(),
    })
}

pub fn to_ipc_last_operation(l: &CmLastOperation, secret: &str) -> Option<LastOperation> {
    let status = match l.status {
        CmOperationStatus::Committed => OperationState::Committed,
        CmOperationStatus::Rejected => OperationState::Rejected,
        CmOperationStatus::Failed => OperationState::Failed,
        CmOperationStatus::RolledBack => OperationState::RolledBack,
    };
    Some(LastOperation {
        operation_id: Uuid::parse_str(&l.operation_id).ok()?,
        op_seq: l.op_seq,
        status,
        config_generation: l
            .config_generation
            .as_deref()
            .and_then(|g| Uuid::parse_str(g).ok()),
        error: l
            .error
            .as_deref()
            .map(|e| service_ipc::redact::redact_log_line(e, &[secret])),
    })
}
