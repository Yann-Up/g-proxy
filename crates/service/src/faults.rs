use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Deterministic fault injection seams for service recovery and persistence tests.
/// All counters default to zero (no effect in production and normal runs).
#[derive(Debug, Default)]
pub struct ServiceFaultHooks {
    pub fail_service_state_writes: AtomicUsize,
    pub fail_journal_completion_writes: AtomicUsize,
    pub fail_journal_finishes: AtomicUsize,
    pub fail_ws_open_attempts: AtomicUsize,
    pub fail_lkg_launch_attempts: AtomicUsize,
}

impl ServiceFaultHooks {
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn take(counter: &AtomicUsize) -> bool {
        counter
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }
}
