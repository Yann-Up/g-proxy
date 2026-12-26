#[cfg(any(test, debug_assertions, feature = "test-faults"))]
use std::sync::Arc;
#[cfg(any(test, debug_assertions, feature = "test-faults"))]
use std::sync::atomic::{AtomicUsize, Ordering};

/// Deterministic fault injection seams for service recovery and persistence tests.
/// Compiled with full counters only in test, debug-assertion, or `test-faults` builds.
#[cfg(any(test, debug_assertions, feature = "test-faults"))]
#[derive(Debug, Default)]
pub struct ServiceFaultHooks {
    pub fail_service_state_writes: AtomicUsize,
    pub fail_journal_completion_writes: AtomicUsize,
    pub fail_journal_finishes: AtomicUsize,
    pub fail_ws_open_attempts: AtomicUsize,
    pub fail_lkg_launch_attempts: AtomicUsize,
}

#[cfg(any(test, debug_assertions, feature = "test-faults"))]
impl ServiceFaultHooks {
    pub(crate) fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn take(counter: &AtomicUsize) -> bool {
        counter
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }
}

#[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
#[derive(Debug, Clone, Copy, Default)]
pub struct ServiceFaultHooks;

#[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
const _: () = assert!(std::mem::size_of::<ServiceFaultHooks>() == 0);
