use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
#[cfg(any(test, debug_assertions, feature = "test-faults"))]
use std::sync::atomic::Ordering;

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
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn take(counter: &AtomicUsize) -> bool {
        counter
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }
}

#[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
#[derive(Debug)]
pub struct ServiceFaultHooks {
    pub(crate) fail_ws_open_attempts: AtomicUsize,
}

#[cfg(not(any(test, debug_assertions, feature = "test-faults")))]
impl ServiceFaultHooks {
    pub(crate) fn shared() -> Arc<Self> {
        Arc::new(Self {
            fail_ws_open_attempts: AtomicUsize::new(0),
        })
    }

    pub(crate) fn take(_counter: &AtomicUsize) -> bool {
        false
    }
}
