//! Ctrl+C cancellation: a flag passed explicitly through the run, set by a process handler.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Clone, Default)]
pub struct CancelFlag(Arc<AtomicBool>);

impl CancelFlag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Simulates Ctrl+C in tests.
    #[cfg(test)]
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Sets the flag on Ctrl+C. `on_repeat` runs on a Ctrl+C that arrives once the flag is set.
/// `ctrlc` allows one handler per process; a failed or repeated install is ignored and Ctrl+C
/// keeps its default (or first-installed) behaviour.
pub fn install_with(flag: &CancelFlag, on_repeat: impl Fn() + Send + 'static) {
    let flag = flag.clone();
    let _ = ctrlc::set_handler(move || {
        if flag.0.swap(true, Ordering::SeqCst) {
            on_repeat();
        }
    });
}

pub fn install(flag: &CancelFlag) {
    install_with(flag, || {});
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_tolerates_being_called_twice() {
        let flag = CancelFlag::new();
        install(&flag);
        install(&flag);
        install_with(&flag, || {});
        assert!(!flag.is_cancelled());
    }

    #[test]
    fn cancel_is_visible_through_clones() {
        let flag = CancelFlag::new();
        let copy = flag.clone();
        assert!(!copy.is_cancelled());
        flag.cancel();
        assert!(copy.is_cancelled());
    }
}
