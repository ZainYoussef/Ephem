//! Idempotent teardown coordinator ensuring ordered cleanup across exit,
//! `WM_QUERYENDSESSION`, `Ctrl+C`, and unwinding panics.

use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

type TeardownStep = (&'static str, Box<dyn FnOnce() + Send>);

pub struct ShutdownCoordinator {
    started: AtomicBool,
    steps: Mutex<Vec<TeardownStep>>,
}

impl Default for ShutdownCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownCoordinator {
    pub fn new() -> Self {
        Self {
            started: AtomicBool::new(false),
            steps: Mutex::new(Vec::new()),
        }
    }

    pub fn register(&self, label: &'static str, step: impl FnOnce() + Send + 'static) {
        self.steps.lock().push((label, Box::new(step)));
    }

    /// Executes registered teardown steps once, in registration order.
    pub fn shutdown_once(&self) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        let steps: Vec<TeardownStep> = self.steps.lock().drain(..).collect();
        for (label, f) in steps {
            tracing::info!("shutdown step: {label}");
            f();
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.started.load(Ordering::Relaxed)
    }

    /// Installs an unwinding panic hook that runs `shutdown_once()` before chaining to the prior hook.
    pub fn install_panic_hook(coordinator: Arc<Self>) {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            coordinator.shutdown_once();
            prev(info);
        }));
    }
}

