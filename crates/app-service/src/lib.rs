use std::future::Future;
use std::io;

use tokio::runtime::{Builder, Handle, Runtime};

#[derive(Debug)]
pub enum UiEvent {
    BackgroundCompleted(String),
    HideWindow,
    ShowWindow,
    ToggleWindow,
    ExitRequested,
}

pub fn bounded_events() -> (
    async_channel::Sender<UiEvent>,
    async_channel::Receiver<UiEvent>,
) {
    async_channel::bounded(64)
}

pub struct AppRuntime {
    runtime: Runtime,
}

#[derive(Clone)]
pub struct RuntimeHandle {
    handle: Handle,
}

impl AppRuntime {
    pub fn new(worker_threads: usize) -> io::Result<Self> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .enable_all()
            .build()?;
        Ok(Self { runtime })
    }

    pub fn handle(&self) -> RuntimeHandle {
        RuntimeHandle {
            handle: self.runtime.handle().clone(),
        }
    }
}

impl RuntimeHandle {
    pub fn spawn<F>(&self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(future)
    }
}
