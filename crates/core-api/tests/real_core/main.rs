// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

mod real_mihomo_streams;
#[cfg(windows)]
mod service_transport_host;
