// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

#[cfg(windows)]
mod fakeip_flush;
mod local_transport;
mod providers_api;
mod realtime_rest;
mod realtime_ws;
#[cfg(windows)]
mod service_transport_mock;
