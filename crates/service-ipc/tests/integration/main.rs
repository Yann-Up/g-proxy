// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

mod common;

mod framing;
mod idempotency_and_io;
mod protocol;
mod rule_provider_routes;
mod tun_dns;
