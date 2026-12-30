// Test-only integration crate: plain fixture helpers outside #[test] functions use unwrap.
#![allow(clippy::unwrap_used)]

#[path = "../common/mod.rs"]
mod common;

mod candidate_semantics;
mod crash_recovery;
mod geo_update;
mod ipc_protocol_security;
mod provider_and_eviction;
mod runtime_hardening;
mod tun_dns_candidate;
