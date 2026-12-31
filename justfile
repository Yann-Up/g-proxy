set windows-shell := ["powershell.exe", "-NoProfile", "-Command"]

# Show available recipes
default:
    @just --list

# Run GProxy in default debug sandbox mode
dev:
    cargo run -p gpui-proxy --bin gpui-proxy --locked

# Fast type-check across the whole workspace (no linking)
check:
    cargo check --workspace --all-targets --locked

# Format all workspace crates
fmt:
    cargo fmt --all

# Strict Clippy checks (default + core-manager/test-support)
clippy:
    Remove-Item Env:GPUI_PROXY_TEST_CORE,Env:GPUI_PROXY_TEST_CORE_PATH,Env:GPUI_PROXY_CORE_PATH -ErrorAction SilentlyContinue; cargo clippy --workspace --all-targets --locked -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo clippy --workspace --all-targets --features gpui-proxy-core-manager/test-support --locked -- -D warnings

# Verify privileged crate dependency-tree boundaries (full normal+build tree)
tree:
    $setupTree = cargo tree -p gpui-proxy-service-setup -e normal,build --locked | Out-String; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; $svcTree = cargo tree -p gpui-proxy-service -e normal,build --locked | Out-String; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; if ($setupTree -match 'tokio|reqwest|rustls|serde_norway') { throw 'service-setup full tree leaked' }; if ($svcTree -match 'base64|subscription') { throw 'service full tree leaked' }; Write-Host 'PRIVILEGED_TREE_OK'

# Run workspace unit/integration tests via cargo-nextest (bounded concurrency, no ignored tests)
test:
    Remove-Item Env:GPUI_PROXY_TEST_CORE,Env:GPUI_PROXY_TEST_CORE_PATH,Env:GPUI_PROXY_CORE_PATH -ErrorAction SilentlyContinue; cargo nextest run --workspace --locked -j 4

# Run targeted lib tests for a single crate (e.g. `just test-pkg gpui-proxy-subscription app_update`)
test-pkg crate filter="":
    Remove-Item Env:GPUI_PROXY_TEST_CORE,Env:GPUI_PROXY_TEST_CORE_PATH,Env:GPUI_PROXY_CORE_PATH -ErrorAction SilentlyContinue; if ([string]::IsNullOrWhiteSpace("{{filter}}")) { cargo nextest run -p {{crate}} --lib --locked } else { cargo nextest run -p {{crate}} --lib {{filter}} --locked }

# Run core-manager test-support suite (supervisor faults & real core)
test-core:
    Remove-Item Env:GPUI_PROXY_TEST_CORE,Env:GPUI_PROXY_TEST_CORE_PATH,Env:GPUI_PROXY_CORE_PATH -ErrorAction SilentlyContinue; cargo nextest run -p gpui-proxy-core-manager --features test-support --locked -j 2

# Run isolated PowerShell/NSIS packaging tests (writes temp dirs only)
test-packaging:
    Remove-Item Env:GPUI_PROXY_TEST_CORE,Env:GPUI_PROXY_TEST_CORE_PATH,Env:GPUI_PROXY_CORE_PATH -ErrorAction SilentlyContinue; powershell -NoProfile -ExecutionPolicy Bypass -File packaging/tests/test-packaging.ps1

# Check licenses, bans, and sources against deny.toml
deny:
    cargo deny check licenses bans sources

# Full pre-commit engineering gate (fmt + clippy + tree + nextest + test-core + doctests)
gate:
    Remove-Item Env:GPUI_PROXY_TEST_CORE,Env:GPUI_PROXY_TEST_CORE_PATH,Env:GPUI_PROXY_CORE_PATH -ErrorAction SilentlyContinue; cargo fmt --all -- --check; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; just clippy; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; just tree; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; just test; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; just test-core; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo test --workspace --doc --locked
