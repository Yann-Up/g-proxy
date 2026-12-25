$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Get-Command cargo-watch -ErrorAction SilentlyContinue)) {
    Write-Host "Installing cargo-watch..."
    cargo install cargo-watch --locked
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

$env:GPUI_PROXY_THEME_PATH = Join-Path $root "crates\app\theme-colors.json"

cargo watch `
    --why `
    --watch crates `
    --watch Cargo.toml `
    --watch Cargo.lock `
    --watch rust-toolchain.toml `
    --ignore "crates/app/theme-colors.json" `
    --exec "run -p gpui-proxy --locked"

exit $LASTEXITCODE
