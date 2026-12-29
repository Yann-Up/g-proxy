$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

. (Join-Path $PSScriptRoot "lib\core-utils.ps1")

$root = Split-Path -Parent $PSScriptRoot
$oldPath = $env:PATH

Push-Location $root
try {
    $env:PATH = Get-SanitizedBuildPath

    $watchCmd = Get-Command cargo-watch.exe -ErrorAction SilentlyContinue
    if (-not $watchCmd) { $watchCmd = Get-Command cargo-watch -ErrorAction SilentlyContinue }
    if (-not $watchCmd) {
        $cargoCmd = Get-Command cargo.exe -ErrorAction SilentlyContinue
        if ($cargoCmd -and $cargoCmd.Source) {
            $cargoBinWatch = Join-Path (Split-Path -Parent $cargoCmd.Source) 'cargo-watch.exe'
            if (Test-Path -LiteralPath $cargoBinWatch -PathType Leaf) { $watchCmd = Get-Item -LiteralPath $cargoBinWatch }
        }
    }
    if (-not $watchCmd) {
        [Console]::Error.WriteLine("cargo-watch is not installed. Install it manually with: cargo install cargo-watch --locked")
        exit 1
    }

    $env:GPUI_PROXY_THEME_PATH = Join-Path $root "crates\app\theme-colors.json"
    $env:GPUI_PROXY_SANDBOX = "1"
    if ([string]::IsNullOrWhiteSpace($env:GPUI_PROXY_HOME)) {
        $env:GPUI_PROXY_HOME = Join-Path $root "target\dev-home"
    }
    Write-Host "[DEV-SANDBOX] GPUI_PROXY_SANDBOX=1 GPUI_PROXY_HOME=$env:GPUI_PROXY_HOME (independent from installed GProxy)"

    $cargoCmd = Get-Command cargo.exe -ErrorAction SilentlyContinue
    if (-not $cargoCmd) { throw "cargo.exe was not found on sanitized PATH." }

    & $cargoCmd.Source watch `
        --why `
        --watch crates `
        --watch Cargo.toml `
        --watch Cargo.lock `
        --watch rust-toolchain.toml `
        --ignore "crates/app/theme-colors.json" `
        --exec "run -p gpui-proxy --locked"
    $code = $LASTEXITCODE
} finally {
    Pop-Location
    $env:PATH = $oldPath
}

exit $code
