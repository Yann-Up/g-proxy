<#
.SYNOPSIS
Syncs packaging/scoop/gproxy.json and packaging/winget/*.yaml from a verified SHA256SUMS.txt.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [Parameter(Mandatory = $true)]
    [string]$Sha256SumsPath
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Sha256SumsPath -PathType Leaf)) {
    throw "SHA256SUMS.txt not found: $Sha256SumsPath"
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$installerName = "gpui-proxy-$Version-win-x64.exe"
$bundleZipName = "gpui-proxy-$Version-win-x64.zip"

$hashes = @{}
foreach ($line in Get-Content -LiteralPath $Sha256SumsPath) {
    $trimmed = $line.Trim()
    if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
        $hashes[$Matches[2].Trim()] = $Matches[1].ToLowerInvariant()
    }
}

$installerHash = $hashes[$installerName]
$bundleZipHash = $hashes[$bundleZipName]
if (-not $installerHash) {
    throw "Missing SHA-256 entry for $installerName in $Sha256SumsPath"
}

# Update Winget manifests
$wingetDir = Join-Path $repoRoot 'packaging\winget'
foreach ($file in @('YannUp.GProxy.yaml', 'YannUp.GProxy.locale.zh-CN.yaml', 'YannUp.GProxy.locale.en-US.yaml')) {
    $p = Join-Path $wingetDir $file
    $content = Get-Content -LiteralPath $p -Raw
    $content = [regex]::Replace($content, '(?m)^PackageVersion:\s*.+$', "PackageVersion: $Version")
    Set-Content -LiteralPath $p -Value $content -NoNewline -Encoding UTF8
}

$installerManifest = Join-Path $wingetDir 'YannUp.GProxy.installer.yaml'
$instContent = Get-Content -LiteralPath $installerManifest -Raw
$instContent = [regex]::Replace($instContent, '(?m)^PackageVersion:\s*.+$', "PackageVersion: $Version")
$instContent = [regex]::Replace(
    $instContent,
    '(?m)^(\s*InstallerUrl:\s*).+$',
    "`${1}https://github.com/Yann-Up/g-proxy/releases/download/v$Version/$installerName"
)
$instContent = [regex]::Replace(
    $instContent,
    '(?m)^(\s*InstallerSha256:\s*).+$',
    "`${1}$($installerHash.ToUpperInvariant())"
)
Set-Content -LiteralPath $installerManifest -Value $instContent -NoNewline -Encoding UTF8

# Update Scoop manifest
if ($bundleZipHash) {
    $scoopPath = Join-Path $repoRoot 'packaging\scoop\gproxy.json'
    $scoop = Get-Content -LiteralPath $scoopPath -Raw | ConvertFrom-Json
    $scoop.version = $Version
    $scoop.architecture.'64bit'.url = "https://github.com/Yann-Up/g-proxy/releases/download/v$Version/$bundleZipName"
    $scoop.architecture.'64bit'.hash = $bundleZipHash
    ($scoop | ConvertTo-Json -Depth 10) + "`n" | Set-Content -LiteralPath $scoopPath -NoNewline -Encoding UTF8
}

Write-Host "Updated Winget and Scoop manifests for GProxy v$Version"
