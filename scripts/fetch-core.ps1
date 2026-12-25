<#
.SYNOPSIS
Downloads and SHA-256 verifies the pinned mihomo compatible-amd64 core and Geo data into resources/core.
.PARAMETER PreferApiDownload
Uses the official GitHub Releases API asset endpoint first (useful where github.com direct connections stall).
.PARAMETER SkipGeoData
Downloads only mihomo.exe, skipping geoip.metadb, geosite.dat, and country.mmdb.
.PARAMETER LocalZipPath
Verifies a local copy of the pinned mihomo zip instead of downloading it.
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "",
    [switch]$SkipGeoData,
    [switch]$Force,
    [string]$LocalZipPath = "",
    [string]$Proxy = "",
    [switch]$PreferApiDownload,
    [int]$TimeoutSec = 900
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# Pinned official mihomo compatible-amd64 release (non-v3 build; runs on CPUs without AVX2).
$MihomoVersion = "v1.19.35"
$AssetName = "mihomo-windows-amd64-compatible-$MihomoVersion.zip"
$ZipUrl = "https://github.com/MetaCubeX/mihomo/releases/download/$MihomoVersion/$AssetName"
# SHA-256 published by GitHub Releases API asset digest and verified against downloaded archive.
$ExpectedZipSha256 = "ef7dd4dfd66a3c0f89325b6a69a946ca0962f5419c2e35df70d64647cde5dc6a"
# SHA-256 of extracted mihomo-windows-amd64-compatible.exe from the verified archive.
$ExpectedExeSha256 = "c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27"

$GeoBaseUrl = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest"
$GeoFiles = @("geoip.metadb", "geosite.dat", "country.mmdb")

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
    $OutputDir = Join-Path $RepoRoot "resources\core"
}
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir)

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Test-GeoFileFormat([string]$Path, [string]$FileName) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $len = (Get-Item -LiteralPath $Path -Force).Length
    if ($len -lt 4096) { return $false }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        if ($FileName -eq 'geosite.dat') {
            $head = New-Object byte[] 8
            $read = $stream.Read($head, 0, 8)
            if ($read -lt 2 -or $head[0] -ne 0x0A) { return $false }
            [int64]$fieldLen = 0
            [int]$shift = 0
            for ($i = 1; $i -lt $read; $i++) {
                [int64]$b = [int64]$head[$i]
                $fieldLen = $fieldLen -bor (($b -band 0x7F) -shl $shift)
                $shift += 7
                if (($b -band 0x80) -eq 0) {
                    return ($fieldLen -gt 0 -and ($fieldLen + $i + 1) -le $len)
                }
                if ($shift -gt 35) { return $false }
            }
            return $false
        }
        $tailCount = [int][Math]::Min([int64]262144, $len)
        [void]$stream.Seek($len - $tailCount, [System.IO.SeekOrigin]::Begin)
        $tail = New-Object byte[] $tailCount
        $offset = 0
        while ($offset -lt $tailCount) {
            $n = $stream.Read($tail, $offset, $tailCount - $offset)
            if ($n -le 0) { break }
            $offset += $n
        }
        $marker = [byte[]]@(0xAB, 0xCD, 0xEF) + [Text.Encoding]::ASCII.GetBytes('MaxMind.com')
        for ($i = 0; $i -le ($offset - $marker.Length); $i++) {
            $match = $true
            for ($j = 0; $j -lt $marker.Length; $j++) {
                if ($tail[$i + $j] -ne $marker[$j]) { $match = $false; break }
            }
            if ($match) { return $true }
        }
        return $false
    } finally {
        $stream.Dispose()
    }
}

$script:ReleaseAssetCache = @{}

function Get-ApiAssetUri([string]$BrowserUrl) {
    if ($BrowserUrl -notmatch '^https://github\.com/([^/]+)/([^/]+)/releases/download/([^/]+)/([^?]+)$') {
        return $null
    }
    $owner = $Matches[1]
    $repo = $Matches[2]
    $tag = $Matches[3]
    $assetName = [Uri]::UnescapeDataString($Matches[4])
    $cacheKey = "$owner/$repo@$tag"
    if (-not $script:ReleaseAssetCache.ContainsKey($cacheKey)) {
        $apiRelease = "https://api.github.com/repos/$owner/$repo/releases/tags/$tag"
        $release = Invoke-RestMethod -Uri $apiRelease -TimeoutSec 60 -Headers @{ 'User-Agent' = 'gpui-proxy-fetch-core' }
        $map = @{}
        foreach ($asset in $release.assets) {
            $map[$asset.name] = $asset.url
        }
        $script:ReleaseAssetCache[$cacheKey] = $map
    }
    $map = $script:ReleaseAssetCache[$cacheKey]
    if ($map.ContainsKey($assetName)) {
        return $map[$assetName]
    }
    return $null
}

$script:CurrentDownloadTimeout = $TimeoutSec

function Invoke-DownloadOnce([string]$Url, [string]$Destination, [hashtable]$Headers) {
    $timeoutToUse = if ($null -ne $script:CurrentDownloadTimeout) { [int]$script:CurrentDownloadTimeout } else { $TimeoutSec }
    $params = @{
        Uri             = $Url
        OutFile         = $Destination
        TimeoutSec      = $timeoutToUse
        UseBasicParsing = $true
    }
    if ($null -ne $Headers) {
        $params["Headers"] = $Headers
    }
    if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
        $params["Proxy"] = $Proxy
    }
    Invoke-WebRequest @params
}

function Invoke-DownloadApi([string]$Url, [string]$Destination) {
    $apiUri = Get-ApiAssetUri $Url
    if ($null -eq $apiUri) {
        throw "Could not resolve GitHub API asset URL for $Url"
    }
    Write-Host "Downloading via GitHub API asset: $apiUri"
    Invoke-DownloadOnce -Url $apiUri -Destination $Destination -Headers @{ Accept = 'application/octet-stream' }
}

function Invoke-Download([string]$Url, [string]$Destination) {
    if ($PreferApiDownload) {
        Invoke-DownloadApi -Url $Url -Destination $Destination
        return
    }

    # Primary browser download is capped at 90s per attempt so stalled github.com connections
    # fall back promptly to the official Releases API endpoint.
    $directTimeout = [Math]::Min($TimeoutSec, 90)
    $origTimeout = $TimeoutSec
    try {
        Write-Host "Downloading: $Url"
        $script:CurrentDownloadTimeout = $directTimeout
        Invoke-DownloadOnce -Url $Url -Destination $Destination -Headers $null
        return
    } catch {
        Write-Warning "Direct download failed: $($_.Exception.Message); trying GitHub Releases API asset endpoint..."
    } finally {
        $script:CurrentDownloadTimeout = $origTimeout
    }

    try {
        Invoke-DownloadApi -Url $Url -Destination $Destination
        return
    } catch {
        Write-Warning "API asset download failed: $($_.Exception.Message)"
    }

    $maxRetries = 2
    for ($attempt = 1; $attempt -le $maxRetries; $attempt++) {
        try {
            Write-Host "Retrying download (${attempt}/${maxRetries}): $Url"
            Invoke-DownloadOnce -Url $Url -Destination $Destination -Headers $null
            return
        } catch {
            if ($attempt -eq $maxRetries) {
                throw
            }
            Start-Sleep -Seconds 3
        }
    }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$coreTarget = Join-Path $OutputDir "mihomo.exe"
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("gpui-proxy-core-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

try {
    $needCore = -not (Test-Path -LiteralPath $coreTarget)
    if (Test-Path -LiteralPath $coreTarget) {
        $needCore = ((Get-Sha256Hex $coreTarget) -ne $ExpectedExeSha256) -or $Force -or (-not [string]::IsNullOrWhiteSpace($LocalZipPath))
    }

    if ($needCore) {
        $zipPath = Join-Path $tempDir $AssetName
        if (-not [string]::IsNullOrWhiteSpace($LocalZipPath)) {
            Copy-Item -LiteralPath $LocalZipPath -Destination $zipPath -Force
        } else {
            Invoke-Download -Url $ZipUrl -Destination $zipPath
        }

        $actualZipHash = Get-Sha256Hex $zipPath
        Write-Host "Asset URL: $ZipUrl"
        Write-Host "Expected zip SHA-256: $ExpectedZipSha256"
        Write-Host "Actual   zip SHA-256: $actualZipHash"
        if ($actualZipHash -ne $ExpectedZipSha256) {
            throw "mihomo archive SHA-256 mismatch: expected $ExpectedZipSha256, got $actualZipHash. Refusing to install."
        }

        $extractDir = Join-Path $tempDir "extract"
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
        $innerExe = Join-Path $extractDir "mihomo-windows-amd64-compatible.exe"
        if (-not (Test-Path -LiteralPath $innerExe)) {
            $candidate = Get-ChildItem -Path $extractDir -Filter "mihomo*.exe" -File -Recurse | Select-Object -First 1
            if ($null -eq $candidate) {
                throw "Archive did not contain the expected mihomo executable."
            }
            $innerExe = $candidate.FullName
        }

        $actualExeHash = Get-Sha256Hex $innerExe
        Write-Host "Extracted mihomo.exe SHA-256: $actualExeHash"
        if ($actualExeHash -ne $ExpectedExeSha256) {
            throw "Extracted mihomo.exe SHA-256 mismatch: expected $ExpectedExeSha256, got $actualExeHash."
        }

        $stagedExe = Join-Path $OutputDir (".mihomo-" + [guid]::NewGuid().ToString("N") + ".tmp.exe")
        Copy-Item -LiteralPath $innerExe -Destination $stagedExe -Force
        [System.IO.File]::Copy($stagedExe, $coreTarget, $true)
        Remove-Item -LiteralPath $stagedExe -Force -ErrorAction SilentlyContinue
        Write-Host "Installed verified core: $coreTarget"
    }

    if (-not $SkipGeoData) {
        $provenancePath = Join-Path $OutputDir 'geo-provenance.json'
        $provenanceMap = @{}
        if (Test-Path -LiteralPath $provenancePath -PathType Leaf) {
            try {
                $oldProv = Get-Content -LiteralPath $provenancePath -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($oldProv.sourceBaseUrl -eq $GeoBaseUrl -and $null -ne $oldProv.files) {
                    foreach ($prop in $oldProv.files.PSObject.Properties) {
                        $provenanceMap[$prop.Name] = $prop.Value
                    }
                }
            } catch { }
        }
        foreach ($fileName in $GeoFiles) {
            $target = Join-Path $OutputDir $fileName
            $assetUrl = "$GeoBaseUrl/$fileName"
            $sumUrl = "$GeoBaseUrl/$fileName.sha256sum"
            $tmpAsset = Join-Path $tempDir $fileName
            $tmpSum = Join-Path $tempDir "$fileName.sha256sum"

            Invoke-Download -Url $assetUrl -Destination $tmpAsset
            Invoke-Download -Url $sumUrl -Destination $tmpSum

            $sumText = (Get-Content -LiteralPath $tmpSum -Raw).Trim()
            $expectedHash = ($sumText -split '\s+')[0].ToLowerInvariant()
            if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
                throw "Invalid SHA-256 checksum file for $fileName"
            }
            $actualHash = Get-Sha256Hex $tmpAsset
            Write-Host "Geo asset: $assetUrl"
            Write-Host "  expected SHA-256: $expectedHash"
            Write-Host "  actual   SHA-256: $actualHash"
            if ($actualHash -ne $expectedHash) {
                throw "SHA-256 mismatch for ${fileName}: expected $expectedHash, got $actualHash."
            }
            if (-not (Test-GeoFileFormat -Path $tmpAsset -FileName $fileName)) {
                throw "Geo format validation failed for ${fileName} ($assetUrl); refusing to install malformed or non-Geo content."
            }
            Copy-Item -LiteralPath $tmpAsset -Destination $target -Force
            $provenanceMap[$fileName] = [ordered]@{
                sha256     = $actualHash
                size       = [int64](Get-Item -LiteralPath $target).Length
                url        = $assetUrl
                verifiedBy = 'official-sha256sum'
            }
        }
        $provFiles = [ordered]@{}
        foreach ($name in $GeoFiles) {
            if ($provenanceMap.ContainsKey($name)) { $provFiles[$name] = $provenanceMap[$name] }
        }
        $provObj = [ordered]@{
            schemaVersion = 1
            sourceBaseUrl = $GeoBaseUrl
            files         = $provFiles
        }
        $tmpProv = Join-Path $tempDir 'geo-provenance.json'
        [System.IO.File]::WriteAllText($tmpProv, ($provObj | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
        Copy-Item -LiteralPath $tmpProv -Destination $provenancePath -Force
    }
} finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "mihomo $MihomoVersion compatible-amd64 core is ready at $coreTarget"
