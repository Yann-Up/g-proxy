<#
.SYNOPSIS
Downloads and SHA-256 verifies the pinned mihomo compatible-amd64 core and Geo data into resources/core.

.DESCRIPTION
All versions, immutable refs and SHA-256 hashes come from packaging/core-pins.json.
Geo data is fetched from the immutable meta-rules-dat commit URL pinned in core-pins.json and is
never resolved through mutable 'latest' tags or live .sha256sum files. Core, Geo and provenance
files are committed via same-directory temporary files flushed to disk and atomically replaced.

.PARAMETER PreferApiDownload
Uses the official GitHub Releases API asset endpoint first (useful where github.com direct connections stall).
.PARAMETER SkipGeoData
Downloads only mihomo.exe, skipping geoip.metadb, geosite.dat, and country.mmdb.
.PARAMETER LocalZipPath
Verifies a local copy of the pinned mihomo zip instead of downloading it.
.PARAMETER Proxy
HTTP/HTTPS proxy URI passed to both Invoke-WebRequest downloads and GitHub Releases Invoke-RestMethod lookups.
.PARAMETER PinsPath
Optional override for packaging/core-pins.json (used by isolated fixture tests).
#>
[CmdletBinding()]
param(
    [string]$OutputDir = "",
    [switch]$SkipGeoData,
    [switch]$Force,
    [string]$LocalZipPath = "",
    [string]$Proxy = "",
    [switch]$PreferApiDownload,
    [int]$TimeoutSec = 900,
    [string]$PinsPath = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

. (Join-Path $PSScriptRoot 'lib\core-utils.ps1')

$RepoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($PinsPath)) {
    $PinsPath = Join-Path $RepoRoot 'packaging\core-pins.json'
}
$Pins = Read-CorePins -PinsPath $PinsPath

$MihomoVersion = [string]$Pins.mihomo.version
$AssetName = [string]$Pins.mihomo.assetName
if ([string]::IsNullOrWhiteSpace($AssetName)) {
    $AssetName = "mihomo-windows-amd64-compatible-$MihomoVersion.zip"
}
$ZipUrl = [string]$Pins.mihomo.zipUrl
if ([string]::IsNullOrWhiteSpace($ZipUrl)) {
    $ZipUrl = "https://github.com/MetaCubeX/mihomo/releases/download/$MihomoVersion/$AssetName"
}
$ExpectedZipSha256 = ([string]$Pins.mihomo.zipSha256).ToLowerInvariant()
$ExpectedExeSha256 = ([string]$Pins.mihomo.exeSha256).ToLowerInvariant()
$InnerExeName = [string]$Pins.mihomo.innerExeName
if ([string]::IsNullOrWhiteSpace($InnerExeName)) { $InnerExeName = 'mihomo-windows-amd64-compatible.exe' }

$GeoBaseUrl = ([string]$Pins.geo.sourceBaseUrl).TrimEnd('/')
$GeoReleaseTag = [string]$Pins.geo.releaseTag
$GeoFiles = @('geoip.metadb', 'geosite.dat', 'country.mmdb')

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $RepoRoot "resources\core"
}
$OutputDir = [System.IO.Path]::GetFullPath($OutputDir)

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
        $apiParams = @{
            Uri         = $apiRelease
            TimeoutSec  = 60
            Headers     = @{ 'User-Agent' = 'gpui-proxy-fetch-core' }
        }
        if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
            $apiParams['Proxy'] = $Proxy
        }
        $release = Invoke-RestMethod @apiParams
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
    if ($PreferApiDownload -and $Url -match '^https://github\.com/[^/]+/[^/]+/releases/download/') {
        Invoke-DownloadApi -Url $Url -Destination $Destination
        return
    }

    $directTimeout = [Math]::Min($TimeoutSec, 90)
    $origTimeout = $TimeoutSec
    $canUseApi = ($Url -match '^https://github\.com/[^/]+/[^/]+/releases/download/')
    if ($canUseApi) {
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
    } else {
        Write-Host "Downloading: $Url"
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
        $innerExe = Join-Path $extractDir $InnerExeName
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

        Copy-FileAtomic -SourcePath $innerExe -DestinationPath $coreTarget
        if ((Get-Sha256Hex $coreTarget) -ne $ExpectedExeSha256) {
            throw "Post-commit mihomo.exe SHA-256 verification failed: $coreTarget"
        }
        Write-Host "Installed verified core: $coreTarget"
    } else {
        Write-Host "Core mihomo.exe already matches pinned SHA-256; skipping core download."
    }

    if (-not $SkipGeoData) {
        $provenancePath = Join-Path $OutputDir 'geo-provenance.json'
        $provFiles = [ordered]@{}
        $skippedGeo = 0
        $downloadedGeo = 0
        foreach ($fileName in $GeoFiles) {
            $target = Join-Path $OutputDir $fileName
            $assetUrl = "$GeoBaseUrl/$fileName"
            $pinProp = $Pins.geo.files.PSObject.Properties[$fileName]
            $expectedHash = ([string]$pinProp.Value.sha256).ToLowerInvariant()

            $alreadyVerified = $false
            if (-not $Force -and (Test-Path -LiteralPath $target -PathType Leaf)) {
                $alreadyVerified = Test-SingleGeoPinned -Dir $OutputDir -Name $fileName -Pins $Pins -RequireProvenance $false
            }

            if (-not $alreadyVerified) {
                $tmpAsset = Join-Path $tempDir $fileName
                Invoke-Download -Url $assetUrl -Destination $tmpAsset
                $actualHash = Get-Sha256Hex $tmpAsset
                $actualSize = [int64](Get-Item -LiteralPath $tmpAsset -Force).Length
                Write-Host "Geo asset: $assetUrl (immutable tag/ref $GeoReleaseTag)"
                Write-Host "  pinned SHA-256: $expectedHash"
                Write-Host "  actual SHA-256: $actualHash"
                if ($actualHash -ne $expectedHash) {
                    throw "SHA-256 mismatch for ${fileName}: expected $expectedHash, got $actualHash. Refusing to install unpinned content."
                }
                if ($null -ne $pinProp.Value.size -and $actualSize -ne [int64]$pinProp.Value.size) {
                    throw "Size mismatch for ${fileName}: expected $([int64]$pinProp.Value.size), got $actualSize."
                }
                if (-not (Test-GeoFileFormat -Path $tmpAsset -FileName $fileName)) {
                    throw "Geo format validation failed for ${fileName} ($assetUrl); refusing to install malformed or non-Geo content."
                }
                Copy-FileAtomic -SourcePath $tmpAsset -DestinationPath $target
                Remove-Item -LiteralPath $tmpAsset -Force -ErrorAction SilentlyContinue
                if ((Get-Sha256Hex $target) -ne $expectedHash) {
                    throw "Post-commit Geo SHA-256 verification failed for $fileName."
                }
                $downloadedGeo++
            } else {
                $skippedGeo++
                Write-Host "Geo $fileName already verified against pinned SHA-256 and provenance; skipping download."
            }

            $provFiles[$fileName] = [ordered]@{
                sha256     = $expectedHash
                size       = [int64](Get-Item -LiteralPath $target -Force).Length
                url        = $assetUrl
                verifiedBy = 'pinned-sha256'
            }
        }
        $commitUrlProp = $Pins.geo.PSObject.Properties['commitUrl']
        $provObj = [ordered]@{
            schemaVersion = 1
            sourceBaseUrl = $GeoBaseUrl
            releaseTag    = $GeoReleaseTag
            commitUrl     = $(if ($null -ne $commitUrlProp) { [string]$commitUrlProp.Value } else { '' })
            files         = $provFiles
        }
        $provText = ($provObj | ConvertTo-Json -Depth 5)
        $oldProvText = if (Test-Path -LiteralPath $provenancePath -PathType Leaf) { [System.IO.File]::ReadAllText($provenancePath) } else { '' }
        if ($oldProvText -ne $provText) {
            Write-TextAtomicFile -DestinationPath $provenancePath -Text $provText
        }
        Write-Host "Geo verified summary: downloaded=$downloadedGeo skipped=$skippedGeo immutableTag=$GeoReleaseTag"
    }
} finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "mihomo $MihomoVersion compatible-amd64 core is ready at $coreTarget"
