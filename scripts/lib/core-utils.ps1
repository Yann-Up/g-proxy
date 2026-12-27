$script:CoreUtilsGeoFileNames = @('geoip.metadb', 'geosite.dat', 'country.mmdb')

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Test-Sha256HexValue($Value) {
    return ($Value -is [string] -and $Value -match '^[0-9a-fA-F]{64}$')
}

function Test-SafeLeafName($Name) {
    if ($Name -isnot [string] -or [string]::IsNullOrWhiteSpace($Name)) { return $false }
    if ($Name -eq '.' -or $Name -eq '..' -or $Name -ne (Split-Path -Leaf $Name)) { return $false }
    if ($Name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0) { return $false }
    return ($Name -notmatch '[/\\:]')
}

function Assert-SafeLeafName([string]$Name, [string]$Context = 'file name') {
    if (-not (Test-SafeLeafName $Name)) {
        throw "Invalid $Context leaf name: '$Name'"
    }
}

function Test-GeoFileFormat([string]$Path, [string]$FileName) {
    if (-not (Test-SafeLeafName $FileName)) { return $false }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
    $len = [int64]$item.Length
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

function Test-ImmutableGeoBaseUrl([string]$BaseUrl, [string]$ReleaseTag) {
    if ([string]::IsNullOrWhiteSpace($BaseUrl) -or [string]::IsNullOrWhiteSpace($ReleaseTag)) { return $false }
    if ($ReleaseTag -ieq 'latest') { return $false }
    if ($BaseUrl -match 'releases/download/') { return $false }
    if ($BaseUrl -match '(^|/)latest(/|$)' -or $BaseUrl.Contains('?') -or $BaseUrl.Contains('#')) { return $false }
    if (-not $BaseUrl.StartsWith('https://', [StringComparison]::Ordinal)) { return $false }
    return $BaseUrl.Contains($ReleaseTag)
}

function Read-CorePins([string]$PinsPath) {
    if ([string]::IsNullOrWhiteSpace($PinsPath) -or -not (Test-Path -LiteralPath $PinsPath -PathType Leaf)) {
        throw "Core pins manifest not found: $PinsPath"
    }
    $item = Get-Item -LiteralPath $PinsPath -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Core pins manifest must not be a reparse point: $PinsPath"
    }
    $pins = Get-Content -LiteralPath $PinsPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $pins -or $pins -isnot [PSCustomObject] -or $pins.schemaVersion -ne 1) {
        throw "Unsupported core-pins.json schemaVersion (expected 1): $PinsPath"
    }
    $m = $pins.mihomo
    if ($null -eq $m -or [string]::IsNullOrWhiteSpace([string]$m.version) -or -not (Test-Sha256HexValue $m.zipSha256) -or -not (Test-Sha256HexValue $m.exeSha256)) {
        throw "core-pins.json has invalid mihomo version/SHA-256 pins."
    }
    $g = $pins.geo
    if ($null -eq $g -or -not (Test-ImmutableGeoBaseUrl ([string]$g.sourceBaseUrl) ([string]$g.releaseTag))) {
        throw "core-pins.json geo sourceBaseUrl must be immutable, non-latest and include releaseTag."
    }
    foreach ($name in $script:CoreUtilsGeoFileNames) {
        $prop = $g.files.PSObject.Properties[$name]
        if ($null -eq $prop -or $null -eq $prop.Value -or -not (Test-Sha256HexValue $prop.Value.sha256)) {
            throw "core-pins.json missing valid pinned sha256 for Geo file $name."
        }
        [int64]$sz = 0
        if ($null -ne $prop.Value.size) {
            if (-not [int64]::TryParse([string]$prop.Value.size, [ref]$sz) -or $sz -le 0) {
                throw "core-pins.json invalid size pin for Geo file $name."
            }
        }
    }
    if ($null -eq $pins.nsis -or [string]::IsNullOrWhiteSpace([string]$pins.nsis.version) -or -not (Test-Sha256HexValue $pins.nsis.zipSha256)) {
        throw "core-pins.json has invalid nsis version/zipSha256 pin."
    }
    [void][version][string]$pins.nsis.version
    return $pins
}

function Read-GeoProvenance([string]$Dir, [string]$ExpectedBaseUrl = '') {
    try {
        $p = Join-Path $Dir 'geo-provenance.json'
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $null }
        $obj = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -eq $obj -or $obj -isnot [PSCustomObject]) { return $null }
        $baseProp = $obj.PSObject.Properties['sourceBaseUrl']
        $filesProp = $obj.PSObject.Properties['files']
        if ($null -eq $obj.PSObject.Properties['schemaVersion'] -or $obj.schemaVersion -ne 1 -or $null -eq $baseProp -or $baseProp.Value -isnot [string] -or $null -eq $filesProp -or $null -eq $filesProp.Value -or $filesProp.Value -isnot [PSCustomObject]) { return $null }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedBaseUrl) -and -not ([string]$baseProp.Value -ceq $ExpectedBaseUrl)) { return $null }
        return $obj
    } catch {
        return $null
    }
}

function Test-GeoSourceVerified([string]$Name, [string]$Hash, [int64]$Size, $Provenance, [string]$GeoSourceBaseUrl = '', [string]$ExpectedSha256 = '') {
    try {
        if (-not (Test-SafeLeafName $Name)) { return $false }
        if (-not (Test-Sha256HexValue $Hash) -or $Size -le 0) { return $false }
        if ($null -ne $ExpectedSha256 -and $ExpectedSha256 -ne '') {
            if (-not (Test-Sha256HexValue $ExpectedSha256) -or $Hash.ToLowerInvariant() -ne $ExpectedSha256.ToLowerInvariant()) { return $false }
        }
        if ($null -eq $Provenance -or $Provenance -isnot [PSCustomObject] -or $null -eq $Provenance.files -or $Provenance.files -isnot [PSCustomObject]) { return $false }
        $prop = $Provenance.files.PSObject.Properties[$Name]
        if ($null -eq $prop -or $null -eq $prop.Value -or $prop.Value -isnot [PSCustomObject]) { return $false }
        $entry = $prop.Value
        if ($null -eq $entry.PSObject.Properties['sha256'] -or $null -eq $entry.PSObject.Properties['size'] -or $null -eq $entry.PSObject.Properties['url']) { return $false }
        if (-not (Test-Sha256HexValue $entry.sha256)) { return $false }
        $entryHash = ([string]$entry.sha256).ToLowerInvariant()
        if ($entryHash -ne $Hash.ToLowerInvariant()) { return $false }
        [int64]$parsedSize = 0
        if (-not [int64]::TryParse([string]$entry.size, [ref]$parsedSize)) { return $false }
        if ($parsedSize -le 0 -or $parsedSize -ne $Size) { return $false }
        $entryUrl = $entry.url
        if ($entryUrl -isnot [string]) { return $false }
        $base = if ([string]::IsNullOrWhiteSpace($GeoSourceBaseUrl)) { [string]$Provenance.sourceBaseUrl } else { $GeoSourceBaseUrl }
        if ([string]::IsNullOrWhiteSpace($base)) { return $false }
        return $entryUrl.Equals("$base/$Name", [StringComparison]::Ordinal)
    } catch {
        return $false
    }
}

function Test-SingleGeoPinned([string]$Dir, [string]$Name, $Pins, [bool]$RequireProvenance = $true) {
    if ($null -eq $Pins -or -not (Test-SafeLeafName $Name)) { return $false }
    $pinProp = $Pins.geo.files.PSObject.Properties[$Name]
    if ($null -eq $pinProp) { return $false }
    $pin = $pinProp.Value
    $p = Join-Path $Dir $Name
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $false }
    $item = Get-Item -LiteralPath $p -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
    if ($null -ne $pin.size -and [int64]$item.Length -ne [int64]$pin.size) { return $false }
    $hash = Get-Sha256Hex $p
    if (-not $hash.Equals(([string]$pin.sha256).ToLowerInvariant(), [StringComparison]::Ordinal)) { return $false }
    if (-not (Test-GeoFileFormat -Path $p -FileName $Name)) { return $false }
    if ($RequireProvenance) {
        $prov = Read-GeoProvenance $Dir ([string]$Pins.geo.sourceBaseUrl)
        if (-not (Test-GeoSourceVerified -Name $Name -Hash $hash -Size ([int64]$item.Length) -Provenance $prov -GeoSourceBaseUrl ([string]$Pins.geo.sourceBaseUrl) -ExpectedSha256 ([string]$pin.sha256))) {
            return $false
        }
    }
    return $true
}

function Get-UnverifiedGeoFiles([string]$Dir, $Pins, [bool]$RequireProvenance = $true) {
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($name in $script:CoreUtilsGeoFileNames) {
        try {
            if (-not (Test-SingleGeoPinned -Dir $Dir -Name $name -Pins $Pins -RequireProvenance $RequireProvenance)) {
                $bad.Add($name)
            }
        } catch {
            $bad.Add($name)
        }
    }
    return [string[]]$bad.ToArray()
}

function Get-SanitizedBuildPath {
    $kept = New-Object System.Collections.Generic.List[string]
    foreach ($rawEntry in ($env:PATH -split ';')) {
        if ([string]::IsNullOrWhiteSpace($rawEntry)) { continue }
        $entry = $rawEntry.Trim().Trim('"')
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        $linkPath = Join-Path $entry 'link.exe'
        if (Test-Path -LiteralPath $linkPath -ErrorAction SilentlyContinue) {
            try {
                $company = (Get-Item -LiteralPath $linkPath -Force).VersionInfo.CompanyName
                if ($company -notlike '*Microsoft*') { continue }
            } catch {
                continue
            }
        }
        $kept.Add($entry)
    }
    return ($kept -join ';')
}

function Invoke-FlushFile([string]$Path) {
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read)
    try {
        $fs.Flush($true)
    } finally {
        $fs.Dispose()
    }
}

function Move-FileAtomic([string]$Source, [string]$Destination) {
    $lastError = $null
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            if ([System.IO.File]::Exists($Destination)) {
                [System.IO.File]::Replace($Source, $Destination, [NullString]::Value)
            } else {
                [System.IO.File]::Move($Source, $Destination)
            }
            return
        } catch [System.IO.IOException] {
            $lastError = $_
        } catch [System.UnauthorizedAccessException] {
            $lastError = $_
        }
        Start-Sleep -Milliseconds 200
    }
    throw "Atomic replace failed for '$Destination': $($lastError.Exception.Message)"
}

function Write-BytesAtomicFile([string]$DestinationPath, [byte[]]$Bytes) {
    $dir = Split-Path -Parent $DestinationPath
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $tmp = Join-Path $dir ('.' + (Split-Path -Leaf $DestinationPath) + '.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $fs.Write($Bytes, 0, $Bytes.Length)
            $fs.Flush($true)
        } finally {
            $fs.Dispose()
        }
        Move-FileAtomic -Source $tmp -Destination $DestinationPath
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
}

function Write-TextAtomicFile([string]$DestinationPath, [string]$Text) {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    Write-BytesAtomicFile -DestinationPath $DestinationPath -Bytes ($utf8.GetBytes($Text))
}

function Copy-FileAtomic([string]$SourcePath, [string]$DestinationPath) {
    $dir = Split-Path -Parent $DestinationPath
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $tmp = Join-Path $dir ('.' + (Split-Path -Leaf $DestinationPath) + '.' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $src = New-Object System.IO.FileStream($SourcePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try {
            $dst = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $src.CopyTo($dst)
                $dst.Flush($true)
            } finally {
                $dst.Dispose()
            }
        } finally {
            $src.Dispose()
        }
        Move-FileAtomic -Source $tmp -Destination $DestinationPath
    } finally {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
}
