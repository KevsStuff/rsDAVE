function Assert-RebuildEnvironment {
    foreach ($name in @('CFLAGS', 'CXXFLAGS', 'ASM_NASMFLAGS', 'CL', '_CL_', 'CCC_OVERRIDE_OPTIONS', 'CMAKE_TOOLCHAIN_FILE')) {
        if (![string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name))) {
            throw "Unset $name before rebuilding to preserve the pinned compile settings."
        }
    }
}

function Assert-RebuildToolchain {
    param($Expected, [string]$CmakeVersion, [string]$NinjaVersion,
          [string]$LibPath, [string]$RcPath, [string]$VcVersion, [string]$SdkVersion)
    if ($CmakeVersion -cne "cmake version $($Expected.cmake)") { throw "CMake version mismatch: expected $($Expected.cmake), got $CmakeVersion" }
    if ($NinjaVersion -cne $Expected.ninja) { throw "Ninja version mismatch: expected $($Expected.ninja), got $NinjaVersion" }
    if ($VcVersion.TrimEnd('\', '/') -cne $Expected.msvc -or
        $LibPath -notmatch '(?i)[\\/]VC[\\/]Tools[\\/]MSVC[\\/]([^\\/]+)[\\/]bin[\\/]' -or $Matches[1] -cne $Expected.msvc) {
        throw "MSVC version mismatch: expected $($Expected.msvc), VCToolsVersion=$VcVersion, lib=$LibPath"
    }
    if ($SdkVersion.TrimEnd('\', '/') -cne $Expected.windows_sdk -or
        $RcPath -notmatch '(?i)[\\/]bin[\\/]([^\\/]+)[\\/](?:x64|x86|arm64)[\\/]rc\.exe$' -or $Matches[1] -cne $Expected.windows_sdk) {
        throw "Windows SDK version mismatch: expected $($Expected.windows_sdk), WindowsSDKVersion=$SdkVersion, rc=$RcPath"
    }
}

function Set-RebuildFile {
    param([string]$Source, [string]$Destination, [bool]$Exists)
    if ($Exists) { [IO.File]::Replace($Source, $Destination, [System.Management.Automation.Language.NullString]::Value) }
    else { [IO.File]::Move($Source, $Destination) }
}

# Build every variant before touching the bundle. Keep original files until all
# replacements succeed; an interrupted process may require manual recovery.
function Invoke-RebuildTransaction {
    param([string]$Bundle, [string]$BuildRoot, [string[]]$Variants, $Metadata,
          [scriptblock]$BuildVariant)
    $lockDir = Join-Path $Bundle 'target/rebuild'
    $pendingPath = Join-Path $lockDir 'pending.json'
    if (Test-Path -LiteralPath $pendingPath) { throw "An interrupted rebuild requires recovery: $pendingPath" }
    $built = [ordered]@{}
    foreach ($variant in $Variants) {
        $path = & $BuildVariant $variant
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing built library ($variant): $path" }
        $built[$variant] = $path
    }

    New-Item -ItemType Directory -Path $lockDir -Force | Out-Null
    $lockPath = Join-Path $lockDir 'install.lock'
    try {
        $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    } catch { throw "Unable to acquire rebuild install lock $lockPath`: $($_.Exception.Message)" }
    $staging = Join-Path $BuildRoot ("install-" + [guid]::NewGuid().ToString('N'))
    $applied = [System.Collections.Generic.List[object]]::new()
    $cleanUp = $false
    $ownsMarker = $false
    try {
        if (Test-Path -LiteralPath $pendingPath) { throw "An interrupted rebuild requires recovery: $pendingPath" }
        $metadataPath = Join-Path $Bundle 'BUILD.json'
        $current = Get-Content -LiteralPath $metadataPath -Raw | ConvertFrom-Json
        $properties = @($Metadata.PSObject.Properties.Name | Where-Object { $_ -ne 'libraries' } | Sort-Object)
        $currentProperties = @($current.PSObject.Properties.Name | Where-Object { $_ -ne 'libraries' } | Sort-Object)
        if (($properties -join "`n") -cne ($currentProperties -join "`n")) { throw 'Build metadata changed during rebuild.' }
        foreach ($property in $properties) {
            if (($current.$property | ConvertTo-Json -Depth 8 -Compress) -cne ($Metadata.$property | ConvertTo-Json -Depth 8 -Compress)) {
                throw "Build metadata changed during rebuild: $property"
            }
        }
        $Metadata = $current
        foreach ($variant in @('md', 'mt')) {
            if ($variant -notin $Variants) {
                $unchanged = Join-Path $Bundle "lib/x86_64-pc-windows-msvc/$variant/crypto.lib"
                if (!(Test-Path -LiteralPath $unchanged -PathType Leaf) -or
                    (Get-FileHash -LiteralPath $unchanged -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Metadata.libraries.$variant.sha256 -or
                    (Get-Item -LiteralPath $unchanged).Length -ne $Metadata.libraries.$variant.bytes) {
                    throw "Unchanged $variant library does not match BUILD.json; recover it or rebuild both variants."
                }
            }
        }
        New-Item -ItemType Directory -Path $staging -ErrorAction Stop | Out-Null
        $entries = [System.Collections.Generic.List[object]]::new()
        $i = 0
        foreach ($variant in $Variants) {
            $library = Join-Path $Bundle "lib/x86_64-pc-windows-msvc/$variant/crypto.lib"
            $candidate = Join-Path $staging "$i.new"
            $backup = Join-Path $staging "$i.old"
            Copy-Item -LiteralPath $built[$variant] -Destination $candidate -Force
            $existed = Test-Path -LiteralPath $library -PathType Leaf
            $originalHash = $null
            if ($existed) {
                Copy-Item -LiteralPath $library -Destination $backup -Force
                $originalHash = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            $Metadata.libraries.$variant.sha256 = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
            $Metadata.libraries.$variant.bytes = (Get-Item -LiteralPath $candidate).Length
            $entries.Add([pscustomobject]@{ Destination = $library; Candidate = $candidate; Backup = $backup; Existed = $existed; OriginalSha256 = $originalHash })
            $i++
        }
        $candidate = Join-Path $staging "$i.new"
        $backup = Join-Path $staging "$i.old"
        [IO.File]::WriteAllText($candidate, ($Metadata | ConvertTo-Json -Depth 8) + "`n")
        Copy-Item -LiteralPath $metadataPath -Destination $backup -Force
        $entries.Add([pscustomobject]@{ Destination = $metadataPath; Candidate = $candidate; Backup = $backup; Existed = $true; OriginalSha256 = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash.ToLowerInvariant() })
        $recoveryPath = Join-Path $staging 'recovery.json'
        [IO.File]::WriteAllText($recoveryPath, ($entries | ConvertTo-Json -Depth 8) + "`n")
        $ownsMarker = $true
        [IO.File]::WriteAllText($pendingPath, ([pscustomobject]@{ recovery_manifest = $recoveryPath } | ConvertTo-Json -Compress) + "`n")
        foreach ($entry in $entries) {
            New-Item -ItemType Directory -Path (Split-Path $entry.Destination -Parent) -Force | Out-Null
            Set-RebuildFile $entry.Candidate $entry.Destination $entry.Existed
            $applied.Add($entry)
        }
        Remove-Item -LiteralPath $pendingPath -Force -ErrorAction Stop
        $ownsMarker = $false
        $cleanUp = $true
    } catch {
        $failure = $_
        $rollbackFailures = [System.Collections.Generic.List[string]]::new()
        for ($i = $applied.Count - 1; $i -ge 0; $i--) {
            $entry = $applied[$i]
            try {
                if ($entry.Existed) { Set-RebuildFile $entry.Backup $entry.Destination $true }
                elseif (Test-Path -LiteralPath $entry.Destination) { Remove-Item -LiteralPath $entry.Destination -Force }
            } catch { $rollbackFailures.Add("$($entry.Destination): $($_.Exception.Message)") }
        }
        if (!$rollbackFailures.Count -and $ownsMarker) {
            try {
                if (Test-Path -LiteralPath $pendingPath) { Remove-Item -LiteralPath $pendingPath -Force -ErrorAction Stop }
                $ownsMarker = $false
            } catch { $rollbackFailures.Add("$pendingPath`: $($_.Exception.Message)") }
        }
        if ($rollbackFailures.Count) {
            throw "Install failed: $($failure.Exception.Message). Rollback failed: $($rollbackFailures -join '; '). Backups retained at $staging"
        }
        $cleanUp = $true
        throw $failure
    } finally {
        if ($cleanUp) {
            Get-ChildItem -LiteralPath $staging -File -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $staging -Force -ErrorAction SilentlyContinue
        }
        $lock.Dispose()
    }
}
