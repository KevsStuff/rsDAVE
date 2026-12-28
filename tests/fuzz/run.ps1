[CmdletBinding()]
param(
    [ValidateSet('all', 'media', 'mls', 'x509')][string]$Target = 'all',
    [ValidateRange(1, 86400)][int]$Seconds = 180,
    [uint32]$Seed = 20261019,
    [switch]$FreshCorpus
)

$ErrorActionPreference = 'Stop'
$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$runId = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$output = Join-Path $workspace "target/fuzz-campaign/$runId"
New-Item -ItemType Directory -Force $output | Out-Null
$summaryPath = Join-Path $output 'summary.json'
$summary = [ordered]@{
    started_utc = [DateTime]::UtcNow.ToString('o')
    status = 'running'
    engine = 'cargo-fuzz/libFuzzer with AddressSanitizer'
    seconds_per_target = $Seconds
    seed = $Seed
    corpus_mode = $(if ($FreshCorpus) { 'fresh saved per-run corpus' } else { 'retained corpus' })
    source_sha256 = [ordered]@{
        x509 = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'fuzz_targets/x509.rs') -Algorithm SHA256).Hash
        mls = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'fuzz_targets/mls.rs') -Algorithm SHA256).Hash
        media = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'fuzz_targets/media.rs') -Algorithm SHA256).Hash
        lockfile = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'Cargo.lock') -Algorithm SHA256).Hash
    }
    targets = @()
}

function Save-Summary {
    $json = $summary | ConvertTo-Json -Depth 8
    $temporary = $summaryPath + '.tmp'
    [IO.File]::WriteAllText($temporary, $json, [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temporary -Destination $summaryPath -Force
}

function Read-Metric([string]$Log, [string]$Pattern) {
    $matchesFound = [regex]::Matches($Log, $Pattern)
    if ($matchesFound.Count) { return [long]$matchesFound[$matchesFound.Count - 1].Groups[1].Value }
    return $null
}

$previousPath = $env:PATH
$previousCxxFlags = $env:CXXFLAGS
$previousLocation = Get-Location
Save-Summary
try {
    Set-Location -LiteralPath $workspace
    if ($env:OS -eq 'Windows_NT') {
        # Match the unsanitized prebuilt BoringSSL archive's MSVC STL annotation
        # ABI. Rust/libFuzzer ASan remains enabled; native archive is not instrumented.
        $env:CXXFLAGS = "$previousCxxFlags /D_DISABLE_STL_ANNOTATION".Trim()
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
        if (Test-Path -LiteralPath $vswhere) {
            $visualStudio = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
            if ($visualStudio) {
                $versionFile = Join-Path $visualStudio 'VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt'
                $version = (Get-Content -LiteralPath $versionFile -Raw).Trim()
                $runtime = Join-Path $visualStudio "VC/Tools/MSVC/$version/bin/Hostx64/x64"
                if (Test-Path -LiteralPath (Join-Path $runtime 'clang_rt.asan_dynamic-x86_64.dll')) {
                    $env:PATH = $runtime + [IO.Path]::PathSeparator + $env:PATH
                }
            }
        }
    }
    $summary.rustc = (& rustc +nightly --version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Install nightly with: rustup toolchain install nightly --profile minimal' }
    $summary.cargo_fuzz = (& cargo fuzz --version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Install cargo-fuzz with: cargo install cargo-fuzz --locked' }
    $seeds = @{
        media = @{
            vp8 = [byte[]](0,0,0,0,0,0,0,0,0,0,0,0)
            vp9 = [byte[]](1,111,114,105,103,105,110,97,108)
            h264 = [byte[]](2,0,0,0,1,97,224,17,34,51,68)
            h265 = [byte[]](3,0,0,0,1,2,1,17,34,51,68)
            av1 = [byte[]](4,50,3,17,34,51,18,0,66,0,122,0)
            trailer = [byte[]](50,128,128,128,128,128,128,128,128,128,0,12,250,250)
        }
        x509 = @{
            p256 = [IO.File]::ReadAllBytes((Join-Path $workspace 'tests/vectors/x509_root.der'))
            rsa = [IO.File]::ReadAllBytes((Join-Path $workspace 'tests/vectors/x509_rsa_root.der'))
            ed448 = [IO.File]::ReadAllBytes((Join-Path $workspace 'tests/vectors/x509_ed448.der'))
            explicit_p256 = [IO.File]::ReadAllBytes((Join-Path $workspace 'tests/vectors/x509_explicitP256_root.der'))
            secp256k1 = [IO.File]::ReadAllBytes((Join-Path $workspace 'tests/vectors/x509_explicit_secp256k1_root.der'))
            brainpool = [IO.File]::ReadAllBytes((Join-Path $workspace 'tests/vectors/x509_explicit_brainpoolP256r1_root.der'))
        }
        mls = @{
            retry = [byte[]](0,1,2,3,4,5,6,7)
            policy = [byte[]](10,11,6,7,2,8,9)
            reorder = [byte[]](7,6,7,1,0,2)
        }
    }
    $targets = if ($Target -eq 'all') { @('media', 'mls', 'x509') } else { @($Target) }
    foreach ($name in $targets) {
        $corpus = if ($FreshCorpus) { Join-Path $output "corpus/$name" } else { Join-Path $PSScriptRoot "corpus/$name" }
        $artifacts = Join-Path $PSScriptRoot "artifacts/$name"
        New-Item -ItemType Directory -Force $corpus, $artifacts | Out-Null
        foreach ($entry in $seeds[$name].GetEnumerator()) {
            $seedPath = Join-Path $corpus $entry.Key
            if (!(Test-Path -LiteralPath $seedPath)) { [IO.File]::WriteAllBytes($seedPath, $entry.Value) }
        }
        $logPath = Join-Path $output "$name.log"
        $maximumLength = if ($name -eq 'media') { 65536 } else { 4096 }
        $record = [ordered]@{
            target = $name
            status = 'running'
            started_utc = [DateTime]::UtcNow.ToString('o')
            max_length = $maximumLength
            rss_limit_mb = 2048
            timeout_seconds = 15
            log = $logPath
            corpus = $corpus
            artifacts = $artifacts
        }
        $summary.targets += $record
        Save-Summary
        Write-Output "Running $name for $Seconds seconds; progress saved in $logPath"
        & cargo +nightly fuzz run --fuzz-dir tests/fuzz $name $corpus -- "-max_total_time=$Seconds" "-max_len=$maximumLength" '-timeout=15' '-rss_limit_mb=2048' '-print_final_stats=1' "-seed=$Seed" *> $logPath
        $record.exit_code = $LASTEXITCODE
        $record.status = if ($LASTEXITCODE -eq 0) { 'passed' } else { 'failed' }
        $record.finished_utc = [DateTime]::UtcNow.ToString('o')
        $log = Get-Content -LiteralPath $logPath -Raw
        $record.executions = Read-Metric $log 'stat::number_of_executed_units:\s+(\d+)'
        $record.coverage_edges = Read-Metric $log '#\d+\s+DONE\s+cov:\s+(\d+)'
        $record.features = Read-Metric $log '#\d+\s+DONE\s+cov:\s+\d+\s+ft:\s+(\d+)'
        $record.peak_rss_mb = Read-Metric $log 'stat::peak_rss_mb:\s+(\d+)'
        $record.corpus_files = @(Get-ChildItem -LiteralPath $corpus -File).Count
        $record.failure_inputs = @(Get-ChildItem -LiteralPath $artifacts -File | ForEach-Object {
            [ordered]@{ path = $_.FullName; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
        })
        Save-Summary
        Write-Output "$name $($record.status): $($record.executions) executions"
    }
    $summary.status = if (@($summary.targets | Where-Object { $_.status -ne 'passed' }).Count) { 'failed' } else { 'passed' }
}
catch {
    $summary.status = 'error'
    $summary.error = $_.Exception.Message
    Write-Warning $_.Exception.Message
}
finally {
    $summary.finished_utc = [DateTime]::UtcNow.ToString('o')
    Save-Summary
    $env:PATH = $previousPath
    $env:CXXFLAGS = $previousCxxFlags
    Set-Location -LiteralPath $previousLocation
    Write-Output "Saved summary: $summaryPath"
}
if ($summary.status -ne 'passed') { exit 1 }
