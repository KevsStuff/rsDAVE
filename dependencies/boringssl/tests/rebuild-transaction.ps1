$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../tools/rebuild-support.ps1')

$base = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../target/rebuild-transaction-tests'))
$root = Join-Path $base ([guid]::NewGuid().ToString('N'))
$bundle = Join-Path $root 'bundle'
$build = Join-Path $root 'build'
$script:failDestination = ''
$script:failRollbackDestination = ''
$script:failed = $false

function Set-RebuildFile {
    param([string]$Source, [string]$Destination, [bool]$Exists)
    if ($Destination -eq $script:failDestination -and !$script:failed) {
        $script:failed = $true
        $locked = [IO.File]::Open($Destination, 'Open', 'Read', 'None')
        try { [IO.File]::Replace($Source, $Destination, [System.Management.Automation.Language.NullString]::Value) } finally { $locked.Dispose() }
        throw 'locked destination unexpectedly replaced'
    }
    if ($Destination -eq $script:failRollbackDestination -and $script:failed) { throw 'injected rollback failure' }
    if ($Exists) { [IO.File]::Replace($Source, $Destination, [System.Management.Automation.Language.NullString]::Value) }
    else { [IO.File]::Move($Source, $Destination) }
}

function Assert-Throws([scriptblock]$Action, [string]$Message) {
    $threw = $false
    try { & $Action } catch { $threw = $true; $script:lastFailure = $_.Exception.Message }
    if (!$threw) { throw "Expected failure: $Message" }
}

function Reset-Fixture {
    foreach ($variant in @('md', 'mt')) {
        $dir = Join-Path $bundle "lib/x86_64-pc-windows-msvc/$variant"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'crypto.lib'), "old-$variant")
    }
    New-Item -ItemType Directory -Path $build -Force | Out-Null
    $md = Join-Path $bundle 'lib/x86_64-pc-windows-msvc/md/crypto.lib'
    $mt = Join-Path $bundle 'lib/x86_64-pc-windows-msvc/mt/crypto.lib'
    $receipt = [ordered]@{
        source = [ordered]@{ revision = 'fixture' }
        libraries = [ordered]@{
            md = [ordered]@{ sha256 = (Get-FileHash $md -Algorithm SHA256).Hash.ToLowerInvariant(); bytes = 6 }
            mt = [ordered]@{ sha256 = (Get-FileHash $mt -Algorithm SHA256).Hash.ToLowerInvariant(); bytes = 6 }
        }
    }
    [IO.File]::WriteAllText((Join-Path $bundle 'BUILD.json'), ($receipt | ConvertTo-Json -Depth 8))
    $script:failDestination = ''
    $script:failRollbackDestination = ''
    $script:failed = $false
}

function Assert-Unchanged([byte[]]$Receipt) {
    foreach ($variant in @('md', 'mt')) {
        $path = Join-Path $bundle "lib/x86_64-pc-windows-msvc/$variant/crypto.lib"
        if ([IO.File]::ReadAllText($path) -cne "old-$variant") { throw "$variant archive changed" }
    }
    if ([Convert]::ToBase64String($Receipt) -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $bundle 'BUILD.json')))) { throw 'Receipt changed' }
}

$buildVariant = {
    param($variant)
    $path = Join-Path $build "$variant.lib"
    [IO.File]::WriteAllText($path, "new-$variant")
    if ($variant -eq 'mt' -and $script:failBuild) { throw 'injected second build failure' }
    $path
}

try {
    foreach ($name in @('CFLAGS', 'CXXFLAGS', 'ASM_NASMFLAGS', 'CL', '_CL_', 'CCC_OVERRIDE_OPTIONS', 'CMAKE_TOOLCHAIN_FILE')) {
        $saved = [Environment]::GetEnvironmentVariable($name)
        try {
            [Environment]::SetEnvironmentVariable($name, '-flto')
            Assert-Throws { Assert-RebuildEnvironment } "inherited $name"
            if ($script:lastFailure -notmatch "Unset $name") { throw "Wrong environment failure: $script:lastFailure" }
        } finally { [Environment]::SetEnvironmentVariable($name, $saved) }
    }
    $expected = [pscustomobject]@{ cmake = '4.3.1-msvc1'; ninja = '1.13.2'; msvc = '14.51.36231'; windows_sdk = '10.0.28000.0' }
    $lib = 'C:\VS\VC\Tools\MSVC\14.51.36231\bin\Hostx64\x64\lib.exe'
    $rc = 'C:\SDK\bin\10.0.28000.0\x64\rc.exe'
    Assert-RebuildToolchain $expected 'cmake version 4.3.1-msvc1' '1.13.2' $lib $rc '14.51.36231' '10.0.28000.0\'
    Assert-Throws { Assert-RebuildToolchain $expected 'cmake version 4.2.0' '1.13.2' $lib $rc '14.51.36231' '10.0.28000.0' } 'CMake pin'
    Assert-Throws { Assert-RebuildToolchain $expected 'cmake version 4.3.1-msvc1' '1.12.0' $lib $rc '14.51.36231' '10.0.28000.0' } 'Ninja pin'
    Assert-Throws { Assert-RebuildToolchain $expected 'cmake version 4.3.1-msvc1' '1.13.2' ($lib -replace '36231', '99999') $rc '14.51.36231' '10.0.28000.0' } 'MSVC path pin'
    Assert-Throws { Assert-RebuildToolchain $expected 'cmake version 4.3.1-msvc1' '1.13.2' $lib ($rc -replace '28000', '99999') '14.51.36231' '10.0.28000.0' } 'SDK path pin'
    Assert-Throws { Assert-RebuildToolchain $expected 'cmake version 4.3.1-msvc1' '1.13.2' $lib $rc '14.50.0' '10.0.28000.0' } 'MSVC environment pin'
    Assert-Throws { Assert-RebuildToolchain $expected 'cmake version 4.3.1-msvc1' '1.13.2' $lib $rc '14.51.36231' '10.0.1.0' } 'SDK environment pin'

    Reset-Fixture
    $oldReceipt = [IO.File]::ReadAllBytes((Join-Path $bundle 'BUILD.json'))
    $script:failBuild = $true
    Assert-Throws { Invoke-RebuildTransaction $bundle $build @('md', 'mt') (Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json) $buildVariant } 'second build'
    if ($script:lastFailure -ne 'injected second build failure') { throw "Wrong build failure: $script:lastFailure" }
    Assert-Unchanged $oldReceipt

    $script:failBuild = $false
    $script:failDestination = Join-Path $bundle 'BUILD.json'
    Assert-Throws { Invoke-RebuildTransaction $bundle $build @('md', 'mt') (Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json) $buildVariant } 'receipt installation'
    if (!$script:failed) { throw "Install failure was not injected: $script:lastFailure" }
    Assert-Unchanged $oldReceipt

    $script:failed = $false
    $script:failRollbackDestination = Join-Path $bundle 'lib/x86_64-pc-windows-msvc/md/crypto.lib'
    Assert-Throws { Invoke-RebuildTransaction $bundle $build @('md', 'mt') (Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json) $buildVariant } 'rollback failure'
    $stages = @(Get-ChildItem -LiteralPath $build -Directory -Filter 'install-*')
    if ($stages.Count -ne 1) { throw 'Expected retained rollback staging directory' }
    $recovery = Get-Content (Join-Path $stages[0].FullName 'recovery.json') -Raw | ConvertFrom-Json
    if ($recovery.Count -ne 3 -or $recovery[0].Destination -ne $script:failRollbackDestination -or
        [IO.File]::ReadAllText($recovery[0].Backup) -cne 'old-md') { throw 'Missing rollback recovery mapping or backup' }
    if ($script:lastFailure -notmatch 'Rollback failed' -or
        (Get-FileHash $recovery[0].Backup -Algorithm SHA256).Hash.ToLowerInvariant() -cne $recovery[0].OriginalSha256 -or
        (Test-Path -LiteralPath $recovery[1].Backup) -or
        (Get-FileHash $recovery[1].Destination -Algorithm SHA256).Hash.ToLowerInvariant() -cne $recovery[1].OriginalSha256) {
        throw 'Recovery hashes do not cover retained and consumed backups'
    }
    $pending = Join-Path $bundle 'target/rebuild/pending.json'
    if (!(Test-Path -LiteralPath $pending) -or
        (Get-Content $pending -Raw | ConvertFrom-Json).recovery_manifest -ne (Join-Path $stages[0].FullName 'recovery.json')) { throw 'Missing recovery marker' }
    Remove-Item -LiteralPath $pending -Force

    Reset-Fixture
    $script:failDestination = ''
    Invoke-RebuildTransaction $bundle $build @('md', 'mt') (Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json) $buildVariant
    $receipt = Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json
    foreach ($variant in @('md', 'mt')) {
        $path = Join-Path $bundle "lib/x86_64-pc-windows-msvc/$variant/crypto.lib"
        if ([IO.File]::ReadAllText($path) -cne "new-$variant" -or (Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $receipt.libraries.$variant.sha256) { throw "Bad installed $variant" }
    }

    Reset-Fixture
    $stale = Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json
    Invoke-RebuildTransaction $bundle $build @('md') $stale $buildVariant
    if ([IO.File]::ReadAllText((Join-Path $bundle 'lib/x86_64-pc-windows-msvc/mt/crypto.lib')) -cne 'old-mt') { throw 'Single-CRT rebuild changed other archive' }
    Invoke-RebuildTransaction $bundle $build @('mt') $stale $buildVariant
    $receipt = Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json
    foreach ($variant in @('md', 'mt')) {
        $path = Join-Path $bundle "lib/x86_64-pc-windows-msvc/$variant/crypto.lib"
        if ((Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $receipt.libraries.$variant.sha256) { throw "Stale receipt after $variant" }
    }

    Reset-Fixture
    $mt = Join-Path $bundle 'lib/x86_64-pc-windows-msvc/mt/crypto.lib'
    [IO.File]::WriteAllText($mt, 'corrupt-mt')
    $oldReceipt = [IO.File]::ReadAllBytes((Join-Path $bundle 'BUILD.json'))
    Assert-Throws { Invoke-RebuildTransaction $bundle $build @('md') (Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json) $buildVariant } 'invalid unselected CRT'
    if ([IO.File]::ReadAllText($mt) -cne 'corrupt-mt' -or
        [IO.File]::ReadAllText((Join-Path $bundle 'lib/x86_64-pc-windows-msvc/md/crypto.lib')) -cne 'old-md' -or
        [Convert]::ToBase64String($oldReceipt) -cne [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $bundle 'BUILD.json')))) { throw 'Invalid unselected CRT changed bundle' }

    Reset-Fixture
    $lockDir = Join-Path $bundle 'target/rebuild'
    New-Item -ItemType Directory -Path $lockDir -Force | Out-Null
    $pending = Join-Path $lockDir 'pending.json'
    [IO.File]::WriteAllText($pending, '{"recovery_manifest":"interrupted"}')
    $oldReceipt = [IO.File]::ReadAllBytes((Join-Path $bundle 'BUILD.json'))
    $script:buildCalls = 0
    Assert-Throws { Invoke-RebuildTransaction $bundle $build @('md') (Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json) { param($variant) $script:buildCalls++; & $buildVariant $variant } } 'pending recovery'
    if ($script:buildCalls -ne 0 -or !(Test-Path -LiteralPath $pending)) { throw 'Pending recovery was not preserved' }
    Assert-Unchanged $oldReceipt
    Remove-Item -LiteralPath $pending -Force

    $lock = [IO.File]::Open((Join-Path $lockDir 'install.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        $oldReceipt = [IO.File]::ReadAllBytes((Join-Path $bundle 'BUILD.json'))
        Assert-Throws { Invoke-RebuildTransaction $bundle $build @('md') (Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json) $buildVariant } 'concurrent installer'
        Assert-Unchanged $oldReceipt
    } finally { $lock.Dispose() }
    Write-Output 'Rebuild transaction and toolchain checks passed.'
} finally {
    if (Test-Path -LiteralPath $root) {
        $resolved = (Resolve-Path -LiteralPath $root).ProviderPath
        if (!$resolved.StartsWith($base + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw "Unsafe fixture path: $resolved" }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
