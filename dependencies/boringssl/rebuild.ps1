param(
    [string]$SourceArchive = (Join-Path $PSScriptRoot '../tools/boringssl.tar.gz'),
    [Parameter(Mandatory = $true)][string]$ClangDirectory,
    [Parameter(Mandatory = $true)][string]$Nasm,
    [Parameter(Mandatory = $true)][string]$Objcopy,
    [ValidateSet('both', 'md', 'mt')][string]$Crt = 'both',
    [ValidateRange(1, 64)][int]$Jobs = 8
)
$ErrorActionPreference = 'Stop'
$bundle = $PSScriptRoot
$metadataPath = Join-Path $bundle 'BUILD.json'
$metadata = Get-Content -LiteralPath $metadataPath -Raw | ConvertFrom-Json
. (Join-Path $bundle 'tools/rebuild-support.ps1')
Assert-RebuildEnvironment
if ((Get-FileHash -LiteralPath $Objcopy -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metadata.toolchain.objcopy_sha256) {
    throw 'LLVM objcopy binary pin mismatch.'
}
$buildRoot = Join-Path $bundle "target/rebuild/$($metadata.source.revision)/run-$([guid]::NewGuid().ToString('N'))"
if ((Get-FileHash -LiteralPath $SourceArchive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metadata.source.archive_sha256) {
    throw 'BoringSSL source archive does not match the pinned SHA-256.'
}
$clang = Join-Path $ClangDirectory 'bin/clang-cl.exe'
if ((Get-FileHash -LiteralPath $clang -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metadata.toolchain.clang_cl_sha256) {
    throw 'Compiler binary does not match the pinned Chromium package.'
}
$compiler = & $clang --version
if ($LASTEXITCODE -ne 0 -or ($compiler -join "`n") -notmatch [regex]::Escape($metadata.toolchain.llvm_revision)) {
    throw 'Use the pinned Chromium LLVM compiler recorded in BUILD.json.'
}
$nasmVersion = & $Nasm -v
$nasmPin = [regex]::Escape($metadata.toolchain.nasm)
if ($LASTEXITCODE -ne 0 -or $nasmVersion -notmatch "^NASM version ${nasmPin}(?:\s|$)") {
    throw "NASM $($metadata.toolchain.nasm) is required."
}
if ((Get-FileHash -LiteralPath $Nasm -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metadata.toolchain.nasm_sha256) { throw 'NASM binary pin mismatch.' }
$cmake = (Get-Command cmake -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$ninjaExe = (Get-Command ninja -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$libExe = (Get-Command lib -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$rcExe = (Get-Command rc -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$cmakeVersion = & $cmake --version
if ($LASTEXITCODE -ne 0) { throw 'Unable to read CMake version.' }
$ninjaVersion = & $ninjaExe --version
if ($LASTEXITCODE -ne 0) { throw 'Unable to read Ninja version.' }
Assert-RebuildToolchain $metadata.toolchain ($cmakeVersion | Select-Object -First 1) ($ninjaVersion | Select-Object -First 1) $libExe $rcExe $env:VCToolsVersion $env:WindowsSDKVersion
$sdkRelease = (Get-Item -LiteralPath $rcExe).VersionInfo.ProductVersion
if ($sdkRelease -cne $metadata.toolchain.windows_sdk_release) {
    throw "Windows SDK release mismatch: expected $($metadata.toolchain.windows_sdk_release), got $sdkRelease."
}
if ((Get-FileHash -LiteralPath (Join-Path $bundle 'LICENSE') -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metadata.license_sha256) { throw 'Upstream license pin mismatch.' }
if ((Get-FileHash -LiteralPath (Join-Path $bundle 'src/ffi.rs') -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metadata.bindings.sha256 -or
    (Get-FileHash -LiteralPath (Join-Path $bundle 'tools/wrapper.h') -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metadata.bindings.wrapper_sha256 -or
    (Get-FileHash -LiteralPath (Join-Path $bundle 'examples/generate_bindings.rs') -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metadata.bindings.generator_source_sha256) {
    throw 'Generated bindings or wrapper do not match BUILD.json.'
}
New-Item -ItemType Directory -Path $buildRoot -Force | Out-Null
$source = Join-Path $buildRoot "boringssl-$($metadata.source.revision)"
New-Item -ItemType Directory -Path $source -Force | Out-Null
& tar -xzf $SourceArchive -C $source --strip-components=1
if ($LASTEXITCODE -ne 0) { throw 'Source extraction failed.' }
foreach ($header in $metadata.headers_sha256.PSObject.Properties) {
    $relative = $header.Name.Substring('include/'.Length)
    $extracted = Join-Path (Join-Path $source 'include') $relative
    if ((Get-FileHash -LiteralPath $extracted -Algorithm SHA256).Hash.ToLowerInvariant() -ne $header.Value) { throw "Header pin mismatch: $relative" }
    if ((Get-FileHash -LiteralPath (Join-Path $bundle $header.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $header.Value) { throw "Bundled header mismatch: $relative" }
}
$variants = if ($Crt -eq 'both') { @('md', 'mt') } else { @($Crt) }
Invoke-RebuildTransaction -Bundle $bundle -BuildRoot $buildRoot -Variants $variants -Metadata $metadata -BuildVariant {
    param($variant)
    $runtime = if ($variant -eq 'mt') { 'MultiThreaded' } else { 'MultiThreadedDLL' }
    $build = Join-Path $buildRoot $variant
    $maps = @($source, $build) | ForEach-Object {
        $path = $_.Replace('\', '/')
        '"/clang:-ffile-prefix-map=' + $path + '=."'
    }
    $flags = $maps -join ' '
    & $cmake -S $source -B $build -G Ninja '-DCMAKE_BUILD_TYPE=Release' "-DCMAKE_C_FLAGS=$flags" "-DCMAKE_CXX_FLAGS=$flags"  "-DCMAKE_C_COMPILER=$clang" "-DCMAKE_CXX_COMPILER=$clang" "-DCMAKE_ASM_NASM_COMPILER=$Nasm" "-DCMAKE_MAKE_PROGRAM=$ninjaExe" "-DCMAKE_AR=$($libExe.Replace([char]92,[char]47))" "-DCMAKE_RC_COMPILER=$($rcExe.Replace([char]92,[char]47))" "-DCMAKE_MSVC_RUNTIME_LIBRARY=$runtime" '-DCMAKE_CXX_STANDARD=17' '-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF' '-DOPENSSL_SMALL=OFF' '-DOPENSSL_NO_ASM=OFF' '-DBUILD_TESTING=OFF' | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "CMake configuration failed ($variant)." }
    & $cmake --build $build --target crypto -j $Jobs | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "BoringSSL build failed ($variant)." }
    $ninja = [IO.File]::ReadAllText((Join-Path $build 'build.ninja'))
    if ($ninja -match '(?:-D|/D)OPENSSL_(SMALL|NO_ASM)\b' -or $ninja -notmatch 'p256-x86_64-asm-win' -or $ninja -notmatch '/O2 /Ob2 /DNDEBUG') { throw 'Expected Release/O2 assembly-enabled non-SMALL build.' }
    $runtimeFlag = if ($variant -eq 'mt') { 'MT' } else { 'MD' }
    if ($ninja -notmatch "(?m)^  FLAGS = .*[-/]$runtimeFlag(?: |$)" -or $ninja -notmatch '-std:c\+\+17') { throw "Expected C++17/$runtimeFlag compile flags." }
    # NASM embeds absolute source and object paths in CodeView and COFF .file records.
    $archive = Join-Path $build 'crypto.lib'
    $clean = Join-Path $build 'crypto-release.lib'
    & $Objcopy --strip-debug --strip-symbol=.file $archive $clean | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Archive cleanup failed ($variant)." }
    $bytes = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($clean))
    if ($bytes -match '[a-z]:[\\/](?:[a-z0-9_. -]+[\\/]){2}' -or $bytes.Contains('.debug$S')) {
        throw "Unexpected build paths or CodeView records ($variant)."
    }
    $clean
}
Write-Output 'Rebuilt pinned BoringSSL. Run provider and native parity validation before distributing changed artifacts.'
