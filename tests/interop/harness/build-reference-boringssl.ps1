param([ValidateRange(1, 64)][int]$Jobs = 4, [string]$InstalledDir, [string]$CMakePath)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
$reference = Join-Path $root 'dependencies/libdave'
$bundle = Join-Path $root 'dependencies/boringssl'
$work = Join-Path $root 'target/libdave-boringssl-1.3.0'
$installed = if ($InstalledDir) { [IO.Path]::GetFullPath($InstalledDir) } else { Join-Path $root 'target/libdave-1.3-installed/x64-windows-static' }
$sourceArchive = Join-Path $root 'dependencies/tools/vcpkg-2026-12-13/downloads/cisco-mlspp-1cc50a124a3bc4e143a787ec934280dc70c1034d.tar.gz'
$source = Join-Path $work 'mlspp-source'
$mlsBuild = Join-Path $work 'mlspp-build'
$mlsInstall = Join-Path $work 'mlspp-install'
$nativeBuild = Join-Path $work 'native-build'
$commonInstall = Join-Path $work 'common-packages'
$metadata = Get-Content (Join-Path $bundle 'BUILD.json') -Raw | ConvertFrom-Json
$library = Join-Path $bundle $metadata.libraries.mt.path
if ((git -C $reference rev-parse HEAD).Trim() -ne 'b5463c443df74db75a713c775b09a847621e6d62') { throw 'Unexpected libdave reference.' }
if (git -C $reference status --porcelain) { throw 'The reference must be clean.' }
if ((Get-FileHash $library -Algorithm SHA256).Hash.ToLowerInvariant() -ne $metadata.libraries.mt.sha256) { throw 'BoringSSL MT archive hash mismatch.' }
foreach ($header in $metadata.headers_sha256.PSObject.Properties) {
    if ((Get-FileHash (Join-Path $bundle $header.Name) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $header.Value) { throw "BoringSSL header mismatch: $($header.Name)" }
}
$archiveSha512 = '5d37631e2c47daae1133ef074e60cc09ca2d395f9e11c416f829060e374051cf219d2d7fe98dae49d1d045292e07d6a09f4814a5f16e6cc05e67e7cd96f146c4'
if (!(Test-Path $sourceArchive)) { throw 'Run tests/interop/harness/build-reference.ps1 -DependenciesOnly to prepare the pinned MLS++ archive and common packages first.' }
if ((Get-FileHash $sourceArchive -Algorithm SHA512).Hash.ToLowerInvariant() -ne $archiveSha512) { throw 'MLS++ archive hash mismatch.' }
New-Item -ItemType Directory -Path $source -Force | Out-Null
& tar -xzf $sourceArchive -C $source --strip-components=1
if ($LASTEXITCODE -ne 0) { throw 'MLS++ extraction failed.' }
# Apply exactly the two target exclusions in libdave's official MLS++ overlay.
$mlsTargets = Join-Path $source 'lib/CMakeLists.txt'
$text = [IO.File]::ReadAllText($mlsTargets)
$text = $text.Replace("add_subdirectory(mls_ds)`n", '').Replace("add_subdirectory(mls_vectors)`n", '')
[IO.File]::WriteAllText($mlsTargets, $text)
# Test-only compatibility with the original OpenSSL reference's SEC1 behavior.
$sec1Patch = Join-Path $PSScriptRoot 'patches/mlspp-boringssl-sec1.patch'
$groupSource = Join-Path $source 'lib/hpke/src/group.cpp'
$upstreamGroupHash = (Get-FileHash $groupSource -Algorithm SHA256).Hash.ToLowerInvariant()
$sourceRelative = [IO.Path]::GetRelativePath($root, $source).Replace('\', '/')
& git -C $root apply --check "--directory=$sourceRelative" $sec1Patch
if ($LASTEXITCODE -ne 0) { throw 'MLS++ SEC1 compatibility patch does not match the pinned source.' }
& git -C $root apply "--directory=$sourceRelative" $sec1Patch
if ($LASTEXITCODE -ne 0) { throw 'MLS++ SEC1 compatibility patch failed.' }
# Isolate header-only JSON and GoogleTest from the OpenSSL provider's include tree.
foreach ($name in @('nlohmann', 'gtest', 'gmock')) {
    New-Item -ItemType Directory -Path "$commonInstall/include" -Force | Out-Null
    Copy-Item "$installed/include/$name" "$commonInstall/include" -Recurse -Force
}
foreach ($name in @('nlohmann_json', 'GTest')) {
    New-Item -ItemType Directory -Path "$commonInstall/share" -Force | Out-Null
    Copy-Item "$installed/share/$name" "$commonInstall/share" -Recurse -Force
}
foreach ($variant in @('lib', 'debug/lib', 'lib/manual-link', 'debug/lib/manual-link')) {
    New-Item -ItemType Directory -Path "$commonInstall/$variant" -Force | Out-Null
    Get-ChildItem "$installed/$variant" -Filter 'g*.lib' | Where-Object Name -Match '^g(test|mock)' | Copy-Item -Destination "$commonInstall/$variant" -Force
}
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio C++ Build Tools required.' }
$cmake = if ($CMakePath) { (Resolve-Path -LiteralPath $CMakePath -ErrorAction Stop).Path }
else { Join-Path $vs 'Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe' }
$version = [version](& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion)
$generator = if ($version.Major -ge 18) { 'Visual Studio 18 2026' } else { 'Visual Studio 17 2022' }
function Invoke-CMake([string[]]$Arguments) {
    & $cmake @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'BoringSSL reference CMake command failed.' }
}
$common = @('-G', $generator, '-A', 'x64', '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded',
    '-DCMAKE_POLICY_DEFAULT_CMP0091=NEW',
    '-DCMAKE_EXPORT_NO_PACKAGE_REGISTRY=ON', '-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF',
    '-DBUILD_SHARED_LIBS=OFF', '-DREQUIRE_BORINGSSL=ON', "-DOPENSSL_INCLUDE_DIR=$bundle/include",
    "-DOPENSSL_CRYPTO_LIBRARY=$library", "-DLIB_EAY_LIBRARY_RELEASE=$library",
    "-DLIB_EAY_RELEASE=$library", "-DOPENSSL_ROOT_DIR=$bundle", '-DOPENSSL_MSVC_STATIC_RT=ON',
    "-Dnlohmann_json_DIR=$commonInstall/share/nlohmann_json", "-DGTest_DIR=$commonInstall/share/GTest",
    '-DCMAKE_CXX_FLAGS=/DWIN32 /D_WINDOWS /W3 /GR /EHsc')
Invoke-CMake (@('-S', $source, '-B', $mlsBuild, "-DCMAKE_PREFIX_PATH=$commonInstall",
    "-DCMAKE_INSTALL_PREFIX=$mlsInstall", '-DTESTING=OFF', '-DDISABLE_GREASE=ON', '-DMLS_CXX_NAMESPACE=mlspp') + $common)
Invoke-CMake @('--build', $mlsBuild, '--config', 'Release', '--parallel', "$Jobs")
Invoke-CMake @('--install', $mlsBuild, '--config', 'Release')
Invoke-CMake (@('-S', $PSScriptRoot, '-B', $nativeBuild,
    "-DCMAKE_PREFIX_PATH=$mlsInstall;$commonInstall;$installed", "-DMLSPP_DIR=$mlsInstall/share/MLSPP",
    "-DCMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES=$bundle/include",
    '-DTESTING=ON', '-DPERSISTENT_KEYS=OFF') + $common)
Invoke-CMake @('--build', $nativeBuild, '--config', 'Release', '--parallel', "$Jobs",
    '--target', 'rsdave_reference_bridge', 'libdave_test')
$proof = [ordered]@{
    reference = 'b5463c443df74db75a713c775b09a847621e6d62'
    mlspp = '1cc50a124a3bc4e143a787ec934280dc70c1034d'
    mlspp_archive_sha512 = $archiveSha512
    boringssl = $metadata.source
    crypto_library = $library
    crypto_sha256 = $metadata.libraries.mt.sha256
    compiler = 'MSVC; Release /O2 /Ob2 /DNDEBUG, C++17, static CRT'
    crypto_compiler = $metadata.toolchain
    source_patches = 'Official MLS++ overlay target exclusions plus local test-only BoringSSL SEC1 compatibility'
    sec1_compatibility_patch = [ordered]@{
        path = 'tests/interop/harness/patches/mlspp-boringssl-sec1.patch'
        sha256 = (Get-FileHash $sec1Patch -Algorithm SHA256).Hash.ToLowerInvariant()
        upstream_group_sha256 = $upstreamGroupHash
        patched_group_sha256 = (Get-FileHash $groupSource -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    build = $nativeBuild
}
[IO.File]::WriteAllText((Join-Path $work 'BUILD.json'), ($proof | ConvertTo-Json -Depth 8) + "`n")
Write-Output "BoringSSL reference ready: $nativeBuild/Release"
