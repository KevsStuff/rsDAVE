param([switch]$DependenciesOnly, [string]$CMakePath)

$ErrorActionPreference = 'Stop'
$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
$reference = Join-Path $workspace 'dependencies/libdave'
$toolRoot = Join-Path $workspace 'dependencies/tools/vcpkg-2026-12-13'
$installed = Join-Path $workspace 'target/libdave-1.3-installed'
$build = Join-Path $workspace 'target/libdave-1.3-bridge'
$toolRevision = 'd07e37a8b507a250a09696253b41e1a82df0240e'
$referenceRevision = 'b5463c443df74db75a713c775b09a847621e6d62'

function Invoke-Native {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

if (!(Test-Path -LiteralPath (Join-Path $reference '.git'))) {
    Invoke-Native git @('-C', $workspace, 'submodule', 'update', '--init', '--recursive', '--', 'dependencies/libdave')
}
if ((git -C $reference rev-parse HEAD) -ne $referenceRevision) {
    throw 'The libdave reference revision does not match this interoperability harness.'
}
Invoke-Native git @('-C', $reference, 'submodule', 'update', '--init', '--recursive')

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$visualStudio = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$visualStudio) { throw 'Visual Studio C++ Build Tools are required.' }
$cmake = if ($CMakePath) { (Resolve-Path -LiteralPath $CMakePath -ErrorAction Stop).Path }
else { Join-Path $visualStudio 'Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe' }
if (!(Test-Path -LiteralPath $cmake -PathType Leaf)) { $cmake = (Get-Command cmake -ErrorAction Stop).Source }
$visualStudioVersion = [version](& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion)
$generator = if ($visualStudioVersion.Major -ge 18) { 'Visual Studio 18 2026' } else { 'Visual Studio 17 2022' }

if (!(Test-Path -LiteralPath (Join-Path $toolRoot '.git'))) {
    New-Item -ItemType Directory -Path (Split-Path $toolRoot) -Force | Out-Null
    Invoke-Native git @('clone', '--filter=blob:none', '--no-checkout', '--reference-if-able', (Join-Path $reference 'cpp/vcpkg'), 'https://github.com/microsoft/vcpkg.git', $toolRoot)
    Invoke-Native git @('-C', $toolRoot, 'checkout', '--detach', $toolRevision)
}
if ((git -C $toolRoot rev-parse HEAD) -ne $toolRevision) {
    throw 'The separate vcpkg tooling checkout does not match the pinned tooling revision.'
}
# Reuse historical port objects from the full reference submodule. This also
# allows a shallow tooling checkout without changing the reference checkout.
$objects = (git -C (Join-Path $reference 'cpp/vcpkg') rev-parse --path-format=absolute --git-path objects).Trim()
$alternates = Join-Path $toolRoot '.git/objects/info/alternates'
New-Item -ItemType Directory -Path (Split-Path $alternates) -Force | Out-Null
[IO.File]::WriteAllText($alternates, $objects + "`n", [Text.UTF8Encoding]::new($false))

$vcpkg = Join-Path $toolRoot 'vcpkg.exe'
if (!(Test-Path -LiteralPath $vcpkg)) {
    Invoke-Native (Join-Path $toolRoot 'bootstrap-vcpkg.bat') @('-disableMetrics')
}
$expectedHash = '7C4019759E715731E068FE689B91E3C95C0DD2D3E64DA80300C0E90CC3CA565B'
if ((Get-FileHash -LiteralPath $vcpkg -Algorithm SHA256).Hash -ne $expectedHash) {
    throw 'Unexpected vcpkg executable hash; expected the pinned 2026-11-30 tool.'
}
$signature = Get-AuthenticodeSignature -LiteralPath $vcpkg
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw 'The vcpkg executable does not have a valid Microsoft signature.'
}

$env:VCPKG_VISUAL_STUDIO_PATH = $visualStudio
$env:VCPKG_DISABLE_METRICS = '1'
$env:VCPKG_BINARY_SOURCES = 'clear'
Invoke-Native $vcpkg @('install', "--vcpkg-root=$toolRoot", "--x-manifest-root=$reference/cpp/vcpkg-alts/openssl_3", "--x-install-root=$installed", '--triplet=x64-windows-static')
if ($DependenciesOnly) { return }

Invoke-Native $cmake @('-S', $PSScriptRoot, '-B', $build, '-G', $generator, '-A', 'x64', "-DCMAKE_TOOLCHAIN_FILE=$toolRoot/scripts/buildsystems/vcpkg.cmake", '-DVCPKG_MANIFEST_INSTALL=OFF', "-DVCPKG_INSTALLED_DIR=$installed", '-DVCPKG_TARGET_TRIPLET=x64-windows-static', '-DBUILD_SHARED_LIBS=OFF', '-DPERSISTENT_KEYS=OFF', '-DTESTING=ON', '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded')
Invoke-Native $cmake @('--build', $build, '--config', 'Release', '--parallel', '4')
Write-Output "Reference bridge build: $build"
