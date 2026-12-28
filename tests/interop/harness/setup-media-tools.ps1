$ErrorActionPreference = 'Stop'
$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
$toolRoot = Join-Path $workspace 'dependencies/tools/media-2026-12'
New-Item -ItemType Directory -Path $toolRoot -Force | Out-Null

function Invoke-Native {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

function Get-PinnedArchive {
    param([string]$Url, [string]$Path, [string]$Sha256)
    if (!(Test-Path -LiteralPath $Path)) { Invoke-WebRequest -Uri $Url -OutFile $Path }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Sha256) {
        throw "Archive hash mismatch: $Path"
    }
}

function Get-PinnedCheckout {
    param([string]$Url, [string]$Path, [string]$Revision, [string]$Subdirectory)
    if (!(Test-Path -LiteralPath (Join-Path $Path '.git'))) {
        Invoke-Native git @('init', $Path)
        Invoke-Native git @('-C', $Path, 'remote', 'add', 'origin', $Url)
    }
    $head = git -C $Path rev-parse --verify --quiet HEAD
    if (!$head) {
        $fetch = @('-C', $Path, 'fetch', '--depth', '1')
        if ($Subdirectory) {
            Invoke-Native git @('-C', $Path, 'sparse-checkout', 'set', $Subdirectory)
            $fetch += '--filter=tree:0'
        }
        Invoke-Native git ($fetch + @('origin', $Revision))
        Invoke-Native git @('-C', $Path, 'checkout', '--detach', 'FETCH_HEAD')
    }
    if ((git -C $Path rev-parse HEAD) -ne $Revision -or (git -C $Path status --porcelain --untracked-files=no)) {
        throw "Checkout does not match the clean pinned revision: $Path ($Revision)"
    }
}

$ffmpegArchiveName = 'ffmpeg-9.1-full_build.7z'
$ffmpegArchive = Join-Path $toolRoot $ffmpegArchiveName
Get-PinnedArchive "https://www.gyan.dev/ffmpeg/builds/packages/$ffmpegArchiveName" $ffmpegArchive '1A86F2C8B51B4990AE9A0B0F8BD4F345F5C79389D293AC3FDA128A58EC507B16'
$ffmpegRoot = Join-Path $toolRoot 'ffmpeg-9.1-full_build'
$bin = Join-Path $ffmpegRoot 'bin'
$executables = @('ffmpeg.exe', 'ffprobe.exe')
if ($executables | Where-Object { !(Test-Path -LiteralPath (Join-Path $bin $_) -PathType Leaf) }) {
    # Extract only the two required files from the verified archive.
    $entries = $executables | ForEach-Object { "ffmpeg-9.1-full_build/bin/$_" }
    Invoke-Native tar.exe (@('-xf', $ffmpegArchive, '-C', $toolRoot) + $entries)
}
foreach ($name in $executables) {
    if (!(Test-Path -LiteralPath (Join-Path $bin $name) -PathType Leaf)) {
        throw "Missing FFmpeg executable: $name"
    }
}

$webrtcRoot = Join-Path $toolRoot 'webrtc-2026-12-13'
$webrtcRevision = '67c03390d234d0b6cdff0fdb88ce0d5cc8b31425'
Get-PinnedCheckout 'https://webrtc.googlesource.com/src' $webrtcRoot $webrtcRevision
$chromiumRoot = Join-Path $toolRoot 'chromium-third-party-2026-12-13'
$abseilRoot = Join-Path $chromiumRoot 'abseil-cpp'
Get-PinnedCheckout 'https://chromium.googlesource.com/chromium/src/third_party' $chromiumRoot '0b013747b8328dca3a0dbdf2d5c6a5fe2f684bee' 'abseil-cpp'
Write-Output "FFmpeg: $ffmpegRoot/bin/ffmpeg.exe"
Write-Output "WebRTC: $webrtcRoot ($webrtcRevision)"
Write-Output "Abseil: $abseilRoot"
