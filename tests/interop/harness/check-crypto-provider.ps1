$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
$work = Join-Path $root 'target/provider-conformance'
New-Item -ItemType Directory -Path $work -Force | Out-Null

function Get-PinnedFile([string]$Url, [string]$Destination, [string]$Sha256) {
    if (-not (Test-Path -LiteralPath $Destination)) { Invoke-WebRequest $Url -OutFile $Destination }
    if ((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Sha256) {
        throw "Pinned input hash mismatch: $Destination"
    }
}

# crates.io omits this package's test_data directory. Extract an exact verified
# source copy into target and add its matching upstream fixture, without editing
# registry sources or the production dependency graph.
$archive = Join-Path $work 'mls-rs-core-0.27.0.crate'
Get-PinnedFile 'https://static.crates.io/crates/mls-rs-core/mls-rs-core-0.27.0.crate' $archive 'e282079e5bd2fe95a009ac8af6a8e510924d876234ee494cd97f15f52de53cb0'
$source = Join-Path $work 'mls-rs-core'
New-Item -ItemType Directory -Path $source -Force | Out-Null
& tar -xzf $archive -C $source --strip-components=1
if ($LASTEXITCODE -ne 0) { throw 'Conformance source extraction failed.' }
$fixtures = Join-Path $source 'test_data'
New-Item -ItemType Directory -Path $fixtures -Force | Out-Null
Get-PinnedFile 'https://raw.githubusercontent.com/awslabs/mls-rs/a0eb41def0cf227034bde19b7c11e62ab2a74a03/mls-rs-core/test_data/crypto_provider.json' (Join-Path $fixtures 'crypto_provider.json') '480d484a0aa2e46d3937238b9044da3950c1cdae4f81ceacbc62dee9d885f698'
& cargo test --locked --manifest-path (Join-Path $PSScriptRoot 'provider-conformance/Cargo.toml') --target-dir (Join-Path $work 'target')
if ($LASTEXITCODE -ne 0) { throw 'Provider conformance failed.' }
