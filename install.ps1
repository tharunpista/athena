# Build athena from source and install it for the current user (Windows).
# Usage: powershell -ExecutionPolicy Bypass -File install.ps1
#        $env:ATHENA_INSTALL_DIR = "D:\tools\athena"; ./install.ps1
#        add -NoPath to skip changing your user PATH.
param([switch]$NoPath)

$ErrorActionPreference = 'Stop'

$installDir = if ($env:ATHENA_INSTALL_DIR) { $env:ATHENA_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\athena' }
$binDir = Join-Path $installDir 'bin'

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'Rust is not installed. Install it from https://rustup.rs, then run this again.'
}

Set-Location -LiteralPath $PSScriptRoot
cargo build --release --locked
if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }

$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
Copy-Item -LiteralPath (Join-Path $targetDir 'release\athena.exe') -Destination $binDir -Force

$exe = Join-Path $binDir 'athena.exe'
& $exe --version
Write-Host "installed: $exe"

if (-not $NoPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @($userPath -split ';' | Where-Object { $_ })
    if ($entries -notcontains $binDir) {
        [Environment]::SetEnvironmentVariable('Path', (($entries + $binDir) -join ';'), 'User')
        Write-Host "added $binDir to your user PATH. Open a new terminal to use 'athena'."
    }
}
