# Install athena. One command does everything: it installs missing tools (git, Visual Studio C++
# Build Tools, Rust), fetches the source, builds it and installs it for the current user.
# Run it again at any time to update: it pulls the latest source and rebuilds.
#
#   irm https://raw.githubusercontent.com/tharunpista/athena/main/install.ps1 | iex
#
# Options (environment variables, set before running):
#   $env:ATHENA_INSTALL_DIR = "D:\tools\athena"   install folder     (default: %LOCALAPPDATA%\Programs\athena)
#   $env:ATHENA_SRC         = "D:\src\athena"     where the source is (default: %LOCALAPPDATA%\athena-src)
#   $env:ATHENA_REPO        = "<git url>"         repository to clone
#   $env:ATHENA_NO_PATH     = "1"                 do not change your user PATH

$ErrorActionPreference = 'Stop'
$Repo = if ($env:ATHENA_REPO) { $env:ATHENA_REPO } else { 'https://github.com/tharunpista/athena.git' }
$Src = if ($env:ATHENA_SRC) { $env:ATHENA_SRC } else { Join-Path $env:LOCALAPPDATA 'athena-src' }
$InstallDir = if ($env:ATHENA_INSTALL_DIR) { $env:ATHENA_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\athena' }
$BinDir = Join-Path $InstallDir 'bin'
$MinRust = [version]'1.89.0'

function Say($msg) { Write-Host $msg }
function Have($cmd) { [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }
function Refresh-Path {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
}

function Ensure-Winget {
    if (-not (Have 'winget')) {
        throw 'winget (App Installer) is required to install the missing tools. Install "App Installer" from the Microsoft Store, then run this again.'
    }
}

function Ensure-Git {
    if (Have 'git') { return }
    Ensure-Winget
    Say 'Installing Git...'
    winget install --id Git.Git --exact --silent --accept-package-agreements --accept-source-agreements
    Refresh-Path
    if (-not (Have 'git')) { throw 'Git is still missing after installation. Open a new terminal and run this again.' }
}

function Ensure-MsvcBuildTools {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($found) { return }
    }
    Ensure-Winget
    Say 'Installing Visual Studio C++ Build Tools (a Windows permission prompt appears; the download is several GB)...'
    winget install --id Microsoft.VisualStudio.2022.BuildTools --exact --silent `
        --accept-package-agreements --accept-source-agreements `
        --override '--wait --quiet --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended'
    if ($LASTEXITCODE -ne 0) { throw "Build Tools install failed with exit code $LASTEXITCODE" }
}

function Add-CargoToSession {
    $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
    if ((Test-Path $cargoBin) -and ($env:Path -notlike "*$cargoBin*")) { $env:Path = "$cargoBin;$env:Path" }
}

function Get-RustVersion {
    if (-not (Have 'rustc')) { return $null }
    $text = (rustc --version) -replace '^rustc\s+', '' -replace '[-\s].*$', ''
    return [version]$text
}

function Ensure-Rust {
    Add-CargoToSession
    if (-not (Have 'cargo')) {
        Say 'Installing Rust (rustup) for your user...'
        $init = Join-Path $env:TEMP 'rustup-init.exe'
        Invoke-WebRequest -Uri 'https://win.rustup.rs/x86_64' -OutFile $init
        & $init -y --profile minimal
        if ($LASTEXITCODE -ne 0) { throw "rustup-init failed with exit code $LASTEXITCODE" }
        Add-CargoToSession
    }
    $version = Get-RustVersion
    if ($null -eq $version -or $version -lt $MinRust) {
        Say "Updating Rust to $MinRust or newer..."
        rustup update stable
        if ($LASTEXITCODE -ne 0) { throw 'rustup update failed' }
        Add-CargoToSession
        $version = Get-RustVersion
        if ($null -eq $version -or $version -lt $MinRust) { throw "Rust $MinRust or newer is required" }
    }
    Say "rust: $(rustc --version)"
}

# Use the checkout this script sits in when there is one; otherwise fetch the source.
function Ensure-Source {
    $here = if ($PSScriptRoot) { $PSScriptRoot } else { '' }
    if ($here -and (Test-Path (Join-Path $here 'Cargo.toml')) -and ((Get-Content (Join-Path $here 'Cargo.toml') -Raw) -match '(?m)^name = "athena"')) {
        $script:Src = $here
        Say "using the source in $script:Src"
        return
    }
    if (Test-Path (Join-Path $Src '.git')) {
        Say "updating the source in $Src..."
        git -C $Src pull --ff-only
        if ($LASTEXITCODE -ne 0) { throw 'git pull failed' }
    } else {
        Say "downloading the source to $Src..."
        git clone --depth 1 $Repo $Src
        if ($LASTEXITCODE -ne 0) { throw 'git clone failed' }
    }
}

Say '== 1/4 build tools'
Ensure-Git
Ensure-MsvcBuildTools
Say '== 2/4 Rust'
Ensure-Rust
Say '== 3/4 source'
Ensure-Source

Say '== 4/4 building athena (a few minutes the first time)'
Set-Location -LiteralPath $Src
Add-CargoToSession
$buildLog = Join-Path $env:TEMP 'athena-build.log'
# cmd does the redirect: Windows PowerShell 5.1 turns cargo's stderr progress lines into terminating
# errors under $ErrorActionPreference = 'Stop', so the output must not pass through a PowerShell pipe.
cmd /c "cargo build --release --locked > `"$buildLog`" 2>&1"
if ($LASTEXITCODE -ne 0) {
    # Windows Application Control / Smart App Control can refuse the build scripts Cargo runs.
    if (Select-String -Path $buildLog -Pattern 'os error 4551|Application Control policy' -Quiet) {
        throw @"
Windows blocked the build scripts Cargo runs (Application Control / Smart App Control).
This is a security setting on this computer, not a bug in athena. Options:
  1. Ask your IT administrator to allow the folder: $Src
     (or allow Cargo's build scripts), then run this installer again.
  2. On a personal Windows 11 PC, check Windows Security > App & browser control >
     Smart App Control. Changing it is your decision and affects the whole system.
The full build log is at: $buildLog
"@
    }
    $tail = (Get-Content -LiteralPath $buildLog -Tail 25) -join "`n"
    throw "cargo build failed with exit code $LASTEXITCODE. The build log is at: $buildLog`n$tail"
}

$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
Copy-Item -LiteralPath (Join-Path $targetDir 'release\athena.exe') -Destination $BinDir -Force

$exe = Join-Path $BinDir 'athena.exe'
& $exe --version
Say "installed: $exe"
Say ''
Say 'done. Set your API key, then start athena:'
Say '  athena auth login openai --from-env OPENAI_API_KEY'
Say '  athena'

if (-not $env:ATHENA_NO_PATH) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @($userPath -split ';' | Where-Object { $_ })
    if ($entries -notcontains $BinDir) {
        [Environment]::SetEnvironmentVariable('Path', (($entries + $BinDir) -join ';'), 'User')
        Say "added $BinDir to your user PATH. Open a new terminal to use 'athena'."
    }
}
