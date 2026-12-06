<#
.SYNOPSIS
    Builds "XR Osint.exe" (PyInstaller, onedir) in an isolated virtual environment.

.DESCRIPTION
    Creates .venv-build next to the repository root, installs requirements.txt and PyInstaller
    there (nothing is installed globally) and writes the app to dist\XR Osint\.
    The onedir layout is used on purpose: single-file builds are flagged by antivirus far more often.

.PARAMETER Python
    Python launcher used to create the virtual environment (default: python).

.PARAMETER Zip
    Also create dist\XR-Osint-<version>-win64.zip for a release.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\packaging\build_exe.ps1 -Zip
#>
[CmdletBinding()]
param(
    [string]$Python = "python",
    [switch]$Zip
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$venv = Join-Path $root ".venv-build"
$py = Join-Path $venv "Scripts\python.exe"
$icon = Join-Path $root "assets\xr_osint.ico"
$sites = Join-Path $root "assets\xr_sites.json.gz"
$entry = Join-Path $root "xr_osint.pyw"
$dist = Join-Path $root "dist"

foreach ($required in @($icon, $sites, $entry, (Join-Path $PSScriptRoot "version_info.txt"))) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Missing file: $required" }
}

if (-not (Test-Path -LiteralPath $py)) {
    Write-Host "Creating build environment in $venv"
    & $Python -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw "Could not create the virtual environment (is Python 3.10+ on PATH?)" }
}

Write-Host "Installing dependencies and PyInstaller"
& $py -m pip install --disable-pip-version-check --quiet -r (Join-Path $root "requirements.txt") pyinstaller
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

Write-Host "Building XR Osint"
$excluded = @("matplotlib", "pandas", "scipy", "PyQt5", "PySide6", "IPython")
$excludeArgs = $excluded | ForEach-Object { @("--exclude-module", $_) }
& $py -m PyInstaller --noconfirm --clean --onedir --windowed `
    --name "XR Osint" `
    --icon $icon `
    --version-file (Join-Path $PSScriptRoot "version_info.txt") `
    --add-data "$icon;." `
    --add-data "$sites;." `
    --collect-all pillow_heif `
    --collect-all phonenumbers `
    @excludeArgs `
    --distpath $dist `
    --workpath (Join-Path $root "build") `
    --specpath (Join-Path $root "build") `
    $entry
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

$exe = Join-Path $dist "XR Osint\XR Osint.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "Build finished but $exe is missing (antivirus quarantine?)" }
Write-Host "Built: $exe"

# OpenCV ships a 40 MB FFmpeg plugin for video I/O; face comparison only reads still images.
Get-ChildItem -LiteralPath (Join-Path $dist "XR Osint\_internal\cv2") -Filter "opencv_videoio_ffmpeg*.dll" -ErrorAction SilentlyContinue |
    Remove-Item -Force

if ($Zip) {
    $version = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion -replace '\.0\.0$', '' -replace '\.0$', ''
    $zipPath = Join-Path $dist "XR-Osint-v$version-win64.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath }
    Compress-Archive -Path (Join-Path $dist "XR Osint") -DestinationPath $zipPath
    Write-Host "Release archive: $zipPath"
}
