# Builds the release binary and packages it into dist\OpenKey-Setup-0.1.0.exe
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path "$PSScriptRoot\..\.."
Push-Location $RepoRoot
try {
    # Read version from Cargo.toml (single source of truth)
    $cargoToml = Get-Content "$RepoRoot\Cargo.toml" -Raw
    if ($cargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
        Write-Error "Could not read version from Cargo.toml."
    }
    $AppVersion = $Matches[1]

    Write-Host "1/3 Building OpenKey v$AppVersion release binary..." -ForegroundColor Cyan
    cargo build --release

    # Locate Inno Setup 6 compiler (ISCC.exe)
    $isccCandidates = @(
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    )
    $iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $iscc) {
        $cmd = Get-Command iscc -ErrorAction SilentlyContinue
        if ($cmd) { $iscc = $cmd.Source }
    }

    if (-not $iscc) {
        Write-Error "Inno Setup 6 (ISCC.exe) not found. Install it with: winget install JRSoftware.InnoSetup"
    }

    Write-Host "2/3 Compiling Windows installer (v$AppVersion) with Inno Setup..." -ForegroundColor Cyan
    & $iscc "/DMyAppVersion=$AppVersion" "$PSScriptRoot\openkey.iss"

    $setupExe = Get-Item "$RepoRoot\dist\OpenKey-Setup-$AppVersion.exe" -ErrorAction SilentlyContinue
    if (-not $setupExe) {
        Write-Error "Expected installer output dist\OpenKey-Setup-$AppVersion.exe was not found."
    }

    Write-Host "3/3 Generating SHA-256 checksum..." -ForegroundColor Cyan
    $hash = (Get-FileHash -Algorithm SHA256 $setupExe.FullName).Hash.ToLowerInvariant()
    "$hash  $($setupExe.Name)" | Set-Content -Encoding ASCII "$($setupExe.FullName).sha256"

    Write-Host ""
    Write-Host "Done! Ready to upload to your website or GitHub Releases:" -ForegroundColor Green
    Write-Host "  Installer : $($setupExe.FullName)"
    Write-Host "  SHA-256   : $($setupExe.FullName).sha256"
}
finally {
    Pop-Location
}
