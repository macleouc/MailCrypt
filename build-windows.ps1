<#
.SYNOPSIS
    Compila los ejecutables de Windows (MailCrypt.exe y mailcrypt-cli.exe) con PyInstaller
    y genera el archivo dist\SHA256SUMS.txt.

.EXAMPLE
    .\build-windows.ps1
    .\build-windows.ps1 -UseVenv
    .\build-windows.ps1 -SkipInstall
#>
[CmdletBinding()]
param(
    [string]$Python = "python",
    [switch]$UseVenv,
    [switch]$SkipInstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "El comando '$Executable $($Arguments -join ' ')' falló con código de salida $LASTEXITCODE."
    }
}

$RepoRoot = $PSScriptRoot
Push-Location $RepoRoot
try {
    $IconPath = Join-Path $RepoRoot "mailcrypt.ico"
    $ReqPath = Join-Path $RepoRoot "requirements.txt"
    $GuiScript = Join-Path $RepoRoot "mailcrypt_gui.py"
    $CliScript = Join-Path $RepoRoot "mailcrypt_cli.py"

    foreach ($RequiredFile in @($IconPath, $ReqPath, $GuiScript, $CliScript)) {
        if (-not (Test-Path -LiteralPath $RequiredFile)) {
            throw "No se encontró el archivo requerido: $RequiredFile"
        }
    }

    $PythonExe = $Python
    if ($UseVenv) {
        $VenvDir = Join-Path $RepoRoot ".venv-build"
        $VenvPython = Join-Path $VenvDir "Scripts\python.exe"
        if (-not (Test-Path -LiteralPath $VenvPython)) {
            Write-Host "Creando entorno virtual en $VenvDir..." -ForegroundColor Cyan
            Invoke-Checked -Executable $Python -Arguments @("-m", "venv", $VenvDir)
        }
        $PythonExe = $VenvPython
    }

    Write-Host "Usando intérprete Python: $PythonExe" -ForegroundColor Cyan
    Invoke-Checked -Executable $PythonExe -Arguments @("--version")

    if (-not $SkipInstall) {
        Write-Host "Instalando dependencias y PyInstaller..." -ForegroundColor Cyan
        Invoke-Checked -Executable $PythonExe -Arguments @("-m", "pip", "install", "--upgrade", "pip")
        Invoke-Checked -Executable $PythonExe -Arguments @("-m", "pip", "install", "-r", $ReqPath, "pyinstaller")
    }

    $DistDir = Join-Path $RepoRoot "dist"
    $BuildDir = Join-Path $RepoRoot "build"
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

    Write-Host "Compilando MailCrypt.exe (GUI)..." -ForegroundColor Cyan
    Invoke-Checked -Executable $PythonExe -Arguments @(
        "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--workpath", (Join-Path $BuildDir "pyinstaller-gui"),
        "--distpath", $DistDir,
        "--name", "MailCrypt",
        "--icon", $IconPath,
        "--add-data", "$IconPath;.",
        "--collect-all", "cryptography",
        $GuiScript
    )

    Write-Host "Compilando mailcrypt-cli.exe (CLI)..." -ForegroundColor Cyan
    Invoke-Checked -Executable $PythonExe -Arguments @(
        "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--workpath", (Join-Path $BuildDir "pyinstaller-cli"),
        "--distpath", $DistDir,
        "--name", "mailcrypt-cli",
        "--icon", $IconPath,
        "--collect-all", "cryptography",
        $CliScript
    )

    $GuiExe = Join-Path $DistDir "MailCrypt.exe"
    $CliExe = Join-Path $DistDir "mailcrypt-cli.exe"
    foreach ($Exe in @($GuiExe, $CliExe)) {
        if (-not (Test-Path -LiteralPath $Exe)) {
            throw "No se generó el ejecutable esperado: $Exe"
        }
    }

    $ChecksumLines = foreach ($Exe in @($GuiExe, $CliExe)) {
        $Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Exe).Hash.ToLowerInvariant()
        "$Hash  $(Split-Path -Leaf $Exe)"
    }
    $ChecksumPath = Join-Path $DistDir "SHA256SUMS.txt"
    [System.IO.File]::WriteAllText(
        $ChecksumPath,
        (($ChecksumLines -join "`n") + "`n"),
        (New-Object System.Text.UTF8Encoding($false))
    )

    Write-Host ""
    Write-Host "Compilación completada correctamente:" -ForegroundColor Green
    Get-ChildItem -LiteralPath $DistDir -Filter "*.exe" | Format-Table Name, Length -AutoSize
    Write-Host "Huellas SHA-256 guardadas en: $ChecksumPath" -ForegroundColor Green
    Get-Content -LiteralPath $ChecksumPath
}
finally {
    Pop-Location
}
