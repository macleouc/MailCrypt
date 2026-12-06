<#
.SYNOPSIS
    Compila MailCrypt.exe (GUI) y mailcrypt-cli.exe (CLI) con PyInstaller y genera dist\SHA256SUMS.txt.

.EXAMPLE
    .\build-windows.ps1
    .\build-windows.ps1 -UseVenv
    .\build-windows.ps1 -SkipInstall -SkipTests
#>
[CmdletBinding()]
param(
    [string]$Python = "python",
    [switch]$UseVenv,
    [switch]$SkipInstall,
    [switch]$SkipTests,
    [string]$PyInstallerVersion = "6.*",
    [switch]$SkipTor,          # no incluir Tor (el modo Automático/Tor no funcionará salvo que el usuario lo instale)
    [switch]$AllowUnsignedTor  # permitir verificar solo el SHA-256 si no hay gpg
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
    # Iconos: raíz, assets\, icons\ o mailcrypt\data\ (mailcrypt.ico; si solo hay .png, PyInstaller lo convierte con Pillow)
    function Find-Asset([string]$Name) {
        foreach ($d in @("", "assets", "icons", "mailcrypt\data")) {
            $p = Join-Path (Join-Path $RepoRoot $d) $Name
            if (Test-Path -LiteralPath $p) { return $p }
        }
        return $null
    }
    $IconPath = Find-Asset "mailcrypt.ico"
    $PngPath = Find-Asset "mailcrypt.png"
    $NeedPillow = $false
    if (-not $IconPath -and $PngPath) { $IconPath = $PngPath; $NeedPillow = $true }
    $ReqPath = Join-Path $RepoRoot "requirements.txt"
    $GuiScript = Join-Path $RepoRoot "mailcrypt_gui.py"
    $CliScript = Join-Path $RepoRoot "mailcrypt_cli.py"
    $DataDir = Join-Path $RepoRoot "mailcrypt\data"

    foreach ($RequiredFile in @($ReqPath, $GuiScript, $CliScript, (Join-Path $DataDir "wordlist_es.txt"))) {
        if (-not (Test-Path -LiteralPath $RequiredFile)) {
            throw "No se encontró el archivo requerido: $RequiredFile"
        }
    }
    $HasIcon = [bool]$IconPath
    if ($HasIcon) {
        Write-Host "Icono: $IconPath" -ForegroundColor Cyan
    } else {
        Write-Host "Aviso: no hay mailcrypt.ico ni mailcrypt.png (raíz, assets\, icons\); se usará el icono por defecto." -ForegroundColor Yellow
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
        Invoke-Checked -Executable $PythonExe -Arguments @("-m", "pip", "install", "-r", $ReqPath, "pyinstaller==$PyInstallerVersion")
    }

    # Tor Expert Bundle (verificado) para el modo Automático: se descarga una vez en .\tor\
    $TorDir = Join-Path $RepoRoot "tor"
    if (-not $SkipTor -and -not (Test-Path -LiteralPath (Join-Path $TorDir "tor\tor.exe"))) {
        Write-Host "Descargando y verificando Tor..." -ForegroundColor Cyan
        $fetchArgs = @{}
        if ($AllowUnsignedTor) { $fetchArgs["AllowUnsigned"] = $true }
        & (Join-Path $RepoRoot "tools\fetch-tor-windows.ps1") @fetchArgs
    }
    $HasTor = (-not $SkipTor) -and (Test-Path -LiteralPath (Join-Path $TorDir "tor\tor.exe"))
    if (-not $HasTor) {
        Write-Host "Aviso: MailCrypt.exe se compila SIN Tor; el modo Automático requerirá instalar Tor aparte." -ForegroundColor Yellow
    }

    if ($NeedPillow -and -not $SkipInstall) {
        Invoke-Checked -Executable $PythonExe -Arguments @("-m", "pip", "install", "pillow")
    }

    if (-not $SkipTests) {
        Write-Host "Ejecutando pruebas unitarias..." -ForegroundColor Cyan
        Invoke-Checked -Executable $PythonExe -Arguments @("-m", "unittest", "discover", "-s", "tests", "-t", ".")
    }

    $DistDir = Join-Path $RepoRoot "dist"
    $BuildDir = Join-Path $RepoRoot "build"
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

    $Common = @("--noconfirm", "--clean", "--onefile", "--distpath", $DistDir,
                "--add-data", "$DataDir;mailcrypt\data", "--collect-submodules", "cryptography",
                "--collect-data", "spellchecker")
    if ($HasIcon) { $Common += @("--icon", $IconPath) }
    if ($HasTor) { $Common += @("--add-data", "$TorDir;tor") }
    # Icono de la ventana (barra de tareas): mailcrypt\data\mailcrypt.png dentro del ejecutable
    if ($PngPath -and ((Split-Path -Parent $PngPath) -ne $DataDir)) {
        $Common += @("--add-data", "$PngPath;mailcrypt\data")
    }

    Write-Host "Compilando MailCrypt.exe (GUI)..." -ForegroundColor Cyan
    Invoke-Checked -Executable $PythonExe -Arguments (@("-m", "PyInstaller") + $Common + @(
        "--windowed", "--workpath", (Join-Path $BuildDir "pyinstaller-gui"), "--name", "MailCrypt", $GuiScript))

    Write-Host "Compilando mailcrypt-cli.exe (CLI)..." -ForegroundColor Cyan
    Invoke-Checked -Executable $PythonExe -Arguments (@("-m", "PyInstaller") + $Common + @(
        "--console", "--workpath", (Join-Path $BuildDir "pyinstaller-cli"), "--name", "mailcrypt-cli", $CliScript))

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
    [System.IO.File]::WriteAllText($ChecksumPath, (($ChecksumLines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))

    Write-Host ""
    Write-Host "Compilación completada correctamente:" -ForegroundColor Green
    Get-ChildItem -LiteralPath $DistDir -Filter "*.exe" | Format-Table Name, Length -AutoSize
    Get-Content -LiteralPath $ChecksumPath
    Write-Host "Recuerda: en Windows el primer envío P2P pedirá permiso al Firewall para el puerto de escucha." -ForegroundColor Yellow
}
finally {
    Pop-Location
}
