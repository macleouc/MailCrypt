<#
.SYNOPSIS
    Descarga y VERIFICA el Tor Expert Bundle oficial (Windows x86_64) y lo deja en .\tor\ para que build-windows.ps1
    lo incruste en MailCrypt.exe.

.DESCRIPTION
    1. Descubre la versión estable actual en el JSON de actualizaciones del Tor Browser (o usa -Version).
    2. Descarga el paquete y sha256sums-signed-build.txt (+ .asc) de archive.torproject.org.
    3. Comprueba la firma GPG del archivo de sumas con la clave «Tor Browser Developers» (si hay gpg) y el SHA-256 del paquete.
       Si no se puede verificar, FALLA: nunca se incrusta un binario sin comprobar.
    4. Extrae tor.exe y sus DLL en .\tor\tor\ y los datos geoip en .\tor\data\.

.EXAMPLE
    .\tools\fetch-tor-windows.ps1
    .\tools\fetch-tor-windows.ps1 -Version 15.0.3 -AllowUnsigned   # solo hash (menos seguro)
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [switch]$AllowUnsigned,
    [string]$OutDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "tor")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Huella de la clave de firma «Tor Browser Developers» (verifícala en https://support.torproject.org/tbb/how-to-verify-signature/)
$SigningKeyFingerprint = "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290"

if (-not $Version) {
    Write-Host "Buscando la versión estable actual..." -ForegroundColor Cyan
    $Version = (Invoke-RestMethod -Uri "https://aus1.torproject.org/torbrowser/update_3/release/downloads.json").version
}
if ($Version -notmatch '^\d+(\.\d+){1,3}$') { throw "Versión no válida: '$Version'" }

$Base = "https://archive.torproject.org/tor-package-archive/torbrowser/$Version"
$Name = "tor-expert-bundle-windows-x86_64-$Version.tar.gz"
$Work = Join-Path ([System.IO.Path]::GetTempPath()) ("mailcrypt-tor-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $Work | Out-Null
try {
    foreach ($f in @($Name, "sha256sums-signed-build.txt", "sha256sums-signed-build.txt.asc")) {
        Write-Host "Descargando $f ..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "$Base/$f" -OutFile (Join-Path $Work $f) -UseBasicParsing
    }

    # --- autenticidad: firma GPG del archivo de sumas
    $Sums = Join-Path $Work "sha256sums-signed-build.txt"
    $Gpg = Get-Command gpg -ErrorAction SilentlyContinue
    if (-not $Gpg) {
        $GitGpg = "C:\Program Files\Git\usr\bin\gpg.exe"
        if (Test-Path $GitGpg) { $Gpg = Get-Item $GitGpg }
    }
    if ($Gpg) {
        $GpgExe = if ($Gpg.PSObject.Properties["Source"]) { $Gpg.Source } else { $Gpg.FullName }
        # El gpg de Git for Windows (MSYS) interpreta mal las rutas «C:\...»: se trabaja desde $Work con rutas RELATIVAS.
        New-Item -ItemType Directory -Force -Path (Join-Path $Work "gnupg") | Out-Null
        Push-Location $Work
        $PrevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"  # gpg escribe avisos en stderr
        try {
            $Imported = $false
            foreach ($ks in @("hkps://keys.openpgp.org", "hkps://keyserver.ubuntu.com")) {
                $r = & $GpgExe --homedir gnupg --batch --keyserver $ks --recv-keys $SigningKeyFingerprint 2>&1 | Out-String
                $have = & $GpgExe --homedir gnupg --batch --with-colons --list-keys $SigningKeyFingerprint 2>&1 | Out-String
                if ($have -match "fpr:::::::::$SigningKeyFingerprint") { $Imported = $true; break }
                Write-Host "No se pudo importar la clave desde $ks :`n$r" -ForegroundColor Yellow
            }
            if (-not $Imported) { throw "No se pudo importar la clave de firma de Tor ($SigningKeyFingerprint) desde ningún servidor de claves." }
            $out = & $GpgExe --homedir gnupg --batch --status-fd 1 --verify "sha256sums-signed-build.txt.asc" "sha256sums-signed-build.txt" 2>&1 | Out-String
        }
        finally { $ErrorActionPreference = $PrevEap; Pop-Location }
        if ($out -notmatch "VALIDSIG\s+$SigningKeyFingerprint" -and $out -notmatch "VALIDSIG\s+\w+\s.*$SigningKeyFingerprint") {
            throw "La firma GPG de sha256sums-signed-build.txt NO es válida para la clave esperada.`n$out"
        }
        Write-Host "Firma GPG correcta ($SigningKeyFingerprint)." -ForegroundColor Green
    } elseif ($AllowUnsigned) {
        Write-Host "AVISO: no hay gpg; solo se comprueba el SHA-256 (no la autenticidad)." -ForegroundColor Yellow
    } else {
        throw "No hay gpg para verificar la firma. Instala Gpg4win/Git for Windows o usa -AllowUnsigned (solo hash)."
    }

    # --- integridad: SHA-256 del paquete
    $Line = Select-String -Path $Sums -Pattern ([regex]::Escape($Name)) | Select-Object -First 1
    if (-not $Line) { throw "$Name no aparece en sha256sums-signed-build.txt" }
    $Expected = ($Line.Line -split '\s+')[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Work $Name)).Hash.ToLowerInvariant()
    if ($Expected -ne $Actual) { throw "SHA-256 distinto: esperado $Expected, obtenido $Actual" }
    Write-Host "SHA-256 correcto: $Actual" -ForegroundColor Green

    # --- extraer
    $Extract = Join-Path $Work "x"; New-Item -ItemType Directory -Force -Path $Extract | Out-Null
    & tar -xzf (Join-Path $Work $Name) -C $Extract
    if ($LASTEXITCODE -ne 0) { throw "No se pudo extraer el paquete (tar devolvió $LASTEXITCODE)." }
    $TorExe = Get-ChildItem -Path $Extract -Recurse -Filter "tor.exe" | Select-Object -First 1
    if (-not $TorExe) { throw "El paquete no contiene tor.exe" }

    if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
    $TorOut = Join-Path $OutDir "tor"; $DataOut = Join-Path $OutDir "data"
    New-Item -ItemType Directory -Force -Path $TorOut, $DataOut | Out-Null
    Copy-Item -Path (Join-Path $TorExe.DirectoryName "*") -Destination $TorOut -Recurse
    $Data = Get-ChildItem -Path $Extract -Recurse -Directory -Filter "data" | Select-Object -First 1
    if ($Data) { Copy-Item -Path (Join-Path $Data.FullName "geoip*") -Destination $DataOut -ErrorAction SilentlyContinue }
    Set-Content -Path (Join-Path $OutDir "VERSION.txt") -Value "Tor Expert Bundle $Version (sha256 $Actual)" -Encoding ascii
    Write-Host "Tor $Version listo en $OutDir" -ForegroundColor Green
}
finally {
    Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
}
