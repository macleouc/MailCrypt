# MailCrypt v2
Este proyecto se distribuye bajo licencia GNU GPL v3.0. Consulta el archivo LICENSE para ver el texto completo.

Herramienta en Python para cifrar y descifrar **mensajes de texto** y **documentos completos (PDF, DOCX, XLSX, ZIP, imágenes)** para su envío seguro por correo electrónico, compatible con **Linux** y **Windows**.

## Novedades de la versión 2.0

- **Cifrado de archivos binarios (`.mcrypt`):** permite cifrar cualquier documento (`PDF`, `DOC/DOCX`, `XLS/XLSX`, `ODT/ODS`, `ZIP`, etc.) mediante **AES-256-GCM**, compresión `zlib` opcional y protección del nombre y extensión originales dentro de la carga cifrada.
- **Compatibilidad retroactiva:** descifra sin cambios tanto bloques de texto `v1` como los nuevos bloques `v2`.
- **Generador de frases de paso e indicador de fortaleza:** ayuda a crear contraseñas robustas estilo *Diceware* con un clic.
- **Autolimpieza del portapapeles:** vacía automáticamente el portapapeles tras 45 segundos después de copiar secretos o bloques.
- **Plantilla de correo lista para pegar:** copia el bloque cifrado junto con instrucciones claras para el receptor.
- **Huella SHA-256 automática en GitHub Actions:** genera `SHA256SUMS.txt` junto a `MailCrypt.exe`, `mailcrypt-cli.exe` y el paquete `.deb` en cada *Release* publicada con etiqueta `v*`.

## Descarga e instalación rápida

Si no quieres compilar desde el código fuente, descarga los artefactos publicados en **GitHub Releases**:

- **Windows:** `MailCrypt.exe` (interfaz gráfica) y `mailcrypt-cli.exe` (línea de comandos).
- **Debian / Ubuntu / Linux Mint:** instala el paquete `.deb` descargado:
  ```bash
  sudo apt install ./mailcrypt_2.0.0_all.deb
  ```
  Esto instala los comandos `mailcrypt` (CLI) y `mailcrypt-gui`, además de añadir **MailCrypt** al menú de aplicaciones.
- **Verificación de integridad:** comprueba la huella con `SHA256SUMS.txt`:
  ```bash
  sha256sum -c SHA256SUMS.txt
  ```

## Uso rápido desde código fuente

### Requerimiento instalación.
```bash
pip install -r requirements.txt
```
### Interfaz gráfica (GUI)
```bash
python3 mailcrypt_gui.py
```

### Línea de comandos (CLI)
```bash
# Cifrar texto para cuerpo de correo
python3 mailcrypt_cli.py cifrar -t "Credenciales temporales" -o mensaje.enc

# Descifrar bloque de correo
python3 mailcrypt_cli.py descifrar -f mensaje.enc

# Cifrar un documento PDF, DOCX o XLSX
python3 mailcrypt_cli.py cifrar -b informe_confidencial.pdf

# Descifrar un archivo .mcrypt restaurando su nombre original
python3 mailcrypt_cli.py descifrar -b informe_confidencial.pdf.mcrypt -o ./restaurados/
```

## Pruebas unitarias
```bash
python3 -m unittest discover -v
```

## Generar paquetes y ejecutables localmente

### Paquete `.deb` (Debian / Ubuntu)
Requiere `dpkg` (`dpkg-deb`) instalado:
```bash
./build-deb.sh
# O especificando versión explícita:
./build-deb.sh 2.0.0
```
Generará `dist/mailcrypt_<versión>_all.deb` y su huella `.sha256`.

### Ejecutables `.exe` en Windows (PowerShell)
Requiere Python 3.9+ instalado en Windows:
```powershell
.\build-windows.ps1
```
Opciones útiles:
- `.\build-windows.ps1 -UseVenv` — crea y usa un entorno virtual aislado `.venv-build`.
- `.\build-windows.ps1 -SkipInstall` — reutiliza las dependencias y PyInstaller ya instalados.

Generará `dist\MailCrypt.exe`, `dist\mailcrypt-cli.exe` y `dist\SHA256SUMS.txt`.
