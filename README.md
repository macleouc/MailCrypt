# MailCrypt v2
Este proyecto se distribuye bajo licencia GNU GPL v3.0. Consulta el archivo LICENSE para ver el texto completo.

Herramienta en Python para cifrar y descifrar **mensajes de texto** y **documentos completos (PDF, DOCX, XLSX, ZIP, imágenes)** para su envío seguro por correo electrónico, compatible con **Linux** y **Windows**.

## Novedades de la versión 2.0

- **Cifrado de archivos binarios (`.mcrypt`):** permite cifrar cualquier documento (`PDF`, `DOC/DOCX`, `XLS/XLSX`, `ODT/ODS`, `ZIP`, etc.) mediante **AES-256-GCM**, compresión `zlib` opcional y protección del nombre y extensión originales dentro de la carga cifrada.
- **Compatibilidad retroactiva:** descifra sin cambios tanto bloques de texto `v1` como los nuevos bloques `v2`.
- **Generador de frases de paso e indicador de fortaleza:** ayuda a crear contraseñas robustas estilo *Diceware* con un clic.
- **Autolimpieza del portapapeles:** vacía automáticamente el portapapeles tras 45 segundos después de copiar secretos o bloques.
- **Plantilla de correo lista para pegar:** copia el bloque cifrado junto con instrucciones claras para el receptor.
- **Huella SHA-256 automática en GitHub Actions:** genera `SHA256SUMS.txt` junto a `MailCrypt.exe` para verificar la integridad en despliegues corporativos.

## Uso rápido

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
