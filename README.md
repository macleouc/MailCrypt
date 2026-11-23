# MailCrypt

Herramienta en Python para cifrar y descifrar mensajes de texto sensibles y prepararlos para enviar por correo electrónico, diseñada para funcionar tanto en **Linux** como en **Windows**.

## Características

- **Cifrado autenticado moderno (AEAD):** utiliza **AES-256-GCM** (`cryptography`) con derivación de clave basada en contraseña mediante **PBKDF2-HMAC-SHA256**, `salt` (16 bytes) y `nonce` (12 bytes) aleatorios por cada mensaje, y datos asociados autenticados (*AAD*).
- **Formato apto para correo:** encapsula el resultado en un bloque delimitado (`-----BEGIN MAILCRYPT MESSAGE-----` / `-----END MAILCRYPT MESSAGE-----`) en Base64 para evitar problemas con saltos de línea o codificaciones al copiar y pegar en el cuerpo del correo o al adjuntarlo como archivo `.enc`.
- **Integridad garantizada:** rechaza el descifrado si la contraseña es incorrecta o si el mensaje ha sido alterado o truncado.
- **Doble interfaz:**
  - **Interfaz gráfica (`mailcrypt_gui.py`):** pestañas para *Preparar para correo (Cifrar)* y *Leer de correo (Descifrar)*, carga/guardado de archivos, copiar/pegar y atajos de teclado.
  - **Línea de comandos (`mailcrypt_cli.py`):** subcomandos `cifrar` y `descifrar` con soporte para texto directo, archivos y tuberías (`stdin`/`stdout`).
- **Compilación automática para Windows:** *workflow* de GitHub Actions (`.github/workflows/build-windows.yml`) que ejecuta las pruebas unitarias en `windows-latest` y genera `MailCrypt.exe`.

## Estructura del proyecto

```text
mailcrypt/
├── .github/
│   └── workflows/
│       └── build-windows.yml
├── .gitignore
├── crypto_mail_core.py
├── mailcrypt_cli.py
├── mailcrypt_gui.py
├── test_mailcrypt.py
├── requirements.txt
└── README.md
