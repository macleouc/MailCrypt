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
```

##Requisitos e instalación

En Linux (Debian / Ubuntu / Linux Mint)
En distribuciones con gestión de paquetes externa (PEP 668), puedes instalar las dependencias desde los repositorios del sistema o dentro de un entorno virtual:

# Opción 1: paquetes del sistema
```text
sudo apt update
sudo apt install -y python3-cryptography python3-tk
```
# Opción 2: entorno virtual aislado en el proyecto
```text
sudo apt install -y python3-venv python3-tk
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
En Windows
```text
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
Uso
1. Interfaz gráfica (GUI)
```text
python3 mailcrypt_gui.py
```
Buenas prácticas de seguridad
Canal separado para la contraseña: envía el mensaje cifrado por correo y la contraseña por otro medio independiente (mensajería directa, llamada, etc.). Nunca los envíes juntos ni en el mismo hilo de correo.

Contraseñas robustas: utiliza frases de paso largas (por ejemplo, varias palabras aleatorias junto con números o símbolos) para resistir ataques de diccionario o fuerza bruta.

Cuidado con portapapeles y archivos temporales: si guardas un archivo descifrado o copias un secreto al portapapeles, elimina los ficheros sensibles cuando termines (en Linux, con permisos restringidos chmod 600) y sobrescribe el portapapeles si es necesario.

Sin secretos en el código: no incluyas contraseñas ni claves en los scripts ni en el repositorio.

Licencia
Este proyecto se distribuye bajo licencia MIT. Puedes modificarlo y reutilizarlo libremente manteniendo el aviso de copyright.

