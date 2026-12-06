# MailCrypt v3

**Versión actual: 3.1.1**

Este proyecto se distribuye bajo licencia GNU GPL v3.0. Consulta el archivo `LICENSE`.

Herramienta en Python para cifrar **mensajes** y **documentos** (PDF, DOCX, XLSX, ZIP, imágenes...) y **enviarlos directamente
a otra persona por P2P, mediante una invitación y sin ningún servidor intermedio**. Linux y Windows.

## Novedades de la versión 3.1.1

- **Aspecto más suave**: botones y campos redondeados, casillas modernas, barras de desplazamiento finas y la mejor tipografía disponible en tu sistema (Inter, Segoe UI, Cantarell, Noto Sans…).
- **Elegir dónde guardar**: al aceptar un archivo recibido, la aplicación pregunta la carpeta (recuerda la última). Se puede desactivar en *Archivos › Recibir*
  («Preguntar dónde guardar cada archivo»); con «Aceptar ofertas automáticamente» se usa la carpeta fija.
- **Sonido de aviso** al llegar un mensaje (no suena si ya estás mirando el chat con la ventana activa; se puede silenciar en la pestaña Chat).
  Usa lo que trae el sistema: Windows (sonido del sistema), macOS (`afplay`), Linux (`canberra-gtk-play`, `paplay`/`pw-play`…) y, si no hay nada, el pitido de Tk.
- **Corrector ortográfico** local en el chat (español, inglés o ambos): subraya en rojo las palabras dudosas y, con clic derecho, ofrece sugerencias.
  **Nada de lo que escribes sale del equipo.** Usa Hunspell si está instalado (`sudo apt install hunspell-es hunspell-en-us`; el `.deb` lo recomienda)
  o, si no, el paquete `pyspellchecker` (incluido en el `.exe`). Sin ninguno, el corrector se desactiva y el chat funciona igual.
- Corregida la versión que mostraban `--version` y la barra lateral.
- Documentación: aviso sobre el servicio `tor` del sistema y aclaración de qué comprueba `SHA256SUMS.txt` (ver *Verificar las descargas*); el `.deb` indica ahora su mantenedor.

## Novedades de la versión 3.0

**Seguridad**
- KDF **scrypt** (memory-hard) en lugar de PBKDF2.
- Formato `.mcrypt` v3 **en streaming**: archivos grandes sin cargarlos en RAM; detecta truncado, reordenación y manipulación.
- Parámetros de cabecera **autenticados y acotados** (sin DoS por `iter`/N maliciosos); **límite de descompresión**.
- Escritura **atómica y sin sobrescribir**; **saneado de nombres** de archivo (Windows y Linux).
- Generador de frases con **2048 palabras** (7 palabras ≈ 77 bits; antes ≈ 33 bits) y estimador de fortaleza realista.
- Contraseña mínima de 10 caracteres al cifrar; portapapeles solo se vacía si no has copiado otra cosa.
- Compatibilidad de **lectura** con bloques v1/v2 y `.mcrypt` v2.

**P2P directo (nuevo)**
- Conexión **por invitación** de un solo uso con caducidad; **sin servidor**, relay ni terceros.
- X25519 efímero + autenticación con el secreto de la invitación + AES-256-GCM; código de verificación (SAS).
- El receptor **acepta o rechaza** cada archivo; verificación de tamaño y SHA-256; nunca sobrescribe.
- Cualquiera de los dos puede crear la invitación; una vez conectados, **ambos** pueden chatear y enviar o recibir archivos en la misma sesión.
- **Modo Automático (Tor)**: la conexión funciona **sin abrir puertos ni tocar el router**, también detrás de CGNAT. Quien crea la invitación
  publica un servicio onion de Tor (la invitación lleva una dirección `.onion`) y ninguno ve la IP del otro. Es gratuito y no usa servidores de MailCrypt.
- La **conexión es independiente** de las transferencias: se abre una sesión persistente (con latidos de vida) y sobre ella van el chat y los archivos.

**Interfaz (rediseñada)**
- Diseño minimalista con **barra lateral**: *Mensajes*, *Documentos* (cifrar/descifrar) y, en P2P, **Conexión**, **Chat** y **Archivos**.
- **Conexión**: crear o usar una invitación, código de verificación y desconexión; separada del envío de archivos.
- **Chat** cifrado de extremo a extremo con la persona conectada (indicador de mensajes sin leer).
- **Archivos**: envío con cifrado `.mcrypt` opcional, tabla de transferencias (aceptar / rechazar / cancelar) y carpeta de recepción.
- Barra de progreso y operaciones pesadas en segundo plano. Atajos: Ctrl+1…5 cambian de sección.

> v2 **no** puede abrir archivos creados con v3. v3 abre todo lo de v2.

## Instalación

Desde el código fuente (Python 3.9+, probado en 3.12 y 3.13):
```bash
pip install -r requirements.txt
# Linux: para la GUI  ->  sudo apt install python3-tk
python3 mailcrypt_gui.py        # interfaz gráfica
python3 mailcrypt_cli.py --help # línea de comandos
```

## Uso de la CLI

```bash
# Texto para el cuerpo de un correo
python3 mailcrypt_cli.py cifrar -t "Credenciales temporales" -o mensaje.enc
python3 mailcrypt_cli.py descifrar -f mensaje.enc

# Documentos
python3 mailcrypt_cli.py cifrar -b informe.pdf                 # crea informe.pdf.mcrypt
python3 mailcrypt_cli.py descifrar -b informe.pdf.mcrypt -o ./restaurados/

# Frase de paso segura (7 palabras ≈ 77 bits)
python3 mailcrypt_cli.py frase

# Contraseña sin teclear (recomendado en scripts): primera línea del archivo, chmod 600
python3 mailcrypt_cli.py cifrar -b informe.pdf --clave-archivo ~/.clave
```
Por defecto no se sobrescribe nada; usa `--sobrescribir` si lo quieres.

## Enviar archivos por P2P

**Escenario típico: Ana envía a Luis.**

1. Luis (receptor) crea la invitación y espera:
   ```bash
   python3 mailcrypt_cli.py p2p recibir -d ./recibidos
   #  Invitación:  MC1-XXXXXX-XXXXXX-...
   ```
2. Luis se la pasa a Ana por un canal seguro (Signal, en persona...).
3. Ana envía (el archivo se cifra antes en un `.mcrypt` con una contraseña que ella elige):
   ```bash
   python3 mailcrypt_cli.py p2p enviar informe.pdf -i MC1-XXXXXX-XXXXXX-...
   ```
4. Luis ve la oferta, acepta, y descifra:
   ```bash
   python3 mailcrypt_cli.py descifrar -b recibidos/informe.pdf.mcrypt
   ```
   (Ana le da la contraseña por **otro** canal.)

También funciona al revés: quien **envía** puede crear la invitación (`p2p enviar archivo` sin `-i`) y el receptor conectarse
con `p2p recibir -i MC1-...`. En la GUI: sección **Conexión** (*Crear invitación* / *Usar invitación*) y después **Chat** y **Archivos**.

Opciones útiles: `--puerto`, `--direccion` (IP o nombre a anunciar, p. ej. la de tu VPN o DDNS), `--validez` (minutos),
`--aceptar-todo` (receptor), `--sin-cifrar` (no crear `.mcrypt`; solo protegido en tránsito).

### Cómo conectar sin saber de redes: modo Tor (recomendado)
```bash
python3 mailcrypt_cli.py p2p recibir --tor -d ./recibidos     # crea la invitación (.onion), sin abrir puertos
python3 mailcrypt_cli.py p2p enviar informe.pdf -i MC1-...    # quien la recibe se conecta; usa Tor solo si la invitación lo pide
```
En la GUI es la opción **Automático (Tor)** de *Conexión › Crear invitación* (por defecto). Crear la invitación tarda de 10 s a 1 min
la primera vez (Tor se conecta a la red) y conectar puede tardar otro poco.
Necesita **Tor**: el `.deb` lo instala como dependencia y el `MailCrypt.exe` oficial lo lleva incluido. En otros casos instala `tor` o define
`MAILCRYPT_TOR` con la ruta del ejecutable. Cada conexión lanza un Tor propio y temporal (sin puerto de control, solo en 127.0.0.1) que se cierra con la sesión.

### Modo Tailscale (rápido, para equipos que ya usan Tailscale)
La aplicación integra [Tailscale](https://tailscale.com) (VPN de malla, plan gratuito personal): en *Conexión › Crear invitación › Tailscale* un panel muestra
el estado, y los botones **Activar** (abre el inicio de sesión si hace falta), **Comprobar**, **Desactivar** y **Copiar mi IP**. Al crear la invitación se
**escucha solo en tu IP de Tailscale** (100.x.y.z) y se anuncia esa IP: el puerto no queda expuesto a la red local ni a Internet. La otra persona necesita
Tailscale y acceso a tu red (invitación o equipo compartido); si pega una invitación con IP de Tailscale, el panel aparece también y avisa si no está activo.
```bash
python3 mailcrypt_cli.py tailscale estado|activar|desactivar
python3 mailcrypt_cli.py p2p recibir --tailscale -d ./recibidos
```
En Linux **no hace falta usar la terminal**: si Tailscale necesita un permiso (poder controlarlo con tu usuario) o tener el servicio parado, MailCrypt lo pide con la ventana de contraseña del sistema (polkit) una sola vez. Solo si tu sistema no tiene esa ventana, muestra el comando `sudo tailscale set --operator=$USER`. Con `ufw`, permite el puerto solo por la interfaz de
Tailscale (`sudo ufw allow in on tailscale0 to any port 51820 proto tcp` y usa `--puerto 51820`).

### Aviso sobre el servicio `tor` del sistema (Debian, Ubuntu, Mint)
Al instalar el paquete `tor`, la distribución activa también `tor.service`, que queda funcionando siempre en segundo plano. **MailCrypt no lo usa**: lanza su propio
Tor temporal en cada conexión. Si no necesitas ese servicio para otra cosa, puedes apagarlo: `sudo systemctl disable --now tor`. El modo Tor de MailCrypt sigue funcionando.

### Verificar las descargas
`SHA256SUMS.txt` (en la misma release) sirve para comprobar que el archivo se descargó completo, pero **no** prueba quién lo publicó, porque va junto a los instaladores.
Para saber que vienen del repositorio oficial, descárgalos solo desde la página de Releases de este proyecto. Los paquetes aún no están firmados con GPG.

### Modo Directo y requisito de red
Sin Tor ni servidor no hay atravesado de NAT: **quien espera la conexión debe ser alcanzable** — misma red local, VPN (WireGuard,
Tailscale...), IPv6 directo, o un puerto redirigido en el router (`--puerto 51820`). Permite el puerto en el cortafuegos.
Detalles del protocolo y límites en [`SECURITY.md`](SECURITY.md).

## Pruebas
```bash
python3 -m unittest discover -s tests -t . -v
```
Cubren: ida y vuelta, manipulación de cada región, truncado/reordenación, bombas de descompresión, parámetros hostiles,
compatibilidad v1/v2, nombres peligrosos, invitaciones (corruptas/caducadas/de un solo uso), token falso, tramas alteradas
o repetidas, rechazo/tamaño máximo, la sesión persistente (chat, archivos en ambos sentidos, cancelación, cierre y caída de la conexión) y la CLI de extremo a extremo.

## Paquetes y ejecutables
```bash
./build-deb.sh              # dist/mailcrypt_3.1.1_all.deb (+ .sha256). Requiere LICENSE
.\build-windows.ps1         # dist\MailCrypt.exe, dist\mailcrypt-cli.exe, dist\SHA256SUMS.txt
```
**Iconos:** `mailcrypt.png` (256×256) y `mailcrypt.ico` de la primera versión están en la raíz y en `assets/` (los scripts también buscan en `icons/` y `mailcrypt/data/`).
El `.deb` los instala en el menú de aplicaciones (y refresca la caché de iconos); los `.exe` los llevan incrustados, y la
ventana de la GUI usa el PNG como icono. Con solo el `.png`, el `.exe` se genera igualmente (PyInstaller lo convierte con Pillow).
Ambos scripts avisan si no encuentran icono. `build-deb.sh` necesita además el archivo `LICENSE`.

**Tor en los paquetes:** el `.deb` declara `tor` como dependencia. `build-windows.ps1` ejecuta antes `tools\fetch-tor-windows.ps1`, que descarga el
*Tor Expert Bundle* oficial, **verifica la firma GPG y el SHA-256** (si no puede, la compilación falla) y lo deja en `tor\` para incrustarlo
en `MailCrypt.exe`. Opciones: `-SkipTor` (compilar sin Tor) y `-AllowUnsignedTor` (solo hash, si no hay `gpg`).

**GitHub Actions** (`.github/workflows/build-release.yml`): en cada push ejecuta las pruebas y compila el `.deb` (Ubuntu) y los `.exe`
(Windows); los resultados quedan como artefactos y, al subir una etiqueta `v*`, se publican en una *Release*.
En Windows, el primer envío P2P pedirá permiso al Firewall.

## Estructura
```
mailcrypt/core.py       núcleo criptográfico (texto, archivos v3, compatibilidad v1/v2)
mailcrypt/p2p.py        invitación, apretón de manos, canal AEAD, sesión persistente (chat y archivos)
mailcrypt/tor_net.py    Tor propio: servicio onion, cliente SOCKS5, limpieza de procesos
mailcrypt/tailscale_net.py   estado/activación de Tailscale y comprobación de su IP
mailcrypt/spell.py      corrector ortográfico local (Hunspell o pyspellchecker)
mailcrypt/sound.py      sonido de aviso multiplataforma
mailcrypt/softstyle.py  aspecto suave: esquinas redondeadas, casillas y barras finas (dibujado en Python, sin imágenes)
tools/fetch-tor-windows.ps1   descarga y verifica (firma GPG + SHA-256) el Tor que se incrusta en el .exe
mailcrypt/passwords.py  frases de paso y estimador de fortaleza
mailcrypt/cli.py  gui.py  __main__.py
mailcrypt/data/wordlist_es.txt   2048 palabras
tests/  SECURITY.md  build-deb.sh  build-windows.ps1
```
La lista de palabras procede de la lista española de BIP-39 (MIT), sin acentos.
