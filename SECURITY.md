# MailCrypt v3 — Modelo de seguridad

Este documento describe qué protege MailCrypt v3, cómo, y qué **no** protege.
No sustituye a una auditoría independiente: si vas a proteger datos de alto valor, encárgala.

## 1. Cifrado local (texto y archivos)

| Elemento | v2 | v3 |
|---|---|---|
| KDF | PBKDF2-SHA256, 310 000 it. | **scrypt** N=2^17, r=8, p=1 (~128 MiB, memory-hard) |
| Cifrado | AES-256-GCM, un solo bloque | AES-256-GCM **por trozos de 1 MiB** (streaming) |
| Integridad de la cabecera | solo archivos | **texto y archivos** (parámetros KDF autenticados como AAD) |
| Truncado / reordenación | no detectado en bloques | nonce = contador + marca de «último trozo» → detectado |
| Parámetros hostiles (`iter`, N...) | sin límites (DoS) | **acotados** antes de derivar la clave |
| Descompresión | sin límite (zip bomb) | limitada al tamaño **autenticado** del original |
| Escritura | directa, sobrescribe | temporal + renombrado atómico, **nunca sobrescribe** por defecto |
| Nombre dentro del contenedor | `basename` | saneado (`\`, `:`, nombres reservados de Windows, control, longitud) |
| Contraseña | cualquiera | mínimo 10 caracteres al **cifrar**; normalización Unicode NFKC |
| Frases generadas | 32 palabras ≈ 33 bits | **2048 palabras**, 7 palabras ≈ **77 bits** |

Compatibilidad: v3 descifra bloques de texto v1/v2 y contenedores `.mcrypt` v2 (con límites de iteraciones y de
tamaño). Todo lo que cifra v3 usa el formato nuevo; **v2 no puede leer archivos v3**.

Límites conocidos:
* La contraseña es tan fuerte como su entropía. scrypt encarece los ataques offline, no los vuelve imposibles.
* Python no permite borrar secretos de la memoria de forma fiable.
* La compresión previa filtra el tamaño comprimido (irrelevante en el uso previsto, pero es un canal lateral teórico).
* El tamaño del archivo y la fecha de creación son visibles; el nombre y el tamaño original van cifrados.
* La variable `MAILCRYPT_PASSWORD` es visible en `/proc/<pid>/environ` para el mismo usuario/root; prefiere `--clave-archivo` o la petición interactiva.

## 2. Transferencia P2P

### Objetivo
Enviar archivos entre dos equipos **sin servidor intermedio**, con conexión **solo por invitación**.

### Qué hace
1. Quien espera la conexión abre un puerto TCP y genera una **invitación**: direcciones, puerto, caducidad
   (por defecto 10 min) y un **secreto aleatorio de 256 bits**. Es de **un solo uso**: se cierra al primer par autenticado.
2. El otro extremo se conecta **directamente** a esa dirección. No hay relay, tracker, STUN, DNS propio ni telemetría.
3. Apretón de manos:
   * ambos generan claves X25519 **efímeras** (secreto hacia adelante);
   * el cliente demuestra conocer la invitación con `HMAC(psk, «C» ‖ clave ‖ nonce)`; el servidor **verifica antes de responder un solo byte**;
   * el servidor responde con `HMAC(psk, «S» ‖ hash(transcripción))`, autenticándose ante el cliente;
   * claves de sesión (una por sentido) con HKDF-SHA256 sobre el secreto compartido, con `psk` como sal y la transcripción como contexto.
   * el cliente envía una **confirmación de clave** cifrada y el anfitrión solo consume la invitación tras verificarla (un «hello» repetido por un tercero no la agota);
4. Canal: registros AES-256-GCM con nonce de contador (detecta manipulación, repetición y reordenación), longitud acotada (≈64 KiB).
5. **Sesión persistente.** Tras el apretón de manos la conexión queda abierta y es bidireccional: sobre el mismo canal AEAD viajan
   mensajes de chat (≤ 4000 caracteres), latidos (cada 20 s; se cierra si no hay tráfico en 75 s) y transferencias de archivos con identificador propio.
   Los mensajes de chat no se guardan en disco.
6. Cada archivo: oferta → **el receptor acepta o rechaza** (máx. 20 ofertas pendientes) → datos → tamaño + SHA-256 verificados → publicación con nombre saneado,
   sin sobrescribir (`nombre (1).ext`). Cualquiera de los dos puede cancelar. Si algo falla no queda ningún archivo parcial.
7. **Código de verificación (SAS)** de 6 dígitos derivado de las claves de sesión, idéntico en ambos extremos.

### Modo Tor (servicio onion)
* Quien crea la invitación lanza un **Tor propio** (directorio temporal con permisos 0700, `ControlPort 0`, solo cliente) y publica un servicio onion
  hacia un puerto escuchado **solo en 127.0.0.1**: no se abre ningún puerto hacia fuera y no hace falta IP pública. La clave del servicio onion es
  efímera y se borra al cerrar. La invitación lleva la dirección `.onion` en lugar de IPs.
* Quien se conecta usa el SOCKS5 de su Tor propio (el nombre `.onion` se resuelve dentro de Tor; no hay fugas de DNS).
* **La seguridad no depende de Tor:** encima va el mismo protocolo (secreto de la invitación + X25519 efímero + AES-256-GCM + confirmación de clave + SAS).
  Un nodo de Tor ve tráfico cifrado dos veces. Tor aporta alcanzabilidad y ocultar las IP, no confidencialidad adicional necesaria.
* Tor es una red de voluntarios, no un servidor de MailCrypt. Un observador de tu red ve que usas Tor (no con quién hablas ni el contenido).
* Los tiempos del apretón de manos son mayores por Tor (40 s en lugar de 8 s), porque la latencia lo exige.
* Los procesos de Tor no quedan huérfanos: se cierran con la sesión, al salir, con SIGINT/SIGTERM y, si la aplicación muere de golpe, Tor se apaga
  solo en unos segundos (`__OwningControllerProcess`); los restos temporales se limpian en el siguiente arranque.
* **Binario de Tor:** el `.deb` usa el `tor` de la distribución; el `.exe` incrusta el Tor Expert Bundle oficial, descargado con verificación de firma GPG
  y SHA-256 en tiempo de compilación. Si compilas sin Tor, el modo Automático requerirá instalarlo aparte.
* Si AppArmor/SELinux confina al ejecutable `tor` de tu distribución, puede impedirle arrancar desde un directorio temporal; MailCrypt lo indica en el error.

### Modo Tailscale
* MailCrypt solo invoca la CLI oficial (`tailscale status --json`, `up`, `down`) con argumentos fijos y sin shell; no modifica rutas, cortafuegos ni claves.
* Si falta permiso, MailCrypt eleva solo dos órdenes fijas mediante `pkexec` (ventana de contraseña del sistema, nunca la guarda): `tailscale set --operator=<tu usuario validado>` y `systemctl enable --now tailscaled`. No ejecuta nada más con privilegios.
* La salida de Tailscale se trata como no fiable: solo se aceptan IP del rango de Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48) y solo se abre en el navegador
  una URL `https` de `tailscale.com` o sus subdominios (sin credenciales en la URL).
* El anfitrión escucha **únicamente** en su IP de Tailscale y anuncia esa IP; antes de escuchar se comprueba que la IP pertenece a una interfaz local.
* Tailscale cifra el tráfico entre equipos, pero MailCrypt no depende de ello: la invitación, X25519 y AES-256-GCM van por encima igualmente.
* Tailscale depende de una cuenta y de su servicio de coordinación (metadatos: qué equipos tienes y cuándo se conectan). Si eso no es aceptable, usa el modo Tor.

### Corrector ortográfico, sonido y carpeta de destino
* El corrector es **local**: ni Hunspell ni pyspellchecker usan la red. Hunspell se ejecuta como proceso hijo con argumentos fijos; las palabras se envían una por línea con el prefijo `^`
  para que ninguna pueda interpretarse como una orden del protocolo, y solo se envían letras (nunca cifras ni símbolos). El texto del chat no se guarda ni se registra.
* El sonido ejecuta reproductores del sistema con rutas y argumentos fijos, sin shell y sin usar el contenido de los mensajes.
* Al aceptar un archivo se elige la carpeta con el selector del sistema; el nombre del archivo sigue saneado y nunca sobrescribe otro (`nombre (1).ext`).

### Qué NO resuelve (leer con atención)
* **Alcanzabilidad (modo Directo).** Sin servidor no hay atravesado de NAT. El equipo que espera debe ser accesible (el modo Tor evita este requisito): misma red local,
  VPN/overlay (WireGuard, Tailscale...), IPv6 directo o un puerto redirigido en el router, y el cortafuegos debe permitir el puerto.
  Si ambos están detrás de NAT sin VPN, la conexión no es posible; es el precio de no usar servidores.
* **La invitación es un secreto.** Quien la obtenga antes de que se use, y esté en la ruta de red, podría hacerse pasar por el otro extremo.
  Envíala por un canal que ya sea seguro (Signal, en persona...). Si dudas, **compara el código de verificación** por otro canal:
  un intermediario con la invitación acabaría con un código distinto en cada lado.
* **Metadatos.** En modo Directo el otro extremo ve tu IP (en modo Tor, no). Un observador de red ve que hay una conexión, su duración y volumen aproximado (no el contenido).
* **Disponibilidad.** Un atacante en la red puede abrir conexiones basura (se descartan sin respuesta tras ≤8 s y se cierra la invitación tras 20 intentos) o cortar la conexión.
* **Doble capa.** Por defecto el archivo se envía como `.mcrypt` (cifrado con contraseña) **dentro** del canal cifrado. Así sigue protegido en el disco del receptor y
  el canal no es el único punto de fallo. Con «sin cifrar» solo está protegido en tránsito.
* **Chat.** Está autenticado y cifrado en tránsito, pero el otro extremo puede copiar o capturar lo que escribas; no hay borrado remoto ni «mensajes que desaparecen» garantizados.
* **No hay anonimato** ni resistencia a análisis de tráfico.

## 3. Superficie y decisiones de diseño
* Dependencia criptográfica única: `cryptography` (AES-GCM, scrypt, X25519, HKDF, HMAC). No hay criptografía casera.
* Sin red salvo en la sección/comando P2P. La detección de la IP local no envía paquetes (consulta la tabla de rutas con direcciones de documentación RFC 5737 / 3849).
* La GUI ejecuta scrypt, archivos y red en hilos de trabajo; el portapapeles solo se vacía si aún contiene lo que copió MailCrypt.

## 4. Informar de vulnerabilidades
Abre un aviso privado en el repositorio del proyecto o escribe al mantenedor antes de publicar detalles.
