"""
Conectividad sin configurar el router: servicio onion de Tor.

MailCrypt lanza **su propio** proceso `tor` (directorio temporal, sin puerto de control, solo en 127.0.0.1):
  * quien crea la invitación publica un servicio onion y la invitación lleva su dirección `.onion`;
  * quien la usa se conecta a esa dirección a través del proxy SOCKS5 de su Tor.
Ninguno abre puertos ni necesita IP pública, y ninguno ve la IP del otro. El cifrado y la autenticación de
MailCrypt (invitación + X25519 + AES-GCM) van por encima y no dependen de Tor.

No se instala ni se contacta ningún servicio de MailCrypt: la red Tor es una red de voluntarios.
"""

from __future__ import annotations

import atexit
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import weakref
from collections import deque
from pathlib import Path
from typing import Callable, Deque, List, Optional

from .p2p import P2PCancelled, P2PError

LogCb = Optional[Callable[[str], None]]

BOOTSTRAP_TIMEOUT = 180.0
ONION_CONNECT_TIMEOUT = 150.0  # el descriptor del servicio puede tardar en propagarse tras el arranque
ONION_SUFFIX = ".onion"
_ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")

INSTALL_HELP = (
    "No se encontró Tor. Instálalo: en Debian/Ubuntu `sudo apt install tor` (el paquete .deb de MailCrypt ya lo "
    "incluye); en Windows, el MailCrypt.exe oficial lo lleva incorporado; en otros casos, instala Tor y define la "
    "variable MAILCRYPT_TOR con la ruta del ejecutable."
)


_LIVE: "weakref.WeakSet[TorProcess]" = weakref.WeakSet()


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True  # existe pero no es nuestro (PermissionError) o no se puede saber
    return True


def cleanup_stale_dirs() -> None:
    """Borra directorios temporales de ejecuciones anteriores que murieron sin limpiar (solo POSIX)."""
    if sys.platform.startswith("win"):
        return
    for d in Path(tempfile.gettempdir()).glob("mailcrypt-tor-*"):
        try:
            if not d.is_dir() or d.stat().st_uid != os.getuid():
                continue
            m = re.search(r"__OwningControllerProcess (\d+)", (d / "torrc").read_text(encoding="utf-8"))
            if m is None or not _pid_alive(int(m.group(1))):
                shutil.rmtree(d, ignore_errors=True)
        except OSError:
            continue


@atexit.register
def _close_all_tor() -> None:
    """Red de seguridad: ningún Tor de MailCrypt sobrevive a una salida normal del programa."""
    for t in list(_LIVE):
        t.close()


class TorError(P2PError):
    """Tor no está disponible o no pudo arrancar/conectar."""


class TorNotFound(TorError):
    pass


def is_onion(address: str) -> bool:
    return bool(_ONION_RE.match(address.lower()))


# --------------------------------------------------------------------------- #
# Localizar el ejecutable
# --------------------------------------------------------------------------- #
def find_tor() -> Optional[Path]:
    """Busca tor: MAILCRYPT_TOR, el incluido con la aplicación, el PATH y rutas habituales."""
    exe = "tor.exe" if sys.platform.startswith("win") else "tor"
    candidates: List[Path] = []
    env = os.environ.get("MAILCRYPT_TOR")
    if env:
        candidates.append(Path(env))
    here = Path(__file__).resolve().parent
    bases = [here.parent / "tor", here / "tor", Path(getattr(sys, "_MEIPASS", here)) / "tor"]
    if getattr(sys, "frozen", False):
        bases.append(Path(sys.executable).resolve().parent / "tor")
    for base in bases:
        candidates += [base / exe, base / "tor" / exe]
    found = shutil.which(exe)
    if found:
        candidates.append(Path(found))
    if not sys.platform.startswith("win"):
        candidates += [Path(p) for p in ("/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/opt/homebrew/bin/tor",
                                         "/snap/bin/tor")]
    for c in candidates:
        try:
            if c.is_file() and os.access(c, os.X_OK):
                return c
        except OSError:
            continue
    return None


# --------------------------------------------------------------------------- #
# Proceso de Tor
# --------------------------------------------------------------------------- #
def build_torrc(workdir: Path, *, hs_dir: Optional[Path], hs_port: int, local_port: int, socks: bool,
                geoip: Optional[Path] = None, extra: str = "") -> str:
    lines = [
        f"DataDirectory {_q(workdir / 'data')}",
        "ControlPort 0",
        "AvoidDiskWrites 1",
        "Log notice stdout",
        "SafeLogging 1",
        "ClientOnly 1",
        # Tor se apaga solo si este proceso muere (incluso con kill -9): nunca queda un Tor huérfano
        f"__OwningControllerProcess {os.getpid()}",
        "SocksPort auto" if socks else "SocksPort 0",
    ]
    if hs_dir is not None:
        lines += [f"HiddenServiceDir {_q(hs_dir)}", f"HiddenServicePort {hs_port} 127.0.0.1:{local_port}"]
    if geoip is not None and geoip.is_file():
        lines.append(f"GeoIPFile {_q(geoip)}")
        g6 = geoip.with_name("geoip6")
        if g6.is_file():
            lines.append(f"GeoIPv6File {_q(g6)}")
    if extra:
        lines.append(extra)
    return "\n".join(lines) + "\n"


def _q(path: Path) -> str:
    # torrc: las rutas con espacios o barras invertidas se escriben entre comillas
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


class TorProcess:
    """Un proceso `tor` privado de esta sesión. Ciérralo con `close()` (o úsalo como gestor de contexto)."""

    def __init__(self, *, onion_port: Optional[int] = None, local_port: Optional[int] = None,
                 cancel: Optional[threading.Event] = None, log: LogCb = None, extra_torrc: str = "") -> None:
        self.onion_port, self.local_port = onion_port, local_port
        self.cancel = cancel or threading.Event()
        self._log = log or (lambda _m: None)
        self._extra = extra_torrc
        self._proc: Optional[subprocess.Popen] = None
        self._workdir: Optional[Path] = None
        self._lines: Deque[str] = deque(maxlen=40)
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._closed = False
        self.socks_port: Optional[int] = None
        self.onion: Optional[str] = None
        self.progress = 0

    # -- ciclo de vida --------------------------------------------------- #
    def start(self, timeout: float = BOOTSTRAP_TIMEOUT, wait_bootstrap: bool = True) -> "TorProcess":
        exe = find_tor()
        if exe is None:
            raise TorNotFound(INSTALL_HELP)
        cleanup_stale_dirs()
        self._workdir = Path(tempfile.mkdtemp(prefix="mailcrypt-tor-"))
        os.chmod(self._workdir, 0o700)
        hs_dir = None
        if self.onion_port is not None:
            hs_dir = self._workdir / "hs"
            hs_dir.mkdir(mode=0o700)
        geoip = exe.parent / "data" / "geoip"
        if not geoip.is_file():
            geoip = exe.parent.parent / "data" / "geoip"
        torrc = build_torrc(self._workdir, hs_dir=hs_dir, hs_port=self.onion_port or 0, local_port=self.local_port or 0,
                            socks=self.onion_port is None, geoip=geoip, extra=self._extra)
        (self._workdir / "torrc").write_text(torrc, encoding="utf-8")
        flags = 0
        if sys.platform.startswith("win"):
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            self._proc = subprocess.Popen(
                [str(exe), "-f", str(self._workdir / "torrc")],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace", creationflags=flags, cwd=str(self._workdir),
            )
        except OSError as exc:
            self.close()
            raise TorError(f"No se pudo ejecutar Tor ({exe}): {exc}") from exc
        _LIVE.add(self)
        threading.Thread(target=self._read_output, daemon=True).start()
        self._log("Iniciando Tor…")
        try:
            self._wait(timeout, wait_bootstrap)
            if hs_dir is not None:
                self.onion = self._read_hostname(hs_dir)
        except BaseException:
            self.close()
            raise
        return self

    def _read_output(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        for raw in self._proc.stdout:
            line = raw.rstrip()
            with self._lock:
                self._lines.append(line)
            # Con «SocksPort auto» Tor anuncia primero el puerto 0; el real sale en estas líneas
            m = re.search(r"Socks listener listening on port (\d+)", line) or re.search(
                r"Opened Socks listener connection \(ready\) on (?:\[[^\]]+\]|[\d.]+):(\d+)", line)
            if m and self.socks_port is None and int(m.group(1)) > 0:
                self.socks_port = int(m.group(1))
            m = re.search(r"Bootstrapped (\d+)%", line)
            if m:
                self.progress = int(m.group(1))
                self._log(f"Tor: {self.progress} % ({line.split(':', 1)[-1].strip()[:60]})")
                if self.progress >= 100:
                    self._ready.set()

    def _wait(self, timeout: float, wait_bootstrap: bool) -> None:
        deadline = time.monotonic() + timeout
        while True:
            if self.cancel.is_set():
                raise P2PCancelled("Cancelado mientras arrancaba Tor.")
            if self._proc is not None and self._proc.poll() is not None:
                tail = self._tail()
                hint = (" Si usas AppArmor o SELinux, puede estar bloqueando a Tor; revisa también los permisos de %s."
                        % tempfile.gettempdir()) if "denied" in tail.lower() else ""
                raise TorError("Tor se cerró al arrancar. " + tail + hint)
            if wait_bootstrap:
                if self._ready.is_set():
                    return
            elif (self.onion_port is not None) or self.socks_port is not None:
                return
            if time.monotonic() > deadline:
                raise TorError("Tor no consiguió conectarse a la red (¿sin Internet o red bloqueada?). " + self._tail())
            time.sleep(0.2)

    def _read_hostname(self, hs_dir: Path) -> str:
        path = hs_dir / "hostname"
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.cancel.is_set():
                raise P2PCancelled("Cancelado.")
            try:
                host = path.read_text(encoding="ascii").strip().lower()
            except OSError:
                time.sleep(0.2)
                continue
            if not is_onion(host):
                raise TorError("Tor generó una dirección onion con formato inesperado.")
            return host
        raise TorError("Tor no generó la dirección del servicio onion. " + self._tail())

    def _tail(self) -> str:
        with self._lock:
            lines = [ln for ln in self._lines if "[warn]" in ln or "[err]" in ln] or list(self._lines)[-3:]
        return "Último mensaje de Tor: " + " | ".join(ln.split("] ", 1)[-1] for ln in lines[-3:]) if lines else ""

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        proc = self._proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if self._workdir is not None:
            shutil.rmtree(self._workdir, ignore_errors=True)  # incluye la clave privada del servicio onion

    def __enter__(self) -> "TorProcess":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# --------------------------------------------------------------------------- #
# Cliente SOCKS5 (RFC 1928, sin autenticación, resolución remota del nombre)
# --------------------------------------------------------------------------- #
_SOCKS_ERRORS = {
    1: "fallo general del proxy",
    2: "conexión no permitida",
    3: "red inalcanzable",
    4: "el servicio onion no responde (¿sigue abierta la invitación en el otro equipo?)",
    5: "conexión rechazada",
    6: "TTL expirado",
    7: "comando no admitido",
    8: "tipo de dirección no admitido",
}
_SOCKS_ERRORS_TOR = {  # códigos extendidos de Tor
    0xF0: "descriptor del servicio onion no disponible",
    0xF1: "descriptor del servicio onion inválido",
    0xF2: "no se pudo contactar con el servicio onion",
    0xF3: "el servicio onion exige autenticación",
    0xF4: "autenticación del servicio onion incorrecta",
    0xF6: "dirección onion no válida",
    0xF7: "fallo al establecer el circuito hacia el servicio onion",
}


def socks5_connect(proxy_port: int, host: str, port: int, *, timeout: float = 60.0,
                   cancel: Optional[threading.Event] = None) -> socket.socket:
    """Abre un túnel TCP a host:port mediante un proxy SOCKS5 local. Lanza P2PError si falla."""
    raw = host.encode("ascii")
    if not (1 <= len(raw) <= 255):
        raise P2PError("Nombre de host no válido.")
    deadline = time.monotonic() + timeout
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    try:
        sock.settimeout(1.0)

        def read(n: int) -> bytes:
            buf = bytearray()
            while len(buf) < n:
                if cancel is not None and cancel.is_set():
                    raise P2PCancelled("Conexión cancelada.")
                if time.monotonic() > deadline:
                    raise P2PError("Tiempo de espera agotado conectando por Tor.")
                try:
                    part = sock.recv(n - len(buf))
                except socket.timeout:
                    continue
                if not part:
                    raise P2PError("El proxy de Tor cerró la conexión.")
                buf += part
            return bytes(buf)

        sock.sendall(b"\x05\x01\x00")
        if read(2) != b"\x05\x00":
            raise P2PError("El proxy de Tor rechazó el método de autenticación.")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(raw)]) + raw + struct.pack(">H", port))
        ver, rep, _rsv, atyp = read(4)
        if ver != 5:
            raise P2PError("Respuesta SOCKS inválida.")
        if rep != 0:
            reason = _SOCKS_ERRORS.get(rep) or _SOCKS_ERRORS_TOR.get(rep) or f"código {rep}"
            raise P2PError(f"No se pudo llegar a {host[:12]}…: {reason}.")
        skip = {1: 4, 4: 16}.get(atyp)
        if skip is None and atyp == 3:
            skip = read(1)[0]
        if skip is None:
            raise P2PError("Respuesta SOCKS inválida.")
        read(skip + 2)
        return sock
    except BaseException:
        sock.close()
        raise


def connect_onion(tor: "TorProcess", host: str, port: int, *, cancel: Optional[threading.Event] = None,
                  log: LogCb = None, timeout: Optional[float] = None) -> socket.socket:
    """Conecta a un servicio onion reintentando mientras su descriptor se propaga (hasta `timeout`)."""
    log = log or (lambda _m: None)
    if timeout is None:
        timeout = ONION_CONNECT_TIMEOUT
    if tor.socks_port is None:
        raise TorError("El proxy de Tor no está disponible.")
    deadline = time.monotonic() + timeout
    attempt, last = 0, "sin intentos"
    while True:
        if cancel is not None and cancel.is_set():
            raise P2PCancelled("Conexión cancelada.")
        attempt += 1
        log(f"Conectando con el servicio onion (intento {attempt})…")
        try:
            return socks5_connect(tor.socks_port, host, port, timeout=min(60.0, max(5.0, deadline - time.monotonic())),
                                  cancel=cancel)
        except P2PCancelled:
            raise
        except (P2PError, OSError) as exc:
            last = str(exc)
        if time.monotonic() + 3 > deadline:
            raise P2PError(f"No se pudo conectar por Tor tras {attempt} intento(s). {last}")
        for _ in range(10):  # espera 3 s comprobando la cancelación
            if cancel is not None and cancel.is_set():
                raise P2PCancelled("Conexión cancelada.")
            time.sleep(0.3)
