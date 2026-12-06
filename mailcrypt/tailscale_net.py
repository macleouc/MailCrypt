"""
Integración opcional con Tailscale (VPN de malla): estado, activación y comprobación de la IP.

MailCrypt no implementa ninguna VPN ni toca la configuración de red: solo usa la CLI oficial de Tailscale
(`tailscale status --json`, `up`, `down`) con argumentos fijos y sin shell. Con Tailscale activo, quien crea la
invitación puede escuchar únicamente en su IP de Tailscale (100.x.y.z) y anunciarla, de modo que el puerto no queda
expuesto ni a la red local ni a Internet.
"""

from __future__ import annotations

import getpass
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Tuple
from urllib.parse import urlparse

from .p2p import P2PCancelled, P2PError

LogCb = Optional[Callable[[str], None]]

_TS_V4 = ipaddress.ip_network("100.64.0.0/10")  # rango CGNAT que Tailscale reserva para sus nodos
_TS_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")

INSTALL_HELP = (
    "No se encontró Tailscale. Instálalo desde https://tailscale.com/download (en Linux: "
    "`curl -fsSL https://tailscale.com/install.sh | sh`) y vuelve a intentarlo."
)
OPERATOR_HELP = (
    "Tailscale necesita permiso para que tu usuario lo controle y no se pudo pedir de forma gráfica. Ejecuta una sola "
    "vez en una terminal: `sudo tailscale set --operator=$USER` y vuelve a intentarlo."
)
DAEMON_HELP = (
    "El servicio de Tailscale no está en marcha. En Linux: `sudo systemctl enable --now tailscaled`; en Windows/macOS, "
    "abre la aplicación de Tailscale."
)


class TailscaleError(P2PError):
    """Tailscale no está disponible o la orden falló."""


@dataclass(frozen=True)
class TsStatus:
    installed: bool
    state: str = "unknown"  # not_installed | stopped | needs_login | starting | running | unknown
    ips: Tuple[str, ...] = ()
    dns_name: str = ""
    hostname: str = ""
    auth_url: str = ""
    error: str = ""

    @property
    def running(self) -> bool:
        return self.state == "running" and self.ip4 is not None

    @property
    def ip4(self) -> Optional[str]:
        for ip in self.ips:
            if ":" not in ip:
                return ip
        return None

    @property
    def summary(self) -> str:
        if not self.installed:
            return "Tailscale no está instalado"
        if self.state == "running":
            name = f" · {self.dns_name}" if self.dns_name else ""
            return f"Conectado · {self.ip4 or 'sin IP'}{name}"
        return {
            "stopped": "Instalado, pero desactivado",
            "needs_login": "Falta iniciar sesión",
            "starting": "Iniciando…",
        }.get(self.state, self.error or "Estado desconocido")


# --------------------------------------------------------------------------- #
def is_tailscale_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    return ip in (_TS_V4 if ip.version == 4 else _TS_V6)


def safe_auth_url(url: str) -> bool:
    """Solo se abre en el navegador una URL https de tailscale.com (el inicio de sesión oficial)."""
    try:
        p = urlparse(url)
    except ValueError:
        return False
    host = (p.hostname or "").lower()
    return p.scheme == "https" and (host == "tailscale.com" or host.endswith(".tailscale.com")) and not p.username


def can_bind(ip: str) -> bool:
    """Comprueba que esta IP es de una interfaz local (se puede escuchar en ella)."""
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.bind((ip, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def find_tailscale() -> Optional[Path]:
    cands: List[Path] = []
    env = os.environ.get("MAILCRYPT_TAILSCALE")
    if env:
        cands.append(Path(env))
    exe = "tailscale.exe" if sys.platform.startswith("win") else "tailscale"
    found = shutil.which(exe)
    if found:
        cands.append(Path(found))
    if sys.platform.startswith("win"):
        for var in ("ProgramFiles", "ProgramFiles(x86)"):
            base = os.environ.get(var)
            if base:
                cands.append(Path(base) / "Tailscale" / "tailscale.exe")
    elif sys.platform == "darwin":
        cands.append(Path("/Applications/Tailscale.app/Contents/MacOS/Tailscale"))
    else:
        cands += [Path("/usr/bin/tailscale"), Path("/usr/local/bin/tailscale"), Path("/snap/bin/tailscale")]
    for c in cands:
        try:
            if c.is_file() and os.access(c, os.X_OK):
                return c
        except OSError:
            continue
    return None


def _flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform.startswith("win") else 0


def _explain(output: str) -> str:
    low = output.lower()
    if "access denied" in low or "operator" in low or "permission denied" in low:
        return OPERATOR_HELP
    if "failed to connect to local tailscale" in low or ("tailscaled" in low and "running" in low):
        return DAEMON_HELP
    return output.strip().splitlines()[-1][:300] if output.strip() else "error desconocido"


# --------------------------------------------------------------------------- #
def status(timeout: float = 8.0) -> TsStatus:
    exe = find_tailscale()
    if exe is None:
        return TsStatus(installed=False, state="not_installed", error=INSTALL_HELP)
    try:
        r = subprocess.run([str(exe), "status", "--json"], capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, stdin=subprocess.DEVNULL, creationflags=_flags())
    except (OSError, subprocess.TimeoutExpired) as exc:
        return TsStatus(installed=True, error=f"No se pudo consultar Tailscale: {exc}")
    try:
        data = json.loads(r.stdout)
        if not isinstance(data, dict):
            raise ValueError
    except ValueError:
        return TsStatus(installed=True, state="stopped" if "stopped" in (r.stdout + r.stderr).lower() else "unknown",
                        error=_explain(r.stderr or r.stdout))
    backend = str(data.get("BackendState", ""))
    state = {"Running": "running", "NeedsLogin": "needs_login", "NeedsMachineAuth": "needs_login",
             "Stopped": "stopped", "Starting": "starting", "NoState": "stopped"}.get(backend, "unknown")
    me = data.get("Self") if isinstance(data.get("Self"), dict) else {}
    raw_ips = me.get("TailscaleIPs") or data.get("TailscaleIPs") or []
    ips = tuple(ip for ip in raw_ips if isinstance(ip, str) and is_tailscale_ip(ip))
    ips = tuple(sorted(ips, key=lambda x: ":" in x))  # IPv4 primero
    return TsStatus(
        installed=True, state=state, ips=ips,
        dns_name=str(me.get("DNSName", "")).rstrip("."), hostname=str(me.get("HostName", "")),
        auth_url=str(data.get("AuthURL", "")) if safe_auth_url(str(data.get("AuthURL", ""))) else "",
    )


_URL_RE = re.compile(r"https://\S+")


_USER_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$")


def find_pkexec() -> Optional[str]:
    """Ventana gráfica de contraseña del sistema (polkit). Solo Linux."""
    if not sys.platform.startswith("linux"):
        return None
    env = os.environ.get("MAILCRYPT_PKEXEC")
    if env:
        return env if os.access(env, os.X_OK) else None
    return shutil.which("pkexec")


def _elevate(args: List[str], cancel: Optional[threading.Event], timeout: float = 120.0) -> Tuple[int, str]:
    """Ejecuta una orden fija con privilegios mediante pkexec (pide la contraseña en una ventana del sistema)."""
    pk = find_pkexec()
    if pk is None:
        return 127, "pkexec no disponible"
    proc = subprocess.Popen([pk] + args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding="utf-8", errors="replace")
    deadline = time.monotonic() + timeout
    try:
        while proc.poll() is None:
            if cancel is not None and cancel.is_set():
                raise P2PCancelled("Cancelado.")
            if time.monotonic() > deadline:
                raise TailscaleError("No se concedió el permiso a tiempo.")
            time.sleep(0.2)
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
        raise
    out = proc.stdout.read() if proc.stdout else ""
    return proc.returncode, out


def grant_access(cancel: Optional[threading.Event] = None, log: LogCb = None) -> bool:
    """Permite a tu usuario controlar Tailscale sin sudo (una sola vez), con ventana gráfica de contraseña."""
    exe = find_tailscale()
    user = getpass.getuser()
    if exe is None or not _USER_RE.match(user):
        return False
    (log or (lambda _m: None))("Se pide permiso de administrador (una sola vez)…")
    code, _ = _elevate([str(exe), "set", f"--operator={user}"], cancel)
    return code == 0


def start_daemon(cancel: Optional[threading.Event] = None, log: LogCb = None) -> bool:
    """Arranca el servicio de Tailscale (Linux con systemd) con ventana gráfica de contraseña."""
    if not shutil.which("systemctl"):
        return False
    (log or (lambda _m: None))("Se pide permiso de administrador para iniciar el servicio de Tailscale…")
    code, _ = _elevate([shutil.which("systemctl") or "systemctl", "enable", "--now", "tailscaled"], cancel)
    return code == 0


def up(*, cancel: Optional[threading.Event] = None, on_auth_url: Optional[Callable[[str], None]] = None,
       log: LogCb = None, timeout: float = 180.0) -> TsStatus:
    """Activa Tailscale. Si faltan permisos o el servicio está parado, los resuelve con la ventana de contraseña del
    sistema (sin terminal); solo si no hay forma gráfica, devuelve las instrucciones."""
    log = log or (lambda _m: None)
    if find_tailscale() is not None and status().error and "systemctl" in status().error:
        if start_daemon(cancel, log):
            time.sleep(1.5)
    try:
        return _up_once(cancel=cancel, on_auth_url=on_auth_url, log=log, timeout=timeout)
    except TailscaleError as exc:
        if str(exc) == OPERATOR_HELP and grant_access(cancel, log):
            return _up_once(cancel=cancel, on_auth_url=on_auth_url, log=log, timeout=timeout)
        raise


def _up_once(*, cancel: Optional[threading.Event] = None, on_auth_url: Optional[Callable[[str], None]] = None,
             log: LogCb = None, timeout: float = 180.0) -> TsStatus:
    log = log or (lambda _m: None)
    exe = find_tailscale()
    if exe is None:
        raise TailscaleError(INSTALL_HELP)
    cur = status()
    if cur.running:
        return cur
    log("Activando Tailscale…")
    proc = subprocess.Popen([str(exe), "up"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding="utf-8", errors="replace", creationflags=_flags())
    lines: List[str] = []
    announced = set()

    def reader() -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            lines.append(raw.rstrip())
            for url in _URL_RE.findall(raw):
                url = url.rstrip(".,;)")
                if url not in announced and safe_auth_url(url):
                    announced.add(url)
                    if on_auth_url:
                        on_auth_url(url)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    deadline = time.monotonic() + timeout
    try:
        while proc.poll() is None:
            if cancel is not None and cancel.is_set():
                raise P2PCancelled("Activación de Tailscale cancelada.")
            if time.monotonic() > deadline:
                raise TailscaleError("Tailscale no terminó de activarse a tiempo (¿falta iniciar sesión en el navegador?).")
            time.sleep(0.2)
        t.join(2)
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        raise
    if proc.returncode != 0:
        raise TailscaleError(_explain("\n".join(lines)))
    for _ in range(25):  # la IP puede tardar un instante en aparecer
        st = status()
        if st.running:
            return st
        time.sleep(0.4)
    return status()


def down(_retry: bool = True) -> None:
    exe = find_tailscale()
    if exe is None:
        raise TailscaleError(INSTALL_HELP)
    r = subprocess.run([str(exe), "down"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                       stdin=subprocess.DEVNULL, creationflags=_flags())
    if r.returncode != 0:
        msg = _explain(r.stderr + r.stdout)
        if msg == OPERATOR_HELP and _retry and grant_access():
            return down(_retry=False)
        raise TailscaleError(msg)


def require_running() -> TsStatus:
    """Para anfitriones: estado actual, o TailscaleError con instrucciones si no se puede usar."""
    st = status()
    if not st.installed:
        raise TailscaleError(INSTALL_HELP)
    if not st.running:
        raise TailscaleError(f"Tailscale no está activo ({st.summary.lower()}). Actívalo primero.")
    if not can_bind(st.ip4 or ""):
        raise TailscaleError(f"La IP de Tailscale {st.ip4} no está disponible en este equipo. Reinicia Tailscale.")
    return st
