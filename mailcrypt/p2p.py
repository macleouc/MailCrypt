"""
Transferencia P2P directa de archivos para MailCrypt v3.

Principios:
  * SIN SERVIDOR: una de las dos partes escucha en un puerto TCP y la otra se conecta
    directamente. No hay relays, trackers, STUN ni servicios de terceros.
  * CONEXIÓN POR INVITACIÓN: quien escucha genera una invitación de un solo uso (dirección(es),
    puerto, secreto de 256 bits y caducidad). Quien no la conoce no puede ni completar el
    protocolo de enlace.
  * Apretón de manos con X25519 efímero (secreto hacia adelante) autenticado con el secreto de
    la invitación (HMAC) y claves de sesión derivadas con HKDF-SHA256 (una por sentido).
  * Canal de registros AES-256-GCM con nonce de contador, longitud acotada y detección de
    manipulación, reordenación o repetición.
  * Código de verificación (SAS) de 6 dígitos opcional para detectar una invitación filtrada.

Limitación honesta: sin servidor no hay "hole punching". La parte que escucha debe ser
alcanzable (misma red local, VPN/overlay como WireGuard o Tailscale, IPv6 directo o un puerto
redirigido en el router).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import socket
import queue
import struct
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable, Dict, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .core import DEFAULT_MAX_FILE_SIZE, CryptoMailError, commit_file, sanitize_filename

# --------------------------------------------------------------------------- #
# Constantes
# --------------------------------------------------------------------------- #
PROTO_MAGIC = b"MCP2P\x01"
TOKEN_SIZE = 32
DEFAULT_TTL = 600  # segundos de validez de la invitación
HANDSHAKE_TIMEOUT = 8.0
TOR_HANDSHAKE_TIMEOUT = 40.0  # por Tor la latencia es mucho mayor
IDLE_TIMEOUT = 60.0
DECISION_TIMEOUT = 300.0  # tiempo para que el receptor acepte/rechace una oferta
MAX_FAILED_ATTEMPTS = 20
CHUNK = 64 * 1024
MAX_FRAME_CT = 1 + CHUNK + 16 + 1024
MAX_FILES = 1000

T_HELLO, T_OFFER, T_ACCEPT, T_REJECT, T_DATA, T_END, T_RESULT, T_DONE, T_ERROR, T_CANCEL = range(1, 11)
T_CONFIRM = 11  # confirmación de clave: el cliente demuestra que posee su clave privada efímera
T_CHAT, T_PING, T_BYE = 12, 13, 14
SESSION_PROTO = 2
PING_INTERVAL = 20.0  # keepalive
LIVENESS_TIMEOUT = 75.0  # sin ninguna trama en este tiempo, la sesión se da por perdida
MAX_CHAT_CHARS = 4000
MAX_PENDING_OFFERS = 20
MAX_ALIAS = 40

LogCb = Optional[Callable[[str], None]]
ProgressCb = Optional[Callable[[str, int, int], None]]  # nombre, hecho, total


class P2PError(Exception):
    """Error de la capa P2P (red, protocolo o autenticación)."""


class P2PAuthError(P2PError):
    """La otra parte no demostró conocer la invitación."""


class P2PCancelled(P2PError):
    """Operación cancelada por el usuario."""


# --------------------------------------------------------------------------- #
# Invitación
# --------------------------------------------------------------------------- #
_INV_MAGIC = b"MCIN\x01"
_INV_PREFIX = "MC1"


@dataclass(frozen=True)
class Invitation:
    token: bytes
    port: int
    addresses: Tuple[str, ...]
    expires_at: int

    @property
    def expired(self) -> bool:
        return time.time() > self.expires_at

    def encode(self) -> str:
        body = _INV_MAGIC + struct.pack(">QH", self.expires_at, self.port) + self.token
        body += bytes([len(self.addresses)])
        for addr in self.addresses:
            try:
                ip = ipaddress.ip_address(addr)
                body += (b"\x04" if ip.version == 4 else b"\x06") + ip.packed
            except ValueError:
                raw = addr.encode("ascii")
                if not (1 <= len(raw) <= 100):
                    raise P2PError(f"Dirección no válida: {addr!r}")
                body += b"\x00" + bytes([len(raw)]) + raw
        body += hashlib.sha256(body).digest()[:4]
        text = base64.b32encode(body).decode("ascii").rstrip("=")
        groups = [text[i : i + 6] for i in range(0, len(text), 6)]
        return _INV_PREFIX + "-" + "-".join(groups)

    @classmethod
    def decode(cls, text: str) -> "Invitation":
        cleaned = "".join(text.split()).replace("-", "").upper()
        if cleaned.startswith(_INV_PREFIX):
            cleaned = cleaned[len(_INV_PREFIX) :]
        else:
            raise P2PError("La invitación no tiene el formato esperado (debe empezar por MC1-).")
        try:
            raw = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
        except (binascii.Error, ValueError) as exc:
            raise P2PError("Invitación corrupta: caracteres no válidos.") from exc
        if len(raw) < len(_INV_MAGIC) + 8 + 2 + TOKEN_SIZE + 1 + 4 or not raw.startswith(_INV_MAGIC):
            raise P2PError("Invitación corrupta o de otra versión.")
        body, crc = raw[:-4], raw[-4:]
        if hashlib.sha256(body).digest()[:4] != crc:
            raise P2PError("Invitación corrupta (la suma de comprobación no coincide). ¿Falta algún carácter?")
        pos = len(_INV_MAGIC)
        expires_at, port = struct.unpack(">QH", body[pos : pos + 10])
        pos += 10
        token = body[pos : pos + TOKEN_SIZE]
        pos += TOKEN_SIZE
        count = body[pos]
        pos += 1
        addrs: List[str] = []
        try:
            for _ in range(count):
                kind = body[pos]
                pos += 1
                if kind == 4:
                    addrs.append(str(ipaddress.IPv4Address(body[pos : pos + 4])))
                    pos += 4
                elif kind == 6:
                    addrs.append(str(ipaddress.IPv6Address(body[pos : pos + 16])))
                    pos += 16
                elif kind == 0:
                    n = body[pos]
                    addrs.append(body[pos + 1 : pos + 1 + n].decode("ascii"))
                    pos += 1 + n
                else:
                    raise P2PError("Invitación con tipo de dirección desconocido.")
        except (IndexError, UnicodeDecodeError, ValueError) as exc:
            raise P2PError("Invitación corrupta.") from exc
        if not addrs or port == 0:
            raise P2PError("La invitación no contiene dirección o puerto.")
        return cls(token=token, port=port, addresses=tuple(addrs), expires_at=expires_at)


def detect_local_addresses() -> List[str]:
    """
    Direcciones locales útiles para la invitación, sin enviar nada a Internet
    (conectar un socket UDP solo consulta la tabla de rutas; 192.0.2.1 y 2001:db8::1 son
    direcciones de documentación que nunca se enrutan).
    """
    found: List[str] = []

    def add(raw: str) -> None:
        raw = raw.split("%")[0]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return
        if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
            return
        if str(ip) not in found:
            found.append(str(ip))

    for family, probe in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((probe, 9))
                add(s.getsockname()[0])
        except OSError:
            pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            add(str(info[4][0]))
    except OSError:
        pass
    return found[:6]


# --------------------------------------------------------------------------- #
# Canal seguro
# --------------------------------------------------------------------------- #
def _psk(token: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, None, b"MailCrypt-P2P-v1 psk").derive(token)


def _mac(psk: bytes, data: bytes) -> bytes:
    return hmac.new(psk, data, hashlib.sha256).digest()


def _pub_bytes(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _session_keys(priv: X25519PrivateKey, peer_pub: bytes, psk: bytes, transcript: bytes) -> Tuple[bytes, bytes, str]:
    try:
        shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    except ValueError as exc:
        raise P2PAuthError("Clave pública del otro extremo no válida.") from exc
    okm = HKDF(hashes.SHA256(), 68, psk, b"MailCrypt-P2P-v1 keys" + transcript).derive(shared)
    sas_num = int.from_bytes(okm[64:68], "big") % 1_000_000
    return okm[:32], okm[32:64], f"{sas_num:06d}"


class SecureChannel:
    """Canal autenticado y cifrado sobre TCP. `send` admite varios hilos; `recv` un único hilo lector."""

    def __init__(
        self,
        sock: socket.socket,
        send_key: bytes,
        recv_key: bytes,
        sas: str,
        peer: str,
        cancel: Optional[threading.Event] = None,
    ) -> None:
        self._sock = sock
        self._tx, self._rx = AESGCM(send_key), AESGCM(recv_key)
        self._tx_n = self._rx_n = 0
        self._send_lock = threading.Lock()
        self.sas = f"{sas[:3]} {sas[3:]}"
        self.peer = peer
        self.cancel = cancel or threading.Event()
        self._closers: List[Callable[[], None]] = []
        self._sock.settimeout(1.0)

    # -- bajo nivel ------------------------------------------------------- #
    def _recv_exact(self, n: int, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        buf = bytearray()
        while len(buf) < n:
            if self.cancel.is_set():
                raise P2PCancelled("Operación cancelada.")
            if time.monotonic() > deadline:
                raise P2PError("Tiempo de espera agotado esperando al otro extremo.")
            try:
                part = self._sock.recv(n - len(buf))
            except socket.timeout:
                continue
            except OSError as exc:
                raise P2PError(f"Error de red: {exc}") from exc
            if not part:
                raise P2PError("El otro extremo cerró la conexión.")
            buf += part
        return bytes(buf)

    def _send_all(self, data: bytes) -> None:
        view, deadline = memoryview(data), time.monotonic() + IDLE_TIMEOUT
        while view:
            if self.cancel.is_set():
                raise P2PCancelled("Operación cancelada.")
            try:
                n = self._sock.send(view)
            except socket.timeout:
                if time.monotonic() > deadline:
                    raise P2PError("Tiempo de espera agotado enviando datos.")
                continue
            except OSError as exc:
                raise P2PError(f"Error de red: {exc}") from exc
            view = view[n:]

    def send(self, mtype: int, payload: bytes = b"") -> None:
        """Seguro desde varios hilos: el contador de nonce y el envío del registro son atómicos."""
        if self.cancel.is_set():
            raise P2PCancelled("Operación cancelada.")
        if len(payload) > CHUNK:
            raise P2PError("Mensaje demasiado grande.")
        with self._send_lock:
            nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", self._tx_n)
            ct = self._tx.encrypt(nonce, bytes([mtype]) + payload, None)
            self._tx_n += 1
            self._send_all(struct.pack(">I", len(ct)) + ct)

    def recv(self, timeout: float = IDLE_TIMEOUT) -> Tuple[int, bytes]:
        (n,) = struct.unpack(">I", self._recv_exact(4, timeout))
        if not (17 <= n <= MAX_FRAME_CT):
            raise P2PError("Mensaje con longitud inválida: protocolo corrupto.")
        ct = self._recv_exact(n, IDLE_TIMEOUT)
        nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", self._rx_n)
        try:
            pt = self._rx.decrypt(nonce, ct, None)
        except InvalidTag as exc:
            raise P2PError("Mensaje alterado o fuera de orden: se cierra la conexión.") from exc
        self._rx_n += 1
        return pt[0], pt[1:]

    def attach(self, closer: Callable[[], None]) -> None:
        """Registra algo que debe cerrarse junto con el canal (por ejemplo, el proceso de Tor)."""
        self._closers.append(closer)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass
        closers, self._closers = self._closers, []
        for fn in closers:
            try:
                fn()
            except Exception:  # noqa: BLE001 - cerrar nunca debe fallar
                pass

    def __enter__(self) -> "SecureChannel":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _raw_recv_exact(sock: socket.socket, n: int, timeout: float, cancel: Optional[threading.Event]) -> bytes:
    deadline = time.monotonic() + timeout
    buf = bytearray()
    sock.settimeout(0.5)
    while len(buf) < n:
        if cancel is not None and cancel.is_set():
            raise P2PCancelled("Operación cancelada.")
        if time.monotonic() > deadline:
            raise P2PError("Tiempo de espera agotado en el apretón de manos.")
        try:
            part = sock.recv(n - len(buf))
        except socket.timeout:
            continue
        if not part:
            raise P2PError("El otro extremo cerró la conexión durante el apretón de manos.")
        buf += part
    return bytes(buf)


def _client_handshake(sock: socket.socket, token: bytes, cancel: Optional[threading.Event],
                      timeout: float = HANDSHAKE_TIMEOUT) -> SecureChannel:
    psk = _psk(token)
    priv = X25519PrivateKey.generate()
    cpub, cnonce = _pub_bytes(priv), os.urandom(16)
    sock.settimeout(timeout)
    sock.sendall(PROTO_MAGIC + cpub + cnonce + _mac(psk, b"C" + cpub + cnonce))
    try:
        resp = _raw_recv_exact(sock, 80, timeout, cancel)
    except P2PError as exc:
        raise P2PAuthError(
            "El otro extremo cerró la conexión: invitación inválida, caducada o ya utilizada."
        ) from exc
    spub, snonce, smac = resp[:32], resp[32:48], resp[48:80]
    transcript = hashlib.sha256(PROTO_MAGIC + cpub + cnonce + spub + snonce).digest()
    if not hmac.compare_digest(smac, _mac(psk, b"S" + transcript)):
        raise P2PAuthError("El otro extremo no demostró conocer la invitación. Conexión rechazada.")
    c2s, s2c, sas = _session_keys(priv, spub, psk, transcript)
    chan = SecureChannel(sock, c2s, s2c, sas, _peer_name(sock), cancel)
    chan.send(T_CONFIRM)
    return chan


def _server_handshake(sock: socket.socket, token: bytes, cancel: Optional[threading.Event],
                      timeout: float = HANDSHAKE_TIMEOUT) -> SecureChannel:
    psk = _psk(token)
    msg = _raw_recv_exact(sock, len(PROTO_MAGIC) + 32 + 16 + 32, timeout, cancel)
    if not msg.startswith(PROTO_MAGIC):
        raise P2PAuthError("Protocolo desconocido.")
    cpub, cnonce, cmac = msg[6:38], msg[38:54], msg[54:86]
    # Se verifica ANTES de responder nada: quien no conoce la invitación no obtiene ni un byte.
    if not hmac.compare_digest(cmac, _mac(psk, b"C" + cpub + cnonce)):
        raise P2PAuthError("Intento de conexión sin invitación válida.")
    priv = X25519PrivateKey.generate()
    spub, snonce = _pub_bytes(priv), os.urandom(16)
    transcript = hashlib.sha256(PROTO_MAGIC + cpub + cnonce + spub + snonce).digest()
    sock.sendall(spub + snonce + _mac(psk, b"S" + transcript))
    c2s, s2c, sas = _session_keys(priv, cpub, psk, transcript)
    chan = SecureChannel(sock, s2c, c2s, sas, _peer_name(sock), cancel)
    # Confirmación de clave ANTES de consumir la invitación: un «hello» repetido por un tercero
    # (que no posee la clave privada efímera) no puede agotarla.
    try:
        mtype, _ = chan.recv(timeout=timeout)
    except P2PCancelled:
        raise
    except P2PError as exc:
        raise P2PAuthError(f"Sin confirmación de clave: {exc}") from exc
    if mtype != T_CONFIRM:
        raise P2PAuthError("Confirmación de clave incorrecta.")
    return chan


def _peer_name(sock: socket.socket) -> str:
    try:
        host, port = sock.getpeername()[:2]
        return f"{host}:{port}"
    except OSError:
        return "?"


# --------------------------------------------------------------------------- #
# Anfitrión (escucha) y cliente (se conecta)
# --------------------------------------------------------------------------- #
class P2PHost:
    """Escucha una única conexión autenticada por invitación. La invitación es de un solo uso."""

    def __init__(
        self,
        *,
        bind_address: str = "",
        port: int = 0,
        advertise: Optional[Sequence[str]] = None,
        ttl: int = DEFAULT_TTL,
        cancel: Optional[threading.Event] = None,
        log: LogCb = None,
        onion: bool = False,
    ) -> None:
        """
        onion=True: no se abre ningún puerto hacia fuera. Se escucha solo en 127.0.0.1 y un Tor propio publica un
        servicio onion hacia ese puerto; la invitación lleva la dirección .onion (no hace falta tocar el router).
        """
        self.cancel = cancel or threading.Event()
        self._log = log or (lambda _m: None)
        self._tor = None
        self._tor_handed_over = False
        self._hs_timeout = TOR_HANDSHAKE_TIMEOUT if onion else HANDSHAKE_TIMEOUT
        self._sock = self._listen("127.0.0.1" if onion else bind_address, port)
        real_port = self._sock.getsockname()[1]
        if onion:
            from . import tor_net  # import tardío: tor_net depende de este módulo

            try:
                self._tor = tor_net.TorProcess(
                    onion_port=real_port, local_port=real_port, cancel=self.cancel, log=self._log
                ).start()
            except BaseException:
                self._sock.close()
                raise
            addresses: Tuple[str, ...] = (self._tor.onion,)
        else:
            addresses = tuple(advertise) if advertise else tuple(detect_local_addresses())
        if not addresses:
            self._sock.close()
            raise P2PError(
                "No se pudo detectar ninguna dirección local. Indica una con la opción de dirección."
            )
        self.invitation = Invitation(
            token=os.urandom(TOKEN_SIZE),
            port=real_port,
            addresses=addresses,
            expires_at=int(time.time()) + int(ttl),
        )

    @staticmethod
    def _listen(bind_address: str, port: int) -> socket.socket:
        families = []
        if bind_address:
            families.append(socket.AF_INET6 if ":" in bind_address else socket.AF_INET)
        else:
            families = [socket.AF_INET6, socket.AF_INET]  # doble pila si es posible
        last: Optional[Exception] = None
        for fam in families:
            s: Optional[socket.socket] = None
            try:
                s = socket.socket(fam, socket.SOCK_STREAM)  # puede fallar si IPv6 está desactivado
                if fam == socket.AF_INET6 and not bind_address:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                host = bind_address or ("::" if fam == socket.AF_INET6 else "0.0.0.0")
                s.bind((host, port))
                s.listen(4)
                s.settimeout(0.5)
                return s
            except OSError as exc:
                last = exc
                if s is not None:
                    s.close()
        raise P2PError(f"No se pudo abrir el puerto de escucha: {last}")

    @property
    def invitation_text(self) -> str:
        return self.invitation.encode()

    def wait_for_peer(self) -> SecureChannel:
        """Bloquea hasta que un par con la invitación correcta se conecte (o caduque/cancele)."""
        failures = 0
        while True:
            if self.cancel.is_set():
                raise P2PCancelled("Espera cancelada.")
            if self.invitation.expired:
                raise P2PError("La invitación ha caducado sin que nadie se conectara.")
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                raise P2PError(f"Error de red: {exc}") from exc
            try:
                chan = _server_handshake(conn, self.invitation.token, self.cancel, self._hs_timeout)
            except P2PCancelled:
                conn.close()
                raise
            except (P2PError, OSError) as exc:
                conn.close()
                failures += 1
                self._log(f"Conexión rechazada desde {addr[0]}: {exc}")
                if failures >= MAX_FAILED_ATTEMPTS:
                    raise P2PError("Demasiados intentos fallidos: se cierra la invitación.") from exc
                continue
            self.close_listener()  # un solo uso
            if self._tor is not None:
                chan.peer = "cliente por Tor (IP oculta)"
                chan.attach(self._tor.close)  # el circuito vive en este proceso: se cierra con el canal
                self._tor_handed_over = True
            return chan

    def close_listener(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def close(self) -> None:
        """Cierra el puerto de escucha. Si hubo conexión, Tor sigue vivo hasta que se cierre el canal."""
        self.close_listener()
        if self._tor is not None and not self._tor_handed_over:
            self._tor.close()

    def __enter__(self) -> "P2PHost":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def connect(
    invitation: Invitation,
    *,
    timeout: float = 8.0,
    host_override: Optional[str] = None,
    cancel: Optional[threading.Event] = None,
    log: LogCb = None,
) -> SecureChannel:
    """
    Se conecta al anfitrión descrito en la invitación. Las direcciones IP/nombres se prueban en directo; si la
    invitación lleva una dirección .onion, se arranca un Tor propio y se conecta a través de él.
    """
    from . import tor_net  # import tardío: tor_net depende de este módulo

    log = log or (lambda _m: None)
    if invitation.expired:
        raise P2PError("La invitación ha caducado. Pide una nueva.")
    candidates = [host_override] if host_override else list(invitation.addresses)
    candidates.sort(key=lambda a: tor_net.is_onion(a))  # primero las directas, al final Tor
    errors: List[str] = []
    auth_failed = False
    tor_missing: Optional[Exception] = None
    for addr in candidates:
        if cancel is not None and cancel.is_set():
            raise P2PCancelled("Conexión cancelada.")
        if tor_net.is_onion(addr):
            tor = None
            try:
                tor = tor_net.TorProcess(cancel=cancel, log=log).start()
                sock = tor_net.connect_onion(tor, addr, invitation.port, cancel=cancel, log=log)
                log("Circuito de Tor establecido; verificando la invitación…")
                chan = _client_handshake(sock, invitation.token, cancel, TOR_HANDSHAKE_TIMEOUT)
                chan.peer = "servicio onion"
                chan.attach(tor.close)
                return chan
            except P2PCancelled:
                if tor is not None:
                    tor.close()
                raise
            except tor_net.TorNotFound as exc:
                tor_missing = exc
                errors.append(str(exc))
            except (P2PError, OSError) as exc:
                if tor is not None:
                    tor.close()
                auth_failed = auth_failed or isinstance(exc, P2PAuthError)
                errors.append(f"{addr[:12]}…: {exc}")
            continue
        log(f"Conectando con {addr}:{invitation.port} ...")
        try:
            sock = socket.create_connection((addr, invitation.port), timeout=timeout)
        except OSError as exc:
            errors.append(f"{addr}: {exc}")
            continue
        try:
            return _client_handshake(sock, invitation.token, cancel)
        except P2PCancelled:
            sock.close()
            raise
        except (P2PError, OSError) as exc:
            sock.close()
            auth_failed = auth_failed or isinstance(exc, P2PAuthError)
            errors.append(f"{addr}: {exc}")
    if tor_missing is not None and len(errors) == 1:
        raise tor_missing
    message = "No se pudo conectar. " + " | ".join(errors)
    raise (P2PAuthError if auth_failed else P2PError)(message)


# --------------------------------------------------------------------------- #
# Sesión persistente: chat + transferencias bidireccionales sobre un canal
# --------------------------------------------------------------------------- #
def _jdump(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _jload(data: bytes) -> dict:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise P2PError("Mensaje de control corrupto.") from exc
    if not isinstance(obj, dict):
        raise P2PError("Mensaje de control inválido.")
    return obj


def _is_id(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**32


@dataclass
class _In:
    id: int
    name: str
    size: int
    state: str = "pending"  # pending | receiving
    got: int = 0
    sha: "hashlib._Hash" = field(default_factory=hashlib.sha256)
    fh: Optional[BinaryIO] = None
    tmp: Optional[Path] = None
    dest: Optional[Path] = None
    last_emit: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)  # serializa escritura/cierre del archivo


@dataclass
class _Out:
    id: int
    path: Path
    name: str
    size: int
    accepted: Optional[bool] = None
    reason: str = ""
    started: bool = False
    decision: threading.Event = field(default_factory=threading.Event)
    result: threading.Event = field(default_factory=threading.Event)
    result_ok: bool = False
    result_msg: str = ""
    cancel: threading.Event = field(default_factory=threading.Event)
    last_emit: float = 0.0


class P2PSession:
    """
    Sesión sobre un `SecureChannel` ya autenticado. Es independiente de quién creó la invitación:
    ambos extremos pueden chatear y enviar/recibir archivos a la vez.

    Los eventos llegan a `on_event(dict)` desde hilos internos (la interfaz debe reenviarlos a su
    propio hilo). Tipos de evento (`type`):
      hello      {alias}
      chat       {text, ts}
      offer      {id, name, size}                              oferta entrante: aceptar() o rechazar()
      progress   {dir: "in"|"out", id, name, done, total}
      file_done  {dir, id, name, status: ok|rejected|failed|cancelled, msg, path?, sha256?}
      closed     {reason, clean}                               una sola vez
    """

    def __init__(
        self,
        chan: SecureChannel,
        *,
        alias: str = "",
        dest_dir: "os.PathLike[str] | str | None" = None,
        on_event: Optional[Callable[[dict], None]] = None,
        max_size: int = DEFAULT_MAX_FILE_SIZE,
        auto_accept: bool = False,
    ) -> None:
        self.chan = chan
        self.alias = (alias or "").strip()[:MAX_ALIAS]
        self.peer_alias = ""
        self.dest_dir: Optional[Path] = Path(dest_dir) if dest_dir else None
        self.max_size = max_size
        self.auto_accept = auto_accept
        self._on_event = on_event or (lambda _e: None)
        self._lock = threading.Lock()
        self._incoming: Dict[int, _In] = {}
        self._outgoing: Dict[int, _Out] = {}
        self._next_id = 1
        self._closed = threading.Event()
        self._closed_emitted = False
        self.close_reason: Optional[str] = None

    # -- propiedades ------------------------------------------------------- #
    @property
    def sas(self) -> str:
        return self.chan.sas

    @property
    def peer(self) -> str:
        return self.chan.peer

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    # -- ciclo de vida ------------------------------------------------------ #
    def start(self) -> None:
        self.chan.send(T_HELLO, _jdump({"app": "MailCrypt", "proto": SESSION_PROTO, "alias": self.alias}))
        threading.Thread(target=self._reader_loop, name="mc-reader", daemon=True).start()
        threading.Thread(target=self._ping_loop, name="mc-ping", daemon=True).start()

    def close(self) -> None:
        if not self._closed.is_set():
            try:
                self.chan.send(T_BYE)
            except (P2PError, OSError):
                pass
        self._shutdown(None, clean=True)

    def _emit(self, **event) -> None:
        try:
            self._on_event(event)
        except Exception:  # noqa: BLE001 - un fallo del consumidor no debe tumbar la sesión
            pass

    def _ping_loop(self) -> None:
        while not self._closed.wait(PING_INTERVAL):
            try:
                self.chan.send(T_PING)
            except (P2PError, OSError):
                return

    def _reader_loop(self) -> None:
        reason, clean = "Conexión cerrada.", False
        try:
            while not self._closed.is_set():
                mtype, payload = self.chan.recv(timeout=LIVENESS_TIMEOUT)
                if mtype == T_BYE:
                    reason, clean = "El otro extremo cerró la sesión.", True
                    break
                self._dispatch(mtype, payload)
        except P2PCancelled:
            reason, clean = "Sesión cerrada.", True
        except P2PError as exc:
            reason = str(exc)
        except Exception as exc:  # noqa: BLE001
            reason = f"Error inesperado: {exc}"
        finally:
            self._shutdown(reason, clean=clean)

    def _shutdown(self, reason: Optional[str], clean: bool) -> None:
        with self._lock:
            if self._closed_emitted:
                return
            self._closed_emitted = True
            self._closed.set()
            self.close_reason = reason or "Sesión cerrada."
            incoming, outgoing = list(self._incoming.values()), list(self._outgoing.values())
            self._incoming.clear()
        for st in incoming:
            self._discard_in(st)
            self._emit(type="file_done", dir="in", id=st.id, name=st.name, status="cancelled",
                       msg="La sesión terminó antes de completar la transferencia.")
        for out in outgoing:  # los hilos de envío ven `closed` y terminan
            out.cancel.set()
            out.decision.set()
            out.result.set()
        self.chan.cancel.set()
        self.chan.close()
        self._emit(type="closed", reason=self.close_reason, clean=clean)

    # -- chat ---------------------------------------------------------------- #
    def send_chat(self, text: str) -> None:
        text = text.strip("\n").rstrip()
        if not text.strip():
            return
        if len(text) > MAX_CHAT_CHARS:
            raise P2PError(f"El mensaje supera los {MAX_CHAT_CHARS} caracteres.")
        self._require_open()
        self.chan.send(T_CHAT, text.encode("utf-8"))

    def _require_open(self) -> None:
        if self._closed.is_set():
            raise P2PError("La sesión está cerrada.")

    # -- despacho de mensajes entrantes ----------------------------------- #
    def _dispatch(self, mtype: int, payload: bytes) -> None:
        if mtype == T_PING:
            return
        if mtype == T_HELLO:
            info = _jload(payload)
            if info.get("proto") != SESSION_PROTO:
                raise P2PError("Versión de protocolo incompatible con el otro extremo.")
            alias = info.get("alias")
            self.peer_alias = "".join(c for c in str(alias or "") if c.isprintable())[:MAX_ALIAS].strip()
            self._emit(type="hello", alias=self.peer_alias)
        elif mtype == T_CHAT:
            try:
                text = payload.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise P2PError("Mensaje de chat corrupto.") from exc
            if len(text) > MAX_CHAT_CHARS:
                raise P2PError("Mensaje de chat demasiado largo.")
            self._emit(type="chat", text=text, ts=time.time())
        elif mtype == T_OFFER:
            self._on_offer(_jload(payload))
        elif mtype == T_DATA:
            self._on_data(payload)
        elif mtype == T_END:
            self._on_end(_jload(payload))
        elif mtype == T_CANCEL:
            obj = _jload(payload)
            with self._lock:
                st = self._incoming.pop(obj.get("id"), None) if _is_id(obj.get("id")) else None
            if st:
                self._discard_in(st)
                self._emit(type="file_done", dir="in", id=st.id, name=st.name, status="cancelled",
                           msg="El remitente canceló el envío.")
        elif mtype in (T_ACCEPT, T_REJECT, T_RESULT):
            self._on_reply(mtype, _jload(payload))
        # tipos desconocidos: se ignoran (compatibilidad hacia delante)

    # -- recepción de archivos -------------------------------------------- #
    def _send_json(self, mtype: int, obj: dict) -> None:
        self.chan.send(mtype, _jdump(obj))

    def _send_quiet(self, mtype: int, obj: dict) -> None:
        try:
            self._send_json(mtype, obj)
        except (P2PError, OSError):
            pass

    def _on_offer(self, o: dict) -> None:
        tid, raw_name, size = o.get("id"), o.get("name"), o.get("size")
        if not _is_id(tid) or not isinstance(raw_name, str) or not isinstance(size, int) \
                or isinstance(size, bool) or size < 0:
            raise P2PError("Oferta de archivo inválida.")
        name = sanitize_filename(raw_name)
        with self._lock:
            if tid in self._incoming:
                raise P2PError("Oferta repetida.")
            too_many = len(self._incoming) >= MAX_PENDING_OFFERS
            too_big = size > self.max_size
            if not (too_many or too_big):
                self._incoming[tid] = _In(tid, name, size)
        if too_many or too_big:
            why = "demasiadas ofertas pendientes" if too_many else "supera el tamaño máximo permitido"
            self._send_quiet(T_REJECT, {"id": tid, "reason": why})
            self._emit(type="file_done", dir="in", id=tid, name=name, status="rejected", msg=f"Rechazado: {why}.")
            return
        self._emit(type="offer", id=tid, name=name, size=size)
        if self.auto_accept:
            try:
                self.accept(tid)
            except P2PError as exc:
                self._emit(type="file_done", dir="in", id=tid, name=name, status="failed", msg=str(exc))

    def accept(self, tid: int, dest_dir: "os.PathLike[str] | str | None" = None) -> None:
        with self._lock:
            st = self._incoming.get(tid)
            if st is None or st.state != "pending":
                raise P2PError("La oferta ya no está disponible.")
        directory = Path(dest_dir) if dest_dir else self.dest_dir
        try:
            if directory is None or not directory.is_dir():
                raise OSError("la carpeta de destino no existe")
            fd, tmp_name = tempfile.mkstemp(prefix=".mailcrypt-", suffix=".part", dir=str(directory))
        except OSError as exc:
            self.reject(tid, "el receptor no puede guardar el archivo")
            raise P2PError(f"No se puede escribir en la carpeta de destino: {exc}") from exc
        st.fh, st.tmp, st.dest, st.state = os.fdopen(fd, "wb"), Path(tmp_name), directory, "receiving"
        self._send_json(T_ACCEPT, {"id": tid})

    def reject(self, tid: int, reason: str = "rechazado por el usuario") -> None:
        """Rechaza una oferta pendiente o aborta una recepción en curso."""
        with self._lock:
            st = self._incoming.pop(tid, None)
        if st is None:
            return
        self._discard_in(st)
        self._send_quiet(T_REJECT, {"id": tid, "reason": reason})
        self._emit(type="file_done", dir="in", id=tid, name=st.name,
                   status="rejected" if st.state == "pending" else "cancelled",
                   msg="Has rechazado el archivo." if st.state == "pending" else "Has cancelado la recepción.")

    @staticmethod
    def _discard_in(st: _In) -> None:
        with st.lock:  # el hilo lector puede estar escribiendo un bloque justo ahora
            try:
                if st.fh:
                    st.fh.close()
            except OSError:
                pass
            st.fh = None
        if st.tmp:
            try:
                os.unlink(st.tmp)
            except OSError:
                pass

    def _throttled(self, obj, done: int, total: int) -> bool:
        now = time.monotonic()
        if done >= total or now - obj.last_emit >= 0.1:
            obj.last_emit = now
            return True
        return False

    def _on_data(self, payload: bytes) -> None:
        if len(payload) < 4:
            raise P2PError("Trama de datos inválida.")
        tid = int.from_bytes(payload[:4], "big")
        block = payload[4:]
        with self._lock:
            st = self._incoming.get(tid)
        if st is None or st.state != "receiving":
            return  # datos de una transferencia ya cancelada/rechazada
        write_err: Optional[Exception] = None
        with st.lock:
            if st.fh is None:  # cancelada mientras llegaba este bloque
                return
            st.got += len(block)
            too_much = st.got > st.size
            if not too_much:
                st.sha.update(block)
                try:
                    st.fh.write(block)
                except (OSError, ValueError) as exc:
                    write_err = exc
        if too_much:
            self._fail_in(st, "El remitente envió más datos de los anunciados.")
            return
        if write_err is not None:
            self._fail_in(st, f"Error de escritura: {write_err}")
            return
        if self._throttled(st, st.got, st.size):
            self._emit(type="progress", dir="in", id=tid, name=st.name, done=st.got, total=st.size)

    def _fail_in(self, st: _In, msg: str) -> None:
        with self._lock:
            self._incoming.pop(st.id, None)
        self._discard_in(st)
        self._send_quiet(T_RESULT, {"id": st.id, "ok": False, "msg": msg})
        self._emit(type="file_done", dir="in", id=st.id, name=st.name, status="failed", msg=f"«{st.name}»: {msg}")

    def _on_end(self, end: dict) -> None:
        tid = end.get("id")
        with self._lock:
            st = self._incoming.get(tid) if _is_id(tid) else None
            if st is None or st.state != "receiving":
                return
            # A partir de aquí la transferencia está «reclamada»: una cancelación tardía ya no puede borrar el
            # temporal en mitad del guardado (reject() no la encuentra y no hace nada).
            self._incoming.pop(tid, None)
        digest = st.sha.hexdigest()
        if st.got != st.size or end.get("size") != st.got:
            self._fail_in(st, "tamaño distinto al anunciado")
            return
        if not hmac.compare_digest(str(end.get("sha256", "")), digest):
            self._fail_in(st, "no superó la verificación SHA-256")
            return
        try:
            with st.lock:
                if st.fh is None:  # la sesión se cerró justo ahora
                    self._emit(type="file_done", dir="in", id=st.id, name=st.name, status="cancelled",
                               msg="La sesión terminó antes de completar la transferencia.")
                    return
                st.fh.flush()
                os.fsync(st.fh.fileno())
                st.fh.close()
                st.fh = None
            final = commit_file(st.tmp, st.dest / st.name, unique=True)  # type: ignore[arg-type,operator]
        except (OSError, ValueError, CryptoMailError) as exc:
            self._fail_in(st, f"no se pudo guardar ({exc})")
            return
        with self._lock:
            self._incoming.pop(st.id, None)
        self._send_quiet(T_RESULT, {"id": st.id, "ok": True, "sha256": digest})
        self._emit(type="progress", dir="in", id=st.id, name=st.name, done=st.size, total=st.size)
        self._emit(type="file_done", dir="in", id=st.id, name=st.name, status="ok",
                   msg=f"Recibido y verificado (SHA-256 {digest[:16]}…).", path=str(final), sha256=digest)

    # -- envío de archivos ---------------------------------------------------- #
    def send_file(self, path: "os.PathLike[str] | str", cleanup: Optional[Callable[[], None]] = None) -> int:
        """Ofrece un archivo al otro extremo y lo envía si lo acepta. Devuelve el id de transferencia."""
        self._require_open()
        p = Path(path)
        if not p.is_file():
            raise P2PError(f"No existe el archivo: {p}")
        with self._lock:
            tid = self._next_id
            self._next_id += 1
            out = _Out(tid, p, p.name, p.stat().st_size)
            self._outgoing[tid] = out
        threading.Thread(target=self._send_worker, args=(out, cleanup), name="mc-send", daemon=True).start()
        return tid

    def cancel_transfer(self, direction: str, tid: int) -> None:
        if direction == "out":
            with self._lock:
                out = self._outgoing.get(tid)
            if out:
                out.cancel.set()
        else:
            self.reject(tid, "cancelado por el receptor")

    def _wait(self, event: threading.Event, timeout: float, out: _Out) -> bool:
        deadline = time.monotonic() + timeout
        while not event.wait(0.3):
            if self._closed.is_set() or out.cancel.is_set():
                return False
            if time.monotonic() > deadline:
                return False
        return not self._closed.is_set()

    def _send_worker(self, out: _Out, cleanup: Optional[Callable[[], None]]) -> None:
        status, msg, digest = "failed", "", None
        try:
            self._send_json(T_OFFER, {"id": out.id, "name": out.name, "size": out.size})
            if not self._wait(out.decision, DECISION_TIMEOUT, out):
                if out.cancel.is_set() and not self._closed.is_set():
                    self._send_quiet(T_CANCEL, {"id": out.id})
                    status, msg = "cancelled", "Envío cancelado."
                else:
                    msg = "El receptor no respondió a tiempo." if not self._closed.is_set() else "La sesión se cerró."
                return
            if not out.accepted:
                status, msg = "rejected", f"El receptor rechazó el archivo ({out.reason or 'sin motivo'})."
                return
            out.started = True
            sha, sent = hashlib.sha256(), 0
            head = out.id.to_bytes(4, "big")
            with out.path.open("rb") as fh:
                while True:
                    if self._closed.is_set():
                        msg = "La sesión se cerró."
                        return
                    if out.cancel.is_set():
                        self._send_quiet(T_CANCEL, {"id": out.id})
                        status, msg = "cancelled", out.reason or "Envío cancelado."
                        return
                    block = fh.read(CHUNK - 4)
                    if not block:
                        break
                    self.chan.send(T_DATA, head + block)
                    sha.update(block)
                    sent += len(block)
                    if self._throttled(out, sent, max(out.size, sent)):
                        self._emit(type="progress", dir="out", id=out.id, name=out.name,
                                   done=sent, total=max(out.size, sent))
            digest = sha.hexdigest()
            self._send_json(T_END, {"id": out.id, "size": sent, "sha256": digest})
            if not self._wait(out.result, IDLE_TIMEOUT, out):
                msg = "El receptor no confirmó la recepción."
                if out.cancel.is_set():
                    status, msg = "cancelled", out.reason or "Envío cancelado."
                return
            if out.result_ok:
                status, msg = "ok", f"Entregado y verificado (SHA-256 {digest[:16]}…)."
            else:
                msg = f"El receptor no pudo verificar el archivo: {out.result_msg}"
        except P2PCancelled:
            status, msg = "cancelled", "Sesión cerrada."
        except P2PError as exc:
            msg = str(exc)
        except OSError as exc:
            msg = f"Error leyendo el archivo: {exc}"
        finally:
            with self._lock:
                self._outgoing.pop(out.id, None)
            if status == "ok":
                self._emit(type="progress", dir="out", id=out.id, name=out.name, done=out.size, total=out.size)
            self._emit(type="file_done", dir="out", id=out.id, name=out.name, status=status, msg=msg,
                       sha256=digest if status == "ok" else None)
            if cleanup:
                try:
                    cleanup()
                except Exception:  # noqa: BLE001
                    pass

    def _on_reply(self, mtype: int, obj: dict) -> None:
        tid = obj.get("id")
        with self._lock:
            out = self._outgoing.get(tid) if _is_id(tid) else None
        if out is None:
            return
        if mtype == T_ACCEPT:
            out.accepted = True
            out.decision.set()
        elif mtype == T_REJECT:
            out.reason = str(obj.get("reason", ""))[:120]
            if out.started:  # el receptor abortó una transferencia en curso
                out.cancel.set()
            else:
                out.accepted = False
                out.decision.set()
        else:  # T_RESULT
            out.result_ok = bool(obj.get("ok"))
            out.result_msg = str(obj.get("msg", ""))[:200]
            out.result.set()


# --------------------------------------------------------------------------- #
# Ayudantes de una sola vez (CLI y pruebas): enviar o recibir y terminar
# --------------------------------------------------------------------------- #
def send_files(
    chan: SecureChannel,
    paths: "Sequence[os.PathLike[str] | str]",
    *,
    progress: ProgressCb = None,
    log: LogCb = None,
) -> List[Path]:
    """Envía archivos uno a uno y cierra la sesión. Devuelve los entregados y verificados."""
    log = log or (lambda _m: None)
    files = [Path(p) for p in paths]
    if not files:
        raise P2PError("No hay archivos que enviar.")
    for f in files:
        if not f.is_file():
            raise P2PError(f"No existe el archivo: {f}")
    if len(files) > MAX_FILES:
        raise P2PError("Demasiados archivos en un solo envío.")
    events: "queue.Queue[dict]" = queue.Queue()

    def on_event(e: dict) -> None:
        if e["type"] == "progress" and e["dir"] == "out" and progress:
            progress(e["name"], e["done"], e["total"])
        elif (e["type"] == "file_done" and e["dir"] == "out") or e["type"] == "closed":
            events.put(e)

    session = P2PSession(chan, on_event=on_event)
    session.start()
    delivered: List[Path] = []
    try:
        for f in files:
            log(f"Ofreciendo «{f.name}»; esperando respuesta...")
            session.send_file(f)
            e = events.get()
            if e["type"] == "closed":
                raise P2PError(e["reason"])
            log(e["msg"])
            if e["status"] == "ok":
                delivered.append(f)
            elif e["status"] != "rejected":
                raise P2PError(e["msg"])
    finally:
        session.close()
    return delivered


def receive_files(
    chan: SecureChannel,
    dest_dir: "os.PathLike[str] | str",
    *,
    on_offer: Optional[Callable[[str, int], bool]] = None,
    progress: ProgressCb = None,
    log: LogCb = None,
    max_size: int = DEFAULT_MAX_FILE_SIZE,
) -> List[Path]:
    """
    Recibe archivos hasta que el otro extremo cierra la sesión. `on_offer(nombre, tamaño)` decide
    (por defecto, sí). Cada archivo se verifica (tamaño + SHA-256) antes de publicarse con un
    nombre libre; no se sobrescribe nada.
    """
    log = log or (lambda _m: None)
    dest = Path(dest_dir)
    if not dest.is_dir():
        raise P2PError(f"La carpeta de destino no existe: {dest}")
    received: List[Path] = []
    errors: List[str] = []
    done = threading.Event()
    state: dict = {}
    holder: List[P2PSession] = []

    def on_event(e: dict) -> None:
        kind = e["type"]
        if kind == "offer":
            if on_offer is None or on_offer(e["name"], e["size"]):
                try:
                    holder[0].accept(e["id"])
                except P2PError as exc:
                    errors.append(str(exc))
            else:
                holder[0].reject(e["id"])
        elif kind == "progress" and e["dir"] == "in" and progress:
            progress(e["name"], e["done"], e["total"])
        elif kind == "file_done" and e["dir"] == "in":
            log(e["msg"])
            if e["status"] == "ok":
                received.append(Path(e["path"]))
            elif e["status"] in ("failed", "cancelled"):
                errors.append(e["msg"])
        elif kind == "closed":
            state.update(e)
            done.set()

    session = P2PSession(chan, dest_dir=dest, on_event=on_event, max_size=max_size)
    holder.append(session)
    session.start()
    try:
        done.wait()
    finally:
        session.close()
    if not state.get("clean"):
        raise P2PError(state.get("reason") or "Conexión perdida.")
    if errors:
        raise P2PError(errors[0])
    return received
