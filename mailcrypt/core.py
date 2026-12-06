"""
Núcleo criptográfico de MailCrypt v3.

Novedades respecto a v2:
  * KDF memory-hard (scrypt) en lugar de PBKDF2 para todo lo que se cifra a partir de ahora.
  * Formato de archivo en streaming (.mcrypt v3): trozos AES-256-GCM con nonce de contador y
    marca de "último trozo" (resistente a truncado y reordenación), sin cargar el archivo en RAM.
  * Todos los parámetros de la cabecera están autenticados (AAD) y acotados al descifrar
    (evita denegación de servicio por parámetros KDF maliciosos).
  * Límite de descompresión (anti "zip bomb") basado en el tamaño autenticado.
  * Escritura atómica (archivo temporal + renombrado) y sin sobrescribir por defecto.
  * Saneado de nombres de archivo (Windows y Linux).
  * Compatibilidad de lectura con bloques de texto v1/v2 y contenedores .mcrypt v2.
"""

from __future__ import annotations

import base64
import binascii
import io
import json
import os
import re
import struct
import tempfile
import unicodedata
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable, Optional, Tuple, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

PathLike = Union[str, "os.PathLike[str]"]
ProgressCb = Optional[Callable[[int, int], None]]

# --------------------------------------------------------------------------- #
# Constantes
# --------------------------------------------------------------------------- #
BEGIN_MARKER = "-----BEGIN MAILCRYPT MESSAGE-----"
END_MARKER = "-----END MAILCRYPT MESSAGE-----"

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
GCM_TAG = 16

MIN_PASSWORD_LENGTH = 10
MAX_ARMORED_TEXT = 16 * 1024 * 1024  # bytes de texto armado aceptados al descifrar
DEFAULT_MAX_FILE_SIZE = 64 * 1024**3  # tamaño máximo de contenido original aceptado

# Formato v3
TEXT_MAGIC_V3 = b"MCT3"
FILE_MAGIC_V3 = b"MCRYPT3\x00"
AAD_TEXT_V3 = b"MailCrypt-v3-TEXT"
KDF_SCRYPT = 1
FLAG_COMPRESSED = 0x01
DEFAULT_CHUNK_LOG2 = 20  # 1 MiB
MIN_CHUNK_LOG2, MAX_CHUNK_LOG2 = 12, 24
_FILE_HEADER = struct.Struct(">BBBBBB16s")  # kdf, log2n, r, p, chunk_log2, flags, salt
FILE_HEADER_LEN = len(FILE_MAGIC_V3) + _FILE_HEADER.size
_TEXT_HEADER = struct.Struct(">BBBB16s")  # kdf, log2n, r, p, salt

# Formatos heredados (solo lectura)
AAD_TEXT_V1 = b"MailCrypt-v1-AES256GCM"
AAD_TEXT_V2 = b"MailCrypt-v2-TEXT-AES256GCM"
AAD_FILE_V2 = b"MailCrypt-v2-FILE-AES256GCM"
FILE_MAGIC_V2 = b"MCRYPT2\x00"
LEGACY_DEFAULT_ITERATIONS = 310_000
LEGACY_MIN_ITERATIONS = 10_000
LEGACY_MAX_ITERATIONS = 5_000_000
LEGACY_MAX_CONTAINER = 512 * 1024**2
LEGACY_MAX_OUTPUT = 512 * 1024**2

MAX_SCRYPT_MEMORY = 512 * 1024**2


class CryptoMailError(Exception):
    """Error controlado para operaciones de cifrado, descifrado o formato inválido."""


# --------------------------------------------------------------------------- #
# Parámetros KDF
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class KdfParams:
    """Parámetros de scrypt. Por defecto: N=2^17, r=8, p=1 (~128 MiB, ~0,3 s)."""

    log2n: int = 17
    r: int = 8
    p: int = 1

    def validate(self) -> "KdfParams":
        if not (14 <= self.log2n <= 22 and 1 <= self.r <= 16 and 1 <= self.p <= 4):
            raise CryptoMailError("Parámetros KDF fuera de los límites admitidos.")
        if 128 * self.r * (1 << self.log2n) > MAX_SCRYPT_MEMORY:
            raise CryptoMailError("Los parámetros KDF exigen demasiada memoria.")
        return self


DEFAULT_KDF = KdfParams()


def _password_bytes(password: str) -> bytes:
    if not isinstance(password, str) or not password:
        raise CryptoMailError("La contraseña no puede estar vacía.")
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def check_new_password(password: str) -> None:
    """Valida una contraseña NUEVA (al cifrar). Al descifrar no se exige longitud mínima."""
    if not isinstance(password, str) or not password:
        raise CryptoMailError("La contraseña no puede estar vacía.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise CryptoMailError(
            f"La contraseña es demasiado corta (mínimo {MIN_PASSWORD_LENGTH} caracteres). "
            "Usa una frase de paso generada."
        )


def _derive_scrypt(password: str, salt: bytes, kdf: KdfParams) -> bytes:
    kdf.validate()
    try:
        return Scrypt(salt=salt, length=KEY_SIZE, n=1 << kdf.log2n, r=kdf.r, p=kdf.p).derive(
            _password_bytes(password)
        )
    except (ValueError, MemoryError) as exc:  # pragma: no cover - depende del sistema
        raise CryptoMailError(f"No se pudo derivar la clave: {exc}") from exc


def _derive_pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    if not password:
        raise CryptoMailError("La contraseña no puede estar vacía.")
    if not (LEGACY_MIN_ITERATIONS <= iterations <= LEGACY_MAX_ITERATIONS):
        raise CryptoMailError("Número de iteraciones PBKDF2 fuera de rango (bloque no confiable).")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))  # v1/v2 no normalizaban la contraseña


# --------------------------------------------------------------------------- #
# Nombres de archivo y escritura segura
# --------------------------------------------------------------------------- #
_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
_FALLBACK_NAME = "archivo_recuperado.bin"


def sanitize_filename(name: str, fallback: str = _FALLBACK_NAME, max_bytes: int = 180) -> str:
    """Convierte un nombre procedente de un tercero en un nombre de archivo seguro y portable."""
    name = (name or "").replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ord(ch) >= 32 and ord(ch) != 127)
    name = re.sub(r'[<>:"|?*]', "_", name)
    name = unicodedata.normalize("NFC", name).strip().rstrip(". ")
    if name in ("", ".", ".."):
        return fallback
    stem, dot, ext = name.partition(".")
    if stem.upper() in _WIN_RESERVED:
        name = "_" + name
    encoded = name.encode("utf-8")
    if len(encoded) > max_bytes:
        base, ext_ = os.path.splitext(name)
        ext_b = ext_.encode("utf-8")[:20].decode("utf-8", "ignore")
        room = max_bytes - len(ext_b.encode("utf-8"))
        name = base.encode("utf-8")[:room].decode("utf-8", "ignore") + ext_b
    return name or fallback


def _unique_candidates(directory: Path, name: str):
    yield directory / name
    stem, ext = os.path.splitext(name)
    for i in range(1, 10_000):
        yield directory / f"{stem} ({i}){ext}"
    raise CryptoMailError("No se encontró un nombre libre para guardar el archivo.")


def commit_file(tmp_path: Path, destination: Path, *, overwrite: bool = False, unique: bool = False) -> Path:
    """
    Publica un archivo temporal completo bajo su nombre definitivo, sin dejar nunca un
    archivo parcial. Sin `overwrite`, no pisa archivos existentes: falla o, con `unique`,
    elige «nombre (1).ext».
    """
    destination = Path(destination)
    if overwrite:
        os.replace(tmp_path, destination)
        return destination
    candidates = _unique_candidates(destination.parent, destination.name) if unique else iter([destination])
    for cand in candidates:
        try:
            os.link(tmp_path, cand)  # atómico y falla si ya existe
        except FileExistsError:
            continue
        except OSError:
            # Sistema de archivos sin enlaces duros (FAT/exFAT...): comprobación + renombrado.
            if cand.exists():
                continue
            os.rename(tmp_path, cand)
            return cand
        os.unlink(tmp_path)
        return cand
    raise CryptoMailError(f"Ya existe un archivo en la ruta de destino: {destination}")


def _new_temp(directory: Path) -> Tuple[BinaryIO, Path]:
    fd, name = tempfile.mkstemp(prefix=".mailcrypt-", suffix=".part", dir=str(directory))
    return os.fdopen(fd, "wb"), Path(name)


def _discard(path: Optional[Path]) -> None:
    if path is not None:
        try:
            os.unlink(path)
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Texto armado
# --------------------------------------------------------------------------- #
def _wrap_base64(raw: bytes, line_length: int = 64) -> str:
    b64 = base64.b64encode(raw).decode("ascii")
    return "\n".join(b64[i : i + line_length] for i in range(0, len(b64), line_length))


def _extract_block(armored_text: str) -> bytes:
    if not armored_text or not armored_text.strip():
        raise CryptoMailError("No se proporcionó ningún bloque cifrado.")
    if len(armored_text) > MAX_ARMORED_TEXT:
        raise CryptoMailError("El texto proporcionado es demasiado grande.")
    normalized = armored_text.replace("\r\n", "\n").replace("\r", "\n")
    match = re.search(
        rf"{re.escape(BEGIN_MARKER)}\s*(.*?)\s*{re.escape(END_MARKER)}", normalized, re.DOTALL
    )
    if not match:
        raise CryptoMailError("No se encontró un bloque válido entre cabeceras MAILCRYPT.")
    payload = "".join(match.group(1).split())
    if not payload:
        raise CryptoMailError("El bloque cifrado está vacío.")
    try:
        return base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CryptoMailError("El bloque cifrado está corrupto o mal formado.") from exc


def encrypt_message(plaintext: str, password: str, kdf: KdfParams = DEFAULT_KDF) -> str:
    """Cifra un texto UTF-8 y devuelve un bloque ASCII delimitado, listo para pegar en un correo."""
    if plaintext is None:
        raise CryptoMailError("El mensaje no puede ser nulo.")
    check_new_password(password)
    salt, nonce = os.urandom(SALT_SIZE), os.urandom(NONCE_SIZE)
    header = TEXT_MAGIC_V3 + _TEXT_HEADER.pack(KDF_SCRYPT, kdf.log2n, kdf.r, kdf.p, salt)
    key = _derive_scrypt(password, salt, kdf)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), AAD_TEXT_V3 + header)
    return f"{BEGIN_MARKER}\n{_wrap_base64(header + nonce + ct)}\n{END_MARKER}"


def decrypt_message(armored_text: str, password: str) -> str:
    """Descifra un bloque MAILCRYPT (v3, y también v1/v2 heredados)."""
    raw = _extract_block(armored_text)
    if raw.startswith(TEXT_MAGIC_V3):
        return _decrypt_text_v3(raw, password)
    return _decrypt_text_legacy(raw, password)


def _decrypt_text_v3(raw: bytes, password: str) -> str:
    head_len = len(TEXT_MAGIC_V3) + _TEXT_HEADER.size
    if len(raw) < head_len + NONCE_SIZE + GCM_TAG:
        raise CryptoMailError("El bloque cifrado está truncado.")
    header = raw[:head_len]
    kdf_id, log2n, r, p, salt = _TEXT_HEADER.unpack(header[len(TEXT_MAGIC_V3):])
    if kdf_id != KDF_SCRYPT:
        raise CryptoMailError("Algoritmo KDF no soportado.")
    nonce = raw[head_len : head_len + NONCE_SIZE]
    ct = raw[head_len + NONCE_SIZE :]
    key = _derive_scrypt(password, salt, KdfParams(log2n, r, p))
    try:
        data = AESGCM(key).decrypt(nonce, ct, AAD_TEXT_V3 + header)
    except InvalidTag as exc:
        raise CryptoMailError("Contraseña incorrecta o mensaje alterado durante la transmisión.") from exc
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CryptoMailError("El contenido descifrado no es texto UTF-8 válido.") from exc


def _b64(env: dict, key: str) -> bytes:
    return base64.b64decode(env[key], validate=True)


def _decrypt_text_legacy(raw: bytes, password: str) -> str:
    try:
        env = json.loads(raw.decode("utf-8"))
        version = env.get("v", 1)
        iterations = int(env.get("iter", LEGACY_DEFAULT_ITERATIONS))
        salt, nonce, ct = _b64(env, "salt"), _b64(env, "nonce"), _b64(env, "ct")
    except Exception as exc:
        raise CryptoMailError("El bloque cifrado está corrupto o mal formado.") from exc
    if version not in (1, 2):
        raise CryptoMailError(f"Versión de sobre no soportada: {version}")
    if len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
        raise CryptoMailError("Parámetros criptográficos inválidos.")
    key = _derive_pbkdf2(password, salt, iterations)
    try:
        data = AESGCM(key).decrypt(nonce, ct, AAD_TEXT_V1 if version == 1 else AAD_TEXT_V2)
    except InvalidTag as exc:
        raise CryptoMailError("Contraseña incorrecta o mensaje alterado durante la transmisión.") from exc
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CryptoMailError("El contenido descifrado no es texto UTF-8 válido.") from exc


# --------------------------------------------------------------------------- #
# Archivos v3 (streaming)
# --------------------------------------------------------------------------- #
def _chunk_nonce(index: int, final: bool) -> bytes:
    return struct.pack(">QB3x", index, 1 if final else 0)


def _read_exact(fin: BinaryIO, n: int) -> bytes:
    data = fin.read(n)
    if len(data) != n:
        raise CryptoMailError("Archivo cifrado truncado o dañado.")
    return data


def _iter_plain_chunks(fin: BinaryIO, chunk_size: int, compress: bool):
    """Genera trozos de `chunk_size` (el último puede ser menor o vacío; siempre hay al menos uno)."""
    comp = zlib.compressobj(6) if compress else None
    buf = bytearray()
    while True:
        data = fin.read(chunk_size)
        if not data:
            break
        buf += comp.compress(data) if comp else data
        while len(buf) >= chunk_size:
            yield bytes(buf[:chunk_size])
            del buf[:chunk_size]
    if comp:
        buf += comp.flush()
    while len(buf) > chunk_size:
        yield bytes(buf[:chunk_size])
        del buf[:chunk_size]
    yield bytes(buf)


def encrypt_stream(
    fin: BinaryIO,
    fout: BinaryIO,
    password: str,
    original_name: str,
    size: int,
    *,
    compress: bool = True,
    kdf: KdfParams = DEFAULT_KDF,
    chunk_log2: int = DEFAULT_CHUNK_LOG2,
    progress: ProgressCb = None,
) -> None:
    check_new_password(password)
    if not (MIN_CHUNK_LOG2 <= chunk_log2 <= MAX_CHUNK_LOG2):
        raise CryptoMailError("Tamaño de trozo fuera de rango.")
    salt = os.urandom(SALT_SIZE)
    flags = FLAG_COMPRESSED if compress else 0
    header = FILE_MAGIC_V3 + _FILE_HEADER.pack(KDF_SCRYPT, kdf.log2n, kdf.r, kdf.p, chunk_log2, flags, salt)
    aes = AESGCM(_derive_scrypt(password, salt, kdf))
    fout.write(header)

    def put(index: int, plain: bytes, final: bool) -> None:
        ct = aes.encrypt(_chunk_nonce(index, final), plain, header)
        fout.write(struct.pack(">I", len(ct)) + ct)

    meta = json.dumps(
        {"name": os.path.basename(original_name or "archivo.bin"), "size": int(size)},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    put(0, meta, False)

    index, prev = 1, None
    counting = _CountingReader(fin, size, progress)
    for piece in _iter_plain_chunks(counting, 1 << chunk_log2, compress):
        if prev is not None:
            put(index, prev, False)
            index += 1
        prev = piece
    put(index, prev if prev is not None else b"", True)


class _CountingReader:
    """Envuelve un lector para informar del progreso de lectura."""

    def __init__(self, fin: BinaryIO, total: int, progress: ProgressCb) -> None:
        self._fin, self._total, self._progress, self._done = fin, total, progress, 0

    def read(self, n: int) -> bytes:
        data = self._fin.read(n)
        if data and self._progress:
            self._done += len(data)
            self._progress(min(self._done, self._total), self._total)
        return data


def decrypt_stream(
    fin: BinaryIO,
    fout: BinaryIO,
    password: str,
    *,
    max_size: int = DEFAULT_MAX_FILE_SIZE,
    progress: ProgressCb = None,
) -> str:
    """Descifra un contenedor v3 escribiendo en `fout`. Devuelve el nombre original (sin sanear)."""
    header = fin.read(FILE_HEADER_LEN)
    if len(header) != FILE_HEADER_LEN or not header.startswith(FILE_MAGIC_V3):
        raise CryptoMailError("El archivo no tiene formato MailCrypt v3 (.mcrypt).")
    kdf_id, log2n, r, p, chunk_log2, flags, salt = _FILE_HEADER.unpack(header[len(FILE_MAGIC_V3):])
    if kdf_id != KDF_SCRYPT or flags & ~FLAG_COMPRESSED:
        raise CryptoMailError("Formato de contenedor no soportado.")
    if not (MIN_CHUNK_LOG2 <= chunk_log2 <= MAX_CHUNK_LOG2):
        raise CryptoMailError("Cabecera del contenedor inválida.")
    chunk_size = 1 << chunk_log2
    compressed = bool(flags & FLAG_COMPRESSED)
    aes = AESGCM(_derive_scrypt(password, salt, KdfParams(log2n, r, p)))

    def read_chunk() -> Optional[bytes]:
        raw = fin.read(4)
        if not raw:
            return None
        if len(raw) != 4:
            raise CryptoMailError("Archivo cifrado truncado o dañado.")
        (n,) = struct.unpack(">I", raw)
        if not (GCM_TAG <= n <= chunk_size + GCM_TAG + 4096):
            raise CryptoMailError("Archivo cifrado dañado (longitud de bloque inválida).")
        return _read_exact(fin, n)

    def open_chunk(ct: bytes, index: int, final: bool) -> bytes:
        try:
            return aes.decrypt(_chunk_nonce(index, final), ct, header)
        except InvalidTag as exc:
            raise CryptoMailError(
                "Contraseña incorrecta o archivo alterado, truncado o incompleto."
            ) from exc

    first = read_chunk()
    if first is None:
        raise CryptoMailError("Archivo cifrado truncado o dañado.")
    try:
        meta = json.loads(open_chunk(first, 0, False).decode("utf-8"))
        name, size = str(meta["name"]), int(meta["size"])
    except CryptoMailError:
        raise
    except Exception as exc:
        raise CryptoMailError("Metadatos del archivo cifrado corruptos.") from exc
    if not (0 <= size <= max_size):
        raise CryptoMailError("El tamaño declarado del archivo supera el límite permitido.")

    nxt = read_chunk()
    if nxt is None:
        raise CryptoMailError("Archivo cifrado truncado: faltan datos.")
    decomp = zlib.decompressobj() if compressed else None
    index, written = 1, 0
    while True:
        cur, nxt = nxt, read_chunk()
        plain = open_chunk(cur, index, nxt is None)
        index += 1
        if decomp is not None:
            try:
                plain = decomp.decompress(plain, size - written + 1)
            except zlib.error as exc:
                raise CryptoMailError("Error al descomprimir el contenido descifrado.") from exc
            if decomp.unconsumed_tail:
                raise CryptoMailError("El contenido descomprimido supera el tamaño declarado.")
        written += len(plain)
        if written > size:
            raise CryptoMailError("El contenido descifrado supera el tamaño declarado.")
        fout.write(plain)
        if progress:
            progress(written, size)
        if nxt is None:
            break
    if decomp is not None:
        tail = decomp.flush()
        written += len(tail)
        fout.write(tail)
        if not decomp.eof:
            raise CryptoMailError("Flujo comprimido incompleto.")
    if written != size:
        raise CryptoMailError("El tamaño del contenido descifrado no coincide con el declarado.")
    return name


# --------------------------------------------------------------------------- #
# Contenedores heredados v2 (solo lectura)
# --------------------------------------------------------------------------- #
def _decrypt_container_v2(data: bytes, password: str) -> Tuple[str, bytes]:
    if len(data) > LEGACY_MAX_CONTAINER:
        raise CryptoMailError("El contenedor v2 es demasiado grande para el modo de compatibilidad.")
    off = len(FILE_MAGIC_V2)
    if len(data) < off + 2:
        raise CryptoMailError("Archivo cifrado inválido o truncado.")
    hlen = int.from_bytes(data[off : off + 2], "big")
    off += 2
    if len(data) < off + hlen + GCM_TAG:
        raise CryptoMailError("Contenedor .mcrypt incompleto o dañado.")
    header_bytes, ct = data[off : off + hlen], data[off + hlen :]
    try:
        header = json.loads(header_bytes.decode("utf-8"))
        if header.get("v") != 2 or header.get("type") != "file":
            raise CryptoMailError("Tipo o versión de contenedor no soportada.")
        iterations = int(header.get("iter", LEGACY_DEFAULT_ITERATIONS))
        compressed = bool(header.get("compressed", False))
        salt, nonce = _b64(header, "salt"), _b64(header, "nonce")
    except CryptoMailError:
        raise
    except Exception as exc:
        raise CryptoMailError("Metadatos del archivo cifrado corruptos.") from exc
    if len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
        raise CryptoMailError("Parámetros criptográficos inválidos.")
    key = _derive_pbkdf2(password, salt, iterations)
    try:
        inner = AESGCM(key).decrypt(nonce, ct, AAD_FILE_V2 + b":" + header_bytes)
    except InvalidTag as exc:
        raise CryptoMailError("Contraseña incorrecta o archivo alterado.") from exc
    if len(inner) < 2:
        raise CryptoMailError("Estructura interna del archivo descifrado inválida.")
    name_len = int.from_bytes(inner[:2], "big")
    if len(inner) < 2 + name_len:
        raise CryptoMailError("Nombre de archivo interno corrupto.")
    name = inner[2 : 2 + name_len].decode("utf-8", errors="replace")
    payload = inner[2 + name_len :]
    if compressed:
        d = zlib.decompressobj()
        try:
            payload = d.decompress(payload, LEGACY_MAX_OUTPUT + 1)
        except zlib.error as exc:
            raise CryptoMailError("Error al descomprimir el contenido descifrado.") from exc
        if len(payload) > LEGACY_MAX_OUTPUT or d.unconsumed_tail:
            raise CryptoMailError("El contenido descomprimido supera el límite permitido.")
    return name, payload


# --------------------------------------------------------------------------- #
# API de bytes y de archivos
# --------------------------------------------------------------------------- #
def encrypt_bytes(
    data: bytes,
    password: str,
    original_filename: str = "archivo.bin",
    compress: bool = True,
    kdf: KdfParams = DEFAULT_KDF,
) -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise CryptoMailError("Los datos a cifrar deben ser binarios.")
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(bytes(data)), out, password, original_filename, len(data), compress=compress, kdf=kdf)
    return out.getvalue()


def decrypt_bytes(container: bytes, password: str) -> Tuple[str, bytes]:
    """Descifra un contenedor v3 (o v2 heredado). Devuelve (nombre_saneado, bytes)."""
    if container.startswith(FILE_MAGIC_V3):
        out = io.BytesIO()
        name = decrypt_stream(io.BytesIO(container), out, password)
        return sanitize_filename(name), out.getvalue()
    if container.startswith(FILE_MAGIC_V2):
        name, payload = _decrypt_container_v2(container, password)
        return sanitize_filename(name), payload
    raise CryptoMailError("El archivo no tiene formato MailCrypt (.mcrypt).")


def encrypt_file(
    input_path: PathLike,
    output_path: Optional[PathLike],
    password: str,
    compress: bool = True,
    *,
    kdf: KdfParams = DEFAULT_KDF,
    overwrite: bool = False,
    progress: ProgressCb = None,
) -> Path:
    """Cifra un archivo a un contenedor .mcrypt v3 (en streaming, escritura atómica)."""
    src = Path(input_path)
    if not src.is_file():
        raise CryptoMailError(f"No existe el archivo de origen: {src}")
    dst = Path(output_path) if output_path else src.with_name(src.name + ".mcrypt")
    if dst.exists() and (dst.resolve() == src.resolve()):
        raise CryptoMailError("El archivo de destino no puede ser el de origen.")
    check_new_password(password)
    size = src.stat().st_size
    fout, tmp = _new_temp(dst.parent)
    try:
        with src.open("rb") as fin, fout:
            encrypt_stream(fin, fout, password, src.name, size, compress=compress, kdf=kdf, progress=progress)
            fout.flush()
            os.fsync(fout.fileno())
        return commit_file(tmp, dst, overwrite=overwrite)
    except BaseException:
        _discard(tmp)
        raise


def decrypt_file(
    input_path: PathLike,
    output_dir_or_file: Optional[PathLike],
    password: str,
    *,
    overwrite: bool = False,
    max_size: int = DEFAULT_MAX_FILE_SIZE,
    progress: ProgressCb = None,
) -> Path:
    """
    Descifra un .mcrypt (v3 o v2). Si el destino es una carpeta (o None), restaura el nombre
    original saneado y, si ya existe, añade « (1)». Si es una ruta de archivo, la usa tal cual
    (falla si existe, salvo `overwrite=True`). Nada se publica hasta verificar todo el contenido.
    """
    src = Path(input_path)
    if not src.is_file():
        raise CryptoMailError(f"No existe el archivo cifrado: {src}")
    target = Path(output_dir_or_file) if output_dir_or_file else src.parent
    into_dir = target.is_dir()
    directory = target if into_dir else target.parent

    with src.open("rb") as fin:
        magic = fin.read(len(FILE_MAGIC_V3))
        fin.seek(0)
        if magic == FILE_MAGIC_V3:
            fout, tmp = _new_temp(directory)
            try:
                with fout:
                    name = decrypt_stream(fin, fout, password, max_size=max_size, progress=progress)
                    fout.flush()
                    os.fsync(fout.fileno())
                final = target / sanitize_filename(name) if into_dir else target
                return commit_file(tmp, final, overwrite=overwrite, unique=into_dir)
            except BaseException:
                _discard(tmp)
                raise
        if magic == FILE_MAGIC_V2:
            name, payload = _decrypt_container_v2(fin.read(LEGACY_MAX_CONTAINER + 1), password)
            fout, tmp = _new_temp(directory)
            try:
                with fout:
                    fout.write(payload)
                final = target / sanitize_filename(name) if into_dir else target
                return commit_file(tmp, final, overwrite=overwrite, unique=into_dir)
            except BaseException:
                _discard(tmp)
                raise
    raise CryptoMailError("El archivo no tiene formato MailCrypt (.mcrypt).")
