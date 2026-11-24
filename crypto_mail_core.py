"""
Núcleo criptográfico de MailCrypt v2.
Soporta cifrado/descifrado de mensajes de texto para correo electrónico (v1/v2)
y cifrado/descifrado de archivos binarios (PDF, DOCX, XLSX, ZIP, imágenes, etc.)
mediante AES-256-GCM y derivación de clave PBKDF2-HMAC-SHA256.
"""

import base64
import json
import os
import re
import zlib
from pathlib import Path
from typing import Tuple, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

BEGIN_MARKER = "-----BEGIN MAILCRYPT MESSAGE-----"
END_MARKER = "-----END MAILCRYPT MESSAGE-----"

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
DEFAULT_ITERATIONS = 310_000
AAD_TEXT_V1 = b"MailCrypt-v1-AES256GCM"
AAD_TEXT_V2 = b"MailCrypt-v2-TEXT-AES256GCM"
AAD_FILE_V2 = b"MailCrypt-v2-FILE-AES256GCM"
FILE_MAGIC = b"MCRYPT2\x00"


class CryptoMailError(Exception):
    """Error controlado para operaciones de cifrado, descifrado o formato inválido."""


def _derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    if not password:
        raise CryptoMailError("La contraseña no puede estar vacía.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def _wrap_base64(raw_bytes: bytes, line_length: int = 64) -> str:
    b64 = base64.b64encode(raw_bytes).decode("ascii")
    return "\n".join(b64[i : i + line_length] for i in range(0, len(b64), line_length))


def encrypt_message(plaintext: str, password: str, iterations: int = DEFAULT_ITERATIONS) -> str:
    """
    Cifra un mensaje de texto UTF-8 y devuelve un bloque delimitado listo para correo.
    """
    if plaintext is None:
        raise CryptoMailError("El mensaje no puede ser nulo.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = _derive_key(password, salt, iterations)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), AAD_TEXT_V2)

    envelope = {
        "v": 2,
        "type": "text",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iter": iterations,
        "alg": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
    }

    raw_envelope = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
    wrapped_b64 = _wrap_base64(raw_envelope)
    return f"{BEGIN_MARKER}\n{wrapped_b64}\n{END_MARKER}"


def _extract_block(armored_text: str) -> str:
    if not armored_text or not armored_text.strip():
        raise CryptoMailError("No se proporcionó ningún bloque cifrado.")

    normalized = armored_text.replace("\r\n", "\n").replace("\r", "\n")
    pattern = re.compile(
        rf"{re.escape(BEGIN_MARKER)}\s*(.*?)\s*{re.escape(END_MARKER)}",
        re.DOTALL,
    )
    match = pattern.search(normalized)
    if not match:
        raise CryptoMailError(
            "No se encontró un bloque válido entre cabeceras MAILCRYPT."
        )

    b64_payload = "".join(match.group(1).split())
    if not b64_payload:
        raise CryptoMailError("El bloque cifrado está vacío.")
    return b64_payload


def decrypt_message(armored_text: str, password: str) -> str:
    """
    Extrae y descifra un bloque MAILCRYPT (compatible con v1 y v2) devolviendo el texto claro.
    """
    b64_payload = _extract_block(armored_text)

    try:
        raw_envelope = base64.b64decode(b64_payload, validate=True)
        envelope = json.loads(raw_envelope.decode("utf-8"))
    except Exception as exc:
        raise CryptoMailError("El bloque cifrado está corrupto o mal formado.") from exc

    version = envelope.get("v", 1)
    if version not in (1, 2):
        raise CryptoMailError(f"Versión de sobre no soportada: {version}")

    try:
        iterations = int(envelope.get("iter", DEFAULT_ITERATIONS))
        salt = base64.b64decode(envelope["salt"], validate=True)
        nonce = base64.b64decode(envelope["nonce"], validate=True)
        ciphertext = base64.b64decode(envelope["ct"], validate=True)
    except Exception as exc:
        raise CryptoMailError("Faltan parámetros criptográficos o están dañados.") from exc

    key = _derive_key(password, salt, iterations)
    aesgcm = AESGCM(key)
    aad = AAD_TEXT_V1 if version == 1 else AAD_TEXT_V2

    try:
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoMailError(
            "Contraseña incorrecta o mensaje alterado durante la transmisión."
        ) from exc

    try:
        return plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CryptoMailError("El contenido descifrado no es texto UTF-8 válido.") from exc


def encrypt_bytes(
    data: bytes,
    password: str,
    original_filename: str = "archivo.bin",
    compress: bool = True,
    iterations: int = DEFAULT_ITERATIONS,
) -> bytes:
    """
    Cifra bytes arbitrarios (PDF, DOCX, XLSX, ZIP, etc.) y empaqueta metadatos
    del nombre original dentro del contenedor autenticado .mcrypt.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise CryptoMailError("Los datos a cifrar deben ser binarios.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = _derive_key(password, salt, iterations)

    payload_bytes = zlib.compress(bytes(data), level=6) if compress else bytes(data)

    header = {
        "v": 2,
        "type": "file",
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iter": iterations,
        "compressed": bool(compress),
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
    }
    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    if len(header_bytes) > 65535:
        raise CryptoMailError("Cabecera de archivo demasiado grande.")

    # Empaquetamos el nombre original junto al contenido dentro de la carga cifrada
    # para proteger también la confidencialidad del nombre del documento.
    safe_name = os.path.basename(original_filename or "archivo.bin").encode("utf-8")
    if len(safe_name) > 65535:
        raise CryptoMailError("El nombre del archivo es demasiado largo.")

    inner_plaintext = len(safe_name).to_bytes(2, "big") + safe_name + payload_bytes
    aad = AAD_FILE_V2 + b":" + header_bytes

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, inner_plaintext, aad)

    return FILE_MAGIC + len(header_bytes).to_bytes(2, "big") + header_bytes + ciphertext


def decrypt_bytes(container_data: bytes, password: str) -> Tuple[str, bytes]:
    """
    Descifra un contenedor binario .mcrypt y devuelve (nombre_original, bytes_originales).
    """
    if not container_data or len(container_data) < len(FILE_MAGIC) + 2:
        raise CryptoMailError("Archivo cifrado inválido o truncado.")

    if not container_data.startswith(FILE_MAGIC):
        raise CryptoMailError("El archivo no tiene formato MailCrypt v2 (.mcrypt).")

    offset = len(FILE_MAGIC)
    header_len = int.from_bytes(container_data[offset : offset + 2], "big")
    offset += 2

    if len(container_data) < offset + header_len + 16:
        raise CryptoMailError("Contenedor .mcrypt incompleto o dañado.")

    header_bytes = container_data[offset : offset + header_len]
    ciphertext = container_data[offset + header_len :]

    try:
        header = json.loads(header_bytes.decode("utf-8"))
        if header.get("v") != 2 or header.get("type") != "file":
            raise CryptoMailError("Tipo o versión de contenedor no soportada.")
        iterations = int(header.get("iter", DEFAULT_ITERATIONS))
        compressed = bool(header.get("compressed", False))
        salt = base64.b64decode(header["salt"], validate=True)
        nonce = base64.b64decode(header["nonce"], validate=True)
    except CryptoMailError:
        raise
    except Exception as exc:
        raise CryptoMailError("Metadatos del archivo cifrado corruptos.") from exc

    key = _derive_key(password, salt, iterations)
    aesgcm = AESGCM(key)
    aad = AAD_FILE_V2 + b":" + header_bytes

    try:
        inner_plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoMailError(
            "Contraseña incorrecta o archivo alterado."
        ) from exc

    if len(inner_plaintext) < 2:
        raise CryptoMailError("Estructura interna del archivo descifrado inválida.")

    name_len = int.from_bytes(inner_plaintext[:2], "big")
    if len(inner_plaintext) < 2 + name_len:
        raise CryptoMailError("Nombre de archivo interno corrupto.")

    original_filename = os.path.basename(
        inner_plaintext[2 : 2 + name_len].decode("utf-8", errors="replace")
    ) or "archivo_recuperado.bin"
    raw_payload = inner_plaintext[2 + name_len :]

    if compressed:
        try:
            raw_payload = zlib.decompress(raw_payload)
        except zlib.error as exc:
            raise CryptoMailError("Error al descomprimir el contenido descifrado.") from exc

    return original_filename, raw_payload


def encrypt_file(
    input_path: Union[str, Path],
    output_path: Union[str, Path, None],
    password: str,
    compress: bool = True,
) -> Path:
    """
    Cifra cualquier archivo (PDF, DOCX, XLSX, ZIP, etc.) a un contenedor .mcrypt.
    """
    src = Path(input_path)
    if not src.is_file():
        raise CryptoMailError(f"No existe el archivo de origen: {src}")

    dst = Path(output_path) if output_path else src.with_name(src.name + ".mcrypt")
    data = src.read_bytes()
    encrypted = encrypt_bytes(
        data=data,
        password=password,
        original_filename=src.name,
        compress=compress,
    )
    dst.write_bytes(encrypted)
    return dst


def decrypt_file(
    input_path: Union[str, Path],
    output_dir_or_file: Union[str, Path, None],
    password: str,
) -> Path:
    """
    Descifra un archivo .mcrypt restaurando su nombre original si se indica un directorio
    o guardando en la ruta exacta especificada.
    """
    src = Path(input_path)
    if not src.is_file():
        raise CryptoMailError(f"No existe el archivo cifrado: {src}")

    container = src.read_bytes()
    original_name, raw_data = decrypt_bytes(container, password)

    if output_dir_or_file is None:
        dst = src.parent / original_name
    else:
        target = Path(output_dir_or_file)
        if target.is_dir():
            dst = target / original_name
        else:
            dst = target

    dst.write_bytes(raw_data)
    return dst
