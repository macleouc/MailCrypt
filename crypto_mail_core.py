#!/usr/bin/env python3
"""Núcleo de cifrado autenticado (AES-256-GCM) para compartir por correo."""

from __future__ import annotations

import base64
import json
import re
import secrets
from typing import Any, Dict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

CABECERA_INICIO = "-----BEGIN MAILCRYPT MESSAGE-----"
CABECERA_FIN = "-----END MAILCRYPT MESSAGE-----"

VERSION_FORMATO = 1
KDF_ITERACIONES_DEFECTO = 300_000
SALT_BYTES = 16
NONCE_BYTES = 12
CLAVE_BYTES = 32  # 256 bits para AES-256-GCM


class CryptoMailError(ValueError):
    """Error controlado en cifrado, descifrado o formato del sobre."""


def _derivar_clave_aes256(
    password: str,
    salt: bytes,
    iteraciones: int = KDF_ITERACIONES_DEFECTO,
) -> bytes:
    if not isinstance(password, str) or not password:
        raise CryptoMailError("La contraseña no puede estar vacía.")
    if iteraciones < 50_000:
        raise CryptoMailError("Número de iteraciones PBKDF2 demasiado bajo.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=CLAVE_BYTES,
        salt=salt,
        iterations=iteraciones,
    )
    return kdf.derive(password.encode("utf-8"))


def cifrar_para_correo(
    texto_plano: str,
    password: str,
    iteraciones: int = KDF_ITERACIONES_DEFECTO,
) -> str:
    """Cifra un texto UTF-8 con AES-256-GCM y devuelve un sobre de texto listo para correo."""
    if not isinstance(texto_plano, str) or texto_plano == "":
        raise CryptoMailError("El texto a cifrar no puede estar vacío.")

    salt = secrets.token_bytes(SALT_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    clave = _derivar_clave_aes256(password, salt, iteraciones=iteraciones)

    # Datos asociados autenticados (AAD) para ligar versión y parámetros al tag GCM
    aad = f"mailcrypt|v={VERSION_FORMATO}|kdf=pbkdf2-sha256|iter={iteraciones}".encode("utf-8")

    aesgcm = AESGCM(clave)
    # En cryptography, encrypt() devuelve ciphertext + 16 bytes de tag GCM concatenados
    ct_y_tag = aesgcm.encrypt(nonce, texto_plano.encode("utf-8"), aad)

    sobre: Dict[str, Any] = {
        "v": VERSION_FORMATO,
        "kdf": "pbkdf2-sha256",
        "iter": iteraciones,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "data": base64.b64encode(ct_y_tag).decode("ascii"),
    }

    cuerpo_b64 = base64.b64encode(
        json.dumps(sobre, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")

    # Cortamos en líneas de 76 caracteres para facilitar el envío por correo
    lineas_b64 = "\n".join(cuerpo_b64[i : i + 76] for i in range(0, len(cuerpo_b64), 76))
    return f"{CABECERA_INICIO}\n{lineas_b64}\n{CABECERA_FIN}"


def _extraer_payload_b64(sobre_texto: str) -> str:
    if not isinstance(sobre_texto, str) or not sobre_texto.strip():
        raise CryptoMailError("No se ha proporcionado ningún mensaje cifrado.")

    texto = sobre_texto.strip()
    if CABECERA_INICIO in texto or CABECERA_FIN in texto:
        patron = re.compile(
            rf"{re.escape(CABECERA_INICIO)}(.*?){re.escape(CABECERA_FIN)}",
            re.DOTALL,
        )
        coincidencias = patron.findall(texto)
        if len(coincidencias) != 1:
            raise CryptoMailError(
                "El bloque cifrado no tiene delimitadores válidos o contiene más de un mensaje."
            )
        contenido_interno = coincidencias[0]
    else:
        contenido_interno = texto

    # Elimina espacios, saltos de línea o tabulaciones introducidos por el cliente de correo
    limpio = re.sub(r"\s+", "", contenido_interno)
    if not limpio:
        raise CryptoMailError("El contenido cifrado está vacío.")
    return limpio


def descifrar_de_correo(sobre_texto: str, password: str) -> str:
    """Verifica autenticidad y descifra un sobre generado con cifrar_para_correo."""
    if not isinstance(password, str) or not password:
        raise CryptoMailError("Debes introducir la contraseña para descifrar.")

    payload_b64 = _extraer_payload_b64(sobre_texto)

    try:
        sobre_raw = base64.b64decode(payload_b64, validate=True)
        sobre = json.loads(sobre_raw.decode("utf-8"))
    except Exception as exc:
        raise CryptoMailError("El mensaje cifrado está corrupto o mal formateado.") from exc

    if not isinstance(sobre, dict):
        raise CryptoMailError("Estructura del sobre cifrado inválida.")

    version = sobre.get("v")
    if version != VERSION_FORMATO:
        raise CryptoMailError(f"Versión de sobre no soportada: {version!r}.")

    kdf_nombre = sobre.get("kdf")
    if kdf_nombre != "pbkdf2-sha256":
        raise CryptoMailError(f"KDF no soportada: {kdf_nombre!r}.")

    try:
        iteraciones = int(sobre["iter"])
        salt = base64.b64decode(str(sobre["salt"]), validate=True)
        nonce = base64.b64decode(str(sobre["nonce"]), validate=True)
        ct_y_tag = base64.b64decode(str(sobre["data"]), validate=True)
    except Exception as exc:
        raise CryptoMailError("Campos criptográficos inválidos o corruptos en el sobre.") from exc

    if len(salt) < 8 or len(nonce) < 12 or len(ct_y_tag) < 16:
        raise CryptoMailError("Longitud inválida en los parámetros criptográficos del sobre.")

    clave = _derivar_clave_aes256(password, salt, iteraciones=iteraciones)
    aad = f"mailcrypt|v={version}|kdf={kdf_nombre}|iter={iteraciones}".encode("utf-8")

    aesgcm = AESGCM(clave)
    try:
        plano_bytes = aesgcm.decrypt(nonce, ct_y_tag, aad)
    except InvalidTag as exc:
        raise CryptoMailError(
            "Contraseña incorrecta o mensaje alterado/corrupto: no se pudo autenticar."
        ) from exc

    try:
        return plano_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CryptoMailError("El contenido descifrado no es texto UTF-8 válido.") from exc


if __name__ == "__main__":
    # Pequeña comprobación rápida de ida y vuelta
    bloque = cifrar_para_correo(
        "Informe confidencial\nLínea 2 con acentos: áéíóú ñ.",
        "PasswordDePrueba123!",
    )
    print(bloque)
    recuperado = descifrar_de_correo(bloque, "PasswordDePrueba123!")
    assert recuperado == "Informe confidencial\nLínea 2 con acentos: áéíóú ñ."
    print("\nOK: Cifrado y descifrado verificados.")
