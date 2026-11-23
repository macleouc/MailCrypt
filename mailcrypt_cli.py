#!/usr/bin/env python3
"""CLI para cifrar y descifrar mensajes de correo usando AES-256-GCM."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path
from typing import List, Optional

from crypto_mail_core import (
    CryptoMailError,
    KDF_ITERACIONES_DEFECTO,
    cifrar_para_correo,
    descifrar_de_correo,
)


def _leer_entrada(texto: Optional[str], archivo: Optional[str]) -> str:
    if texto is not None:
        return texto
    if archivo is not None:
        return Path(archivo).read_text(encoding="utf-8")
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise CryptoMailError(
        "Debes proporcionar texto con -t/--texto, un archivo con -f/--archivo o datos por stdin."
    )


def _escribir_salida(contenido: str, salida: Optional[str]) -> None:
    if salida is not None:
        Path(salida).write_text(contenido, encoding="utf-8")
    else:
        print(contenido)


def _obtener_password(confirmar: bool = False) -> str:
    # Permite pasar contraseña vía variable de entorno si se automatiza en scripts
    env_pass = os.environ.get("MAILCRYPT_PASSWORD")
    if env_pass:
        return env_pass

    pw1 = getpass.getpass("Contraseña: ")
    if not pw1:
        raise CryptoMailError("La contraseña no puede estar vacía.")

    if confirmar:
        pw2 = getpass.getpass("Confirmar contraseña: ")
        if pw1 != pw2:
            raise CryptoMailError("Las contraseñas no coinciden.")

    return pw1


def _construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailcrypt_cli.py",
        description="Cifra y descifra texto o archivos para enviar por correo (AES-256-GCM).",
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    p_enc = sub.add_parser("cifrar", help="Cifra un texto o archivo para correo.")
    p_enc.add_argument("-t", "--texto", help="Texto en claro a cifrar.")
    p_enc.add_argument("-f", "--archivo", help="Archivo de texto en claro a cifrar.")
    p_enc.add_argument("-o", "--salida", help="Archivo donde guardar el bloque cifrado.")
    p_enc.add_argument(
        "--iteraciones",
        type=int,
        default=KDF_ITERACIONES_DEFECTO,
        help=f"Iteraciones PBKDF2 (por defecto: {KDF_ITERACIONES_DEFECTO}).",
    )

    p_dec = sub.add_parser("descifrar", help="Descifra un bloque o archivo cifrado.")
    p_dec.add_argument("-t", "--texto", help="Bloque cifrado a descifrar.")
    p_dec.add_argument("-f", "--archivo", help="Archivo que contiene el bloque cifrado.")
    p_dec.add_argument("-o", "--salida", help="Archivo donde guardar el texto descifrado.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _construir_parser()
    args = parser.parse_args(argv)

    try:
        entrada = _leer_entrada(args.texto, args.archivo)

        if args.comando == "cifrar":
            password = _obtener_password(confirmar=True)
            resultado = cifrar_para_correo(entrada, password, iteraciones=args.iteraciones)
            _escribir_salida(resultado, args.salida)
            return 0

        if args.comando == "descifrar":
            password = _obtener_password(confirmar=False)
            resultado = descifrar_de_correo(entrada, password)
            _escribir_salida(resultado, args.salida)
            return 0

    except CryptoMailError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Error inesperado: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
