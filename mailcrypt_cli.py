#!/usr/bin/env python3
"""
Interfaz de línea de comandos (CLI) para MailCrypt v2.
Soporta cifrado/descifrado de texto para correo electrónico y de archivos binarios
(PDF, DOCX, XLSX, ZIP, imágenes, etc.).
"""

import argparse
import getpass
import os
import sys
from pathlib import Path

from crypto_mail_core import (
    CryptoMailError,
    decrypt_file,
    decrypt_message,
    encrypt_file,
    encrypt_message,
)


def _get_password(confirm: bool = False) -> str:
    env_pass = os.environ.get("MAILCRYPT_PASSWORD")
    if env_pass:
        return env_pass

    pwd = getpass.getpass("Contraseña: ")
    if not pwd:
        raise CryptoMailError("La contraseña no puede estar vacía.")
    if confirm:
        pwd2 = getpass.getpass("Confirma la contraseña: ")
        if pwd != pwd2:
            raise CryptoMailError("Las contraseñas no coinciden.")
    return pwd


def cmd_cifrar(args: argparse.Namespace) -> int:
    password = _get_password(confirm=True)

    # Modo archivo binario (PDF, DOCX, XLSX, etc.)
    if args.archivo_binario:
        out_path = encrypt_file(
            input_path=args.archivo_binario,
            output_path=args.salida,
            password=password,
            compress=not args.sin_compresion,
        )
        print(f"Archivo cifrado correctamente: {out_path}")
        return 0

    # Modo texto para correo electrónico
    if args.texto is not None:
        plaintext = args.texto
    elif args.archivo is not None:
        plaintext = Path(args.archivo).read_text(encoding="utf-8")
    else:
        if sys.stdin.isatty():
            print("Introduce el texto a cifrar y pulsa Ctrl+D (Linux/macOS) o Ctrl+Z + Enter (Windows):")
        plaintext = sys.stdin.read()

    armored = encrypt_message(plaintext, password)
    if args.salida:
        Path(args.salida).write_text(armored + "\n", encoding="utf-8")
        print(f"Mensaje cifrado guardado en: {args.salida}")
    else:
        print(armored)
    return 0


def cmd_descifrar(args: argparse.Namespace) -> int:
    password = _get_password(confirm=False)

    # Modo archivo binario (.mcrypt)
    if args.archivo_binario:
        out_path = decrypt_file(
            input_path=args.archivo_binario,
            output_dir_or_file=args.salida,
            password=password,
        )
        print(f"Archivo descifrado correctamente: {out_path}")
        return 0

    # Modo texto de correo electrónico
    if args.archivo is not None:
        armored = Path(args.archivo).read_text(encoding="utf-8")
    else:
        if sys.stdin.isatty():
            print("Pega el bloque MAILCRYPT y pulsa Ctrl+D (Linux/macOS) o Ctrl+Z + Enter (Windows):")
        armored = sys.stdin.read()

    plaintext = decrypt_message(armored, password)
    if args.salida:
        Path(args.salida).write_text(plaintext, encoding="utf-8")
        print(f"Mensaje descifrado guardado en: {args.salida}")
    else:
        print(plaintext)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailcrypt",
        description="MailCrypt v2 — Cifrado seguro de texto y documentos (PDF, DOCX, XLSX) para correo.",
    )
    subparsers = parser.add_subparsers(dest="comando", required=True)

    # Subcomando cifrar
    p_enc = subparsers.add_parser("cifrar", help="Cifra un mensaje de texto o un archivo binario")
    group_enc = p_enc.add_mutually_exclusive_group()
    group_enc.add_argument("-t", "--texto", help="Texto plano a cifrar directamente")
    group_enc.add_argument("-f", "--archivo", help="Archivo de texto UTF-8 a cifrar como bloque de correo")
    group_enc.add_argument(
        "-b",
        "--archivo-binario",
        help="Documento o archivo binario (PDF, DOCX, XLSX, ZIP...) a cifrar en formato .mcrypt",
    )
    p_enc.add_argument("-o", "--salida", help="Ruta del archivo de salida")
    p_enc.add_argument(
        "--sin-compresion",
        action="store_true",
        help="Desactiva la compresión zlib previa al cifrado binario",
    )
    p_enc.set_defaults(func=cmd_cifrar)

    # Subcomando descifrar
    p_dec = subparsers.add_parser("descifrar", help="Descifra un bloque de correo o un archivo .mcrypt")
    group_dec = p_dec.add_mutually_exclusive_group()
    group_dec.add_argument("-f", "--archivo", help="Archivo de texto con bloque MAILCRYPT")
    group_dec.add_argument(
        "-b",
        "--archivo-binario",
        help="Archivo binario cifrado (.mcrypt) a restaurar",
    )
    p_dec.add_argument(
        "-o",
        "--salida",
        help="Archivo o carpeta de destino (en modo binario restaura el nombre original si es carpeta)",
    )
    p_dec.set_defaults(func=cmd_descifrar)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except CryptoMailError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error de entrada/salida: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
