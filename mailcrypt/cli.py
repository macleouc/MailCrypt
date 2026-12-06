#!/usr/bin/env python3
"""Interfaz de línea de comandos de MailCrypt v3."""

from __future__ import annotations

import argparse
import getpass
import os
import stat
import sys
import tempfile
import threading
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .core import (
    CryptoMailError,
    decrypt_file,
    decrypt_message,
    encrypt_file,
    encrypt_message,
)
from . import tailscale_net
from .p2p import (
    DEFAULT_TTL,
    Invitation,
    P2PCancelled,
    P2PError,
    P2PHost,
    SecureChannel,
    connect,
    receive_files,
    send_files,
)
from .passwords import DEFAULT_WORDS, estimate_strength, generate_passphrase, passphrase_entropy_bits


# --------------------------------------------------------------------------- #
# Utilidades
# --------------------------------------------------------------------------- #
def _read_password_file(path: str) -> str:
    p = Path(path)
    try:
        if os.name == "posix" and p.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            print(f"Aviso: {p} es legible por otros usuarios; usa chmod 600.", file=sys.stderr)
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise CryptoMailError(f"No se pudo leer el archivo de contraseña: {exc}") from exc
    pwd = text.split("\n", 1)[0].rstrip("\r")
    if not pwd:
        raise CryptoMailError("El archivo de contraseña está vacío.")
    return pwd


def _get_password(args: argparse.Namespace, confirm: bool) -> str:
    """Orden: --clave-archivo, variable MAILCRYPT_PASSWORD (menos segura), petición interactiva."""
    if getattr(args, "clave_archivo", None):
        return _read_password_file(args.clave_archivo)
    env = os.environ.get("MAILCRYPT_PASSWORD")
    if env:
        return env
    pwd = getpass.getpass("Contraseña: ")
    if not pwd:
        raise CryptoMailError("La contraseña no puede estar vacía.")
    if confirm:
        if confirm and getpass.getpass("Confirma la contraseña: ") != pwd:
            raise CryptoMailError("Las contraseñas no coinciden.")
        s = estimate_strength(pwd)
        print(f"Fortaleza estimada: {s.label}", file=sys.stderr)
    return pwd


def _progress_printer(label: str = ""):
    last = {"pct": -1}

    def cb(*args) -> None:
        name, done, total = (args if len(args) == 3 else (label, args[0], args[1]))
        pct = int(done * 100 / total) if total else 100
        if pct != last["pct"] and sys.stderr.isatty():
            last["pct"] = pct
            print(f"\r  {name}: {pct:3d}%", end="", file=sys.stderr, flush=True)
            if pct >= 100:
                print(file=sys.stderr)

    return cb


# --------------------------------------------------------------------------- #
# Cifrado local
# --------------------------------------------------------------------------- #
def cmd_cifrar(args: argparse.Namespace) -> int:
    if args.archivo_binario:
        password = _get_password(args, confirm=True)
        out = encrypt_file(
            args.archivo_binario,
            args.salida,
            password,
            compress=not args.sin_compresion,
            overwrite=args.sobrescribir,
            progress=_progress_printer("cifrando"),
        )
        print(f"Archivo cifrado correctamente: {out}")
        return 0

    if args.texto is not None:
        plaintext = args.texto
    elif args.archivo is not None:
        plaintext = Path(args.archivo).read_text(encoding="utf-8")
    else:
        if sys.stdin.isatty():
            print("Introduce el texto a cifrar y pulsa Ctrl+D (Linux/macOS) o Ctrl+Z + Enter (Windows):")
        plaintext = sys.stdin.read()
    password = _get_password(args, confirm=True)
    armored = encrypt_message(plaintext, password)
    if args.salida:
        _write_text(Path(args.salida), armored + "\n", args.sobrescribir)
        print(f"Mensaje cifrado guardado en: {args.salida}")
    else:
        print(armored)
    return 0


def _write_text(path: Path, text: str, overwrite: bool) -> None:
    if path.exists() and not overwrite:
        raise CryptoMailError(f"{path} ya existe. Usa --sobrescribir si quieres reemplazarlo.")
    path.write_text(text, encoding="utf-8")


def cmd_descifrar(args: argparse.Namespace) -> int:
    password = _get_password(args, confirm=False)
    if args.archivo_binario:
        out = decrypt_file(
            args.archivo_binario,
            args.salida,
            password,
            overwrite=args.sobrescribir,
            progress=_progress_printer("descifrando"),
        )
        print(f"Archivo descifrado correctamente: {out}")
        return 0
    if args.archivo is not None:
        armored = Path(args.archivo).read_text(encoding="utf-8")
    else:
        if sys.stdin.isatty():
            print("Pega el bloque MAILCRYPT y pulsa Ctrl+D (Linux/macOS) o Ctrl+Z + Enter (Windows):")
        armored = sys.stdin.read()
    plaintext = decrypt_message(armored, password)
    if args.salida:
        _write_text(Path(args.salida), plaintext, args.sobrescribir)
        print(f"Mensaje descifrado guardado en: {args.salida}")
    else:
        print(plaintext)
    return 0


def cmd_tailscale(args: argparse.Namespace) -> int:
    if args.accion == "activar":
        st = tailscale_net.up(
            on_auth_url=lambda u: print(f"Inicia sesión en Tailscale abriendo este enlace:\n  {u}", file=sys.stderr),
            log=lambda m: print(f"  {m}", file=sys.stderr),
        )
    elif args.accion == "desactivar":
        tailscale_net.down()
        st = tailscale_net.status()
    else:
        st = tailscale_net.status()
    print(f"Tailscale: {st.summary}")
    if st.running:
        print(f"  IP: {st.ip4}" + (f"   Nombre: {st.dns_name}" if st.dns_name else ""))
        return 0
    if st.error:
        print(f"  {st.error}", file=sys.stderr)
    return 0 if args.accion == "desactivar" else 1


def cmd_frase(args: argparse.Namespace) -> int:
    phrase = generate_passphrase(args.palabras)
    print(phrase)
    print(
        f"({args.palabras} palabras ≈ {passphrase_entropy_bits(args.palabras):.0f} bits de entropía. "
        "Compártela por un canal distinto al del archivo.)",
        file=sys.stderr,
    )
    return 0


# --------------------------------------------------------------------------- #
# P2P
# --------------------------------------------------------------------------- #
def _open_channel(args: argparse.Namespace, cancel: threading.Event) -> SecureChannel:
    log = lambda m: print(f"  {m}", file=sys.stderr)  # noqa: E731
    if args.invitacion:
        inv = Invitation.decode(args.invitacion)
        return connect(inv, host_override=args.direccion, cancel=cancel, log=log)
    advertise = [args.direccion] if args.direccion else None
    if args.tor and args.tailscale:
        raise ValueError("Usa --tor o --tailscale, no los dos a la vez.")
    bind = ""
    if args.tailscale:
        st = tailscale_net.require_running()
        bind, advertise = st.ip4 or "", [st.ip4 or ""]
        print(f"Tailscale activo: se escucha solo en {bind}.", file=sys.stderr)
    if args.tor and (args.puerto or args.direccion):
        print("Aviso: con --tor se ignoran --puerto y --direccion (no se abre ningún puerto).", file=sys.stderr)
    if args.tor:
        print("Iniciando Tor y creando el servicio onion (puede tardar hasta un minuto)...", file=sys.stderr)
    host = P2PHost(
        bind_address=bind,
        port=0 if args.tor else args.puerto,
        advertise=None if args.tor else advertise,
        ttl=int(args.validez * 60),
        cancel=cancel,
        log=log,
        onion=args.tor,
    )
    try:
        print("\nInvitación (envíala por un canal seguro; es de un solo uso):\n")
        print(f"  {host.invitation_text}\n")
        if args.tor:
            print(f"Esperando conexión por Tor (caduca en {int(args.validez)} min; Ctrl+C para cancelar).", file=sys.stderr)
        else:
            print(
                f"Esperando conexión directa en el puerto {host.invitation.port} "
                f"(caduca en {int(args.validez)} min; Ctrl+C para cancelar).",
                file=sys.stderr,
            )
            print(
                "Recuerda: sin servidor intermedio, este equipo debe ser alcanzable (red local, VPN, "
                "IPv6 o puerto redirigido) y el cortafuegos debe permitir el puerto. "
                "Si no puedes abrir puertos, usa --tor.",
                file=sys.stderr,
            )
        return host.wait_for_peer()
    finally:
        host.close()


def _show_sas(chan: SecureChannel) -> None:
    print(f"Conectado con {chan.peer}.", file=sys.stderr)
    print(
        f"Código de verificación: {chan.sas}  (opcional: compáralo con el otro extremo por "
        "otro canal; si difiere, cancela).",
        file=sys.stderr,
    )


def cmd_p2p_enviar(args: argparse.Namespace) -> int:
    sources: List[Path] = [Path(p) for p in args.archivos]
    for s in sources:
        if not s.is_file():
            raise CryptoMailError(f"No existe el archivo: {s}")
    cancel = threading.Event()
    with tempfile.TemporaryDirectory(prefix="mailcrypt-p2p-") as tmpdir:
        to_send: List[Path] = []
        needs_encrypt = [s for s in sources if not args.sin_cifrar and s.suffix.lower() != ".mcrypt"]
        password = _get_password(args, confirm=True) if needs_encrypt else ""
        for s in sources:
            if s in needs_encrypt:
                out = Path(tmpdir) / (s.name + ".mcrypt")
                print(f"Cifrando {s.name} ...", file=sys.stderr)
                to_send.append(encrypt_file(s, out, password, progress=_progress_printer(s.name)))
            else:
                to_send.append(s)
        if args.sin_cifrar:
            print(
                "Aviso: se enviará sin contenedor .mcrypt; solo estará protegido durante el tránsito.",
                file=sys.stderr,
            )
        try:
            with _open_channel(args, cancel) as chan:
                _show_sas(chan)
                done = send_files(
                    chan, to_send, progress=_progress_printer(), log=lambda m: print(f"  {m}", file=sys.stderr)
                )
        except KeyboardInterrupt:
            cancel.set()
            print("\nCancelado.", file=sys.stderr)
            return 130
    print(f"Enviados y verificados: {len(done)} de {len(to_send)} archivo(s).")
    return 0 if len(done) == len(to_send) else 2


def cmd_p2p_recibir(args: argparse.Namespace) -> int:
    dest = Path(args.destino)
    dest.mkdir(parents=True, exist_ok=True)
    cancel = threading.Event()

    def on_offer(name: str, size: int) -> bool:
        print(f"\nOferta de archivo: «{name}» ({size / 1_048_576:.2f} MiB)", file=sys.stderr)
        if args.aceptar_todo:
            return True
        if not sys.stdin.isatty():
            print("  (sin terminal interactiva: se rechaza; usa --aceptar-todo)", file=sys.stderr)
            return False
        return input("¿Aceptar? [s/N]: ").strip().lower() in ("s", "si", "sí", "y", "yes")

    try:
        with _open_channel(args, cancel) as chan:
            _show_sas(chan)
            got = receive_files(
                chan,
                dest,
                on_offer=on_offer,
                progress=_progress_printer(),
                log=lambda m: print(f"  {m}", file=sys.stderr),
            )
    except KeyboardInterrupt:
        cancel.set()
        print("\nCancelado.", file=sys.stderr)
        return 130
    for p in got:
        print(f"Guardado: {p}")
    print("Los archivos .mcrypt se descifran con: mailcrypt descifrar -b ARCHIVO.mcrypt")
    return 0


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #
def _add_password_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--clave-archivo",
        metavar="RUTA",
        help="Lee la contraseña de la primera línea de este archivo (chmod 600). "
        "También se admite la variable MAILCRYPT_PASSWORD (menos segura).",
    )


def _add_net_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--invitacion", "-i", help="Invitación recibida (MC1-...). Sin ella, este equipo crea una y espera.")
    p.add_argument("--puerto", type=int, default=0, help="Puerto de escucha (0 = aleatorio)")
    p.add_argument("--direccion", help="IP o nombre a anunciar en la invitación (o, al conectar, a usar en su lugar)")
    p.add_argument("--validez", type=float, default=DEFAULT_TTL / 60, help="Minutos de validez de la invitación (10)")
    p.add_argument(
        "--tailscale",
        action="store_true",
        help="Al crear la invitación, escuchar solo en tu IP de Tailscale y anunciarla (Tailscale debe estar activo; "
        "la otra persona también lo necesita).",
    )
    p.add_argument(
        "--tor",
        action="store_true",
        help="Al crear la invitación, usar un servicio onion de Tor: no hace falta abrir puertos ni tener IP pública "
        "(requiere tener Tor instalado). Al conectar, Tor se usa automáticamente si la invitación lo pide.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailcrypt",
        description="MailCrypt v3 — cifrado de texto y documentos, y envío P2P directo por invitación.",
    )
    parser.add_argument("--version", action="version", version=f"MailCrypt {__version__}")
    sub = parser.add_subparsers(dest="comando", required=True)

    enc = sub.add_parser("cifrar", help="Cifra un mensaje de texto o un archivo")
    g = enc.add_mutually_exclusive_group()
    g.add_argument("-t", "--texto", help="Texto plano a cifrar")
    g.add_argument("-f", "--archivo", help="Archivo de texto UTF-8 a cifrar como bloque de correo")
    g.add_argument("-b", "--archivo-binario", help="Documento (PDF, DOCX, XLSX, ZIP...) a cifrar en .mcrypt")
    enc.add_argument("-o", "--salida", help="Ruta de salida")
    enc.add_argument("--sin-compresion", action="store_true", help="No comprimir antes de cifrar")
    enc.add_argument("--sobrescribir", action="store_true", help="Permite reemplazar el archivo de salida")
    _add_password_opts(enc)
    enc.set_defaults(func=cmd_cifrar)

    dec = sub.add_parser("descifrar", help="Descifra un bloque de correo o un archivo .mcrypt")
    g = dec.add_mutually_exclusive_group()
    g.add_argument("-f", "--archivo", help="Archivo de texto con el bloque MAILCRYPT")
    g.add_argument("-b", "--archivo-binario", help="Archivo .mcrypt a restaurar")
    dec.add_argument("-o", "--salida", help="Archivo o carpeta de destino")
    dec.add_argument("--sobrescribir", action="store_true", help="Permite reemplazar el archivo de salida")
    _add_password_opts(dec)
    dec.set_defaults(func=cmd_descifrar)

    ph = sub.add_parser("frase", help="Genera una frase de paso segura (estilo Diceware)")
    ph.add_argument("-n", "--palabras", type=int, default=DEFAULT_WORDS, help=f"Palabras (por defecto {DEFAULT_WORDS})")
    ph.set_defaults(func=cmd_frase)

    tsp = sub.add_parser("tailscale", help="Estado y activación de Tailscale para la conexión directa")
    tsp.add_argument("accion", nargs="?", default="estado", choices=["estado", "activar", "desactivar"])
    tsp.set_defaults(func=cmd_tailscale)

    p2p = sub.add_parser("p2p", help="Envío/recepción directa de archivos entre dos equipos (sin servidor)")
    p2p_sub = p2p.add_subparsers(dest="accion", required=True)

    send = p2p_sub.add_parser("enviar", help="Envía archivos (cifrados en .mcrypt por defecto)")
    send.add_argument("archivos", nargs="+", help="Archivos a enviar")
    send.add_argument("--sin-cifrar", action="store_true", help="No crear contenedor .mcrypt (solo cifrado de tránsito)")
    _add_net_opts(send)
    _add_password_opts(send)
    send.set_defaults(func=cmd_p2p_enviar)

    recv = p2p_sub.add_parser("recibir", help="Recibe archivos")
    recv.add_argument("-d", "--destino", default=".", help="Carpeta donde guardar (por defecto, la actual)")
    recv.add_argument("--aceptar-todo", action="store_true", help="Acepta las ofertas sin preguntar")
    _add_net_opts(recv)
    recv.set_defaults(func=cmd_p2p_recibir)
    return parser


def _install_sigterm_handler() -> None:
    """SIGTERM (kill, cierre del terminal) se trata como Ctrl+C para que se limpie Tor y los temporales."""
    import signal

    if threading.current_thread() is threading.main_thread() and hasattr(signal, "SIGTERM"):
        try:
            signal.signal(signal.SIGTERM, lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt()))
        except (ValueError, OSError):
            pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    _install_sigterm_handler()
    try:
        return args.func(args)
    except P2PCancelled as exc:
        print(f"Cancelado: {exc}", file=sys.stderr)
        return 130
    except (CryptoMailError, P2PError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error de entrada/salida: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelado.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
