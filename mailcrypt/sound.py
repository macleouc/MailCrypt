"""
Sonido de aviso para mensajes nuevos, sin dependencias: usa lo que trae cada sistema y, si no hay nada, el pitido de Tk.
Nunca bloquea ni lanza excepciones: un fallo de audio no debe afectar al chat.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, List, Optional

_MIN_INTERVAL = 1.0  # segundos: ráfagas de mensajes = un solo aviso
_last = 0.0
_lock = threading.Lock()

_FREEDESKTOP = (
    "/usr/share/sounds/freedesktop/stereo/message-new-instant.oga",
    "/usr/share/sounds/freedesktop/stereo/message.oga",
    "/usr/share/sounds/freedesktop/stereo/complete.oga",
    "/usr/share/sounds/ubuntu/stereo/message-new-instant.ogg",
)
_MAC_SOUNDS = ("/System/Library/Sounds/Glass.aiff", "/System/Library/Sounds/Ping.aiff")


def _first_existing(paths) -> Optional[str]:
    for p in paths:
        try:
            if Path(p).is_file():
                return p
        except OSError:
            continue
    return None


def _linux_command() -> Optional[List[str]]:
    if shutil.which("canberra-gtk-play"):
        return ["canberra-gtk-play", "-i", "message-new-instant", "-d", "MailCrypt"]
    snd = _first_existing(_FREEDESKTOP)
    if snd:
        for player in ("paplay", "pw-play", "pw-cat", "aplay"):
            exe = shutil.which(player)
            if exe:
                return [exe, "--playback", snd] if player == "pw-cat" else [exe, snd]
    return None


def _spawn(cmd: List[str]) -> bool:
    try:
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except OSError:
        return False


def play_notification(fallback: Optional[Callable[[], None]] = None, force: bool = False) -> bool:
    """Reproduce el aviso. `fallback` (p. ej. `widget.bell`) se usa si el sistema no tiene otra forma. Devuelve si sonó algo."""
    global _last
    with _lock:
        now = time.monotonic()
        if not force and now - _last < _MIN_INTERVAL:
            return False
        _last = now
    try:
        if sys.platform.startswith("win"):
            import winsound  # type: ignore

            winsound.PlaySound("SystemAsterisk", winsound.SND_ALIAS | winsound.SND_ASYNC)
            return True
        if sys.platform == "darwin":
            snd = _first_existing(_MAC_SOUNDS)
            if snd and shutil.which("afplay") and _spawn(["afplay", snd]):
                return True
        else:
            cmd = _linux_command()
            if cmd and _spawn(cmd):
                return True
    except Exception:  # noqa: BLE001 - el audio nunca debe romper la aplicación
        pass
    if fallback is not None:
        try:
            fallback()
            return True
        except Exception:  # noqa: BLE001
            return False
    return False
