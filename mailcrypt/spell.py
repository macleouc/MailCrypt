"""
Corrector ortográfico LOCAL para el chat. Nada de lo que escribes sale del equipo.

Dos motores, por orden de preferencia:
  1. Hunspell (programa del sistema, `hunspell`, con sus diccionarios `hunspell-es`, `hunspell-en-us`...): la mejor calidad.
  2. pyspellchecker (paquete de Python con los diccionarios incluidos): el que lleva el .exe de Windows.
Si no hay ninguno, el corrector queda desactivado y el chat funciona igual.
"""

from __future__ import annotations

import atexit
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

# Letras (con acentos y ñ) y apóstrofos internos: «don't», «l'aigua». Las cifras no se corrigen.
WORD_RE = re.compile(r"[^\W\d_]+(?:['’][^\W\d_]+)*", re.UNICODE)

LANGUAGES = {"es": "Español", "en": "English", "es+en": "Español + English"}
_MAX_WORD = 40
_MAX_CACHE = 5000

_DICT_DIRS = (
    "/usr/share/hunspell", "/usr/share/myspell", "/usr/share/myspell/dicts", "/usr/local/share/hunspell",
    "/Library/Spelling", "/opt/homebrew/share/hunspell",
)


def split_words(text: str) -> List[tuple]:
    """Devuelve (inicio, fin, palabra) de cada palabra del texto."""
    return [(m.start(), m.end(), m.group(0)) for m in WORD_RE.finditer(text) if len(m.group(0)) <= _MAX_WORD]


def _norm(word: str) -> str:
    return word.replace("’", "'")


class SpellBackend:
    name = "?"
    languages: Set[str] = set()

    def misspelled(self, words: Iterable[str]) -> Set[str]:  # pragma: no cover - interfaz
        raise NotImplementedError

    def suggest(self, word: str, limit: int = 6) -> List[str]:  # pragma: no cover - interfaz
        raise NotImplementedError

    def close(self) -> None:
        pass


# --------------------------------------------------------------------------- Hunspell
def find_hunspell() -> Optional[str]:
    env = os.environ.get("MAILCRYPT_HUNSPELL")
    if env and os.access(env, os.X_OK):
        return env
    return shutil.which("hunspell")


def hunspell_dictionaries() -> Dict[str, Path]:
    """Idioma ('es' o 'en') → ruta del diccionario sin extensión (prefiere es_ES y en_US)."""
    found: Dict[str, Path] = {}
    extra = os.environ.get("MAILCRYPT_HUNSPELL_DIR")
    dirs = ([extra] if extra else []) + list(_DICT_DIRS)
    best: Dict[str, tuple] = {}
    for d in dirs:
        p = Path(d)
        try:
            if not p.is_dir():
                continue
            files = sorted(p.glob("*.dic"))
        except OSError:
            continue
        for f in files:
            stem = f.stem
            lang = stem.split("_")[0].split("-")[0].lower()
            if lang not in ("es", "en") or not f.with_suffix(".aff").exists():
                continue
            rank = 0 if stem in ("es_ES", "en_US") else 1
            if lang not in best or rank < best[lang][0]:
                best[lang] = (rank, f.with_suffix(""))
    for lang, (_r, path) in best.items():
        found[lang] = path
    return found


class HunspellBackend(SpellBackend):
    name = "hunspell"

    def __init__(self, exe: str, dicts: Dict[str, Path], lang: str):
        wanted = [k for k in lang.split("+") if k in dicts]
        if not wanted:
            raise RuntimeError("diccionario no disponible")
        self.languages = set(wanted)
        self._lock = threading.Lock()
        self._cache: Dict[str, List[str]] = {}  # palabra → [] si es correcta, o sugerencias
        self._proc = subprocess.Popen(
            [exe, "-d", ",".join(str(dicts[k]) for k in wanted), "-i", "utf-8", "-a"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform.startswith("win") else 0,
        )
        banner = self._proc.stdout.readline() if self._proc.stdout else b""
        if not banner.startswith(b"@(#)"):
            self.close()
            raise RuntimeError("hunspell no arrancó")
        atexit.register(self.close)

    def _ask(self, word: str) -> List[str]:
        """Pregunta una palabra a hunspell (en modo -a: «*» correcta, «&» con sugerencias, «#» sin ellas)."""
        w = _norm(word)
        if w in self._cache:
            return self._cache[w]
        if self._proc.poll() is not None or not self._proc.stdin or not self._proc.stdout:
            return []
        try:
            self._proc.stdin.write(("^" + w + "\n").encode("utf-8"))
            self._proc.stdin.flush()
            result: List[str] = []
            while True:
                line = self._proc.stdout.readline()
                if not line:  # el proceso murió: no marcar nada como error
                    return []
                text = line.decode("utf-8", "replace").rstrip("\r\n")
                if text == "":
                    break
                if text[0] == "&" and ":" in text:
                    result = [s.strip() for s in text.split(":", 1)[1].split(",") if s.strip()]
                    result = result or ["?"]
                elif text[0] == "#":
                    result = ["?"]
        except (OSError, ValueError):
            return []
        if len(self._cache) > _MAX_CACHE:
            self._cache.clear()
        self._cache[w] = result
        return result

    def misspelled(self, words: Iterable[str]) -> Set[str]:
        with self._lock:
            return {w for w in words if self._ask(w)}

    def suggest(self, word: str, limit: int = 6) -> List[str]:
        with self._lock:
            return [s for s in self._ask(word) if s != "?"][:limit]

    def close(self) -> None:
        try:
            if self._proc.poll() is None:
                self._proc.terminate()
        except OSError:
            pass


# --------------------------------------------------------------------------- pyspellchecker
class PySpellBackend(SpellBackend):
    name = "pyspellchecker"

    def __init__(self, lang: str):
        from spellchecker import SpellChecker  # type: ignore

        self._checkers = []
        for code in lang.split("+"):
            if code in ("es", "en"):
                self._checkers.append(SpellChecker(language=code, distance=1))
        if not self._checkers:
            raise RuntimeError("idioma no disponible")
        self.languages = {c for c in lang.split("+") if c in ("es", "en")}
        self._lock = threading.Lock()

    def misspelled(self, words: Iterable[str]) -> Set[str]:
        with self._lock:
            out = set()
            for w in words:
                lw = _norm(w).lower()
                if not any(lw in c for c in self._checkers):
                    out.add(w)
            return out

    def suggest(self, word: str, limit: int = 6) -> List[str]:
        lw = _norm(word).lower()
        found: List[str] = []
        with self._lock:
            for c in self._checkers:
                cands = c.candidates(lw) or set()
                ranked = sorted((x for x in cands if x != lw), key=lambda x: (-c.word_usage_frequency(x), x))
                for s in ranked:
                    if s not in found:
                        found.append(s)
        found = found[:limit]
        if word[:1].isupper():
            found = [s[:1].upper() + s[1:] for s in found]
        return found


# --------------------------------------------------------------------------- fábrica
def available_languages() -> List[str]:
    """Códigos de idioma que se pueden usar con los motores presentes (vacío = corrector no disponible)."""
    langs: Set[str] = set()
    if find_hunspell():
        langs |= set(hunspell_dictionaries())
    try:
        import spellchecker  # type: ignore  # noqa: F401

        langs |= {"es", "en"}
    except ImportError:
        pass
    out = [k for k in ("es", "en") if k in langs]
    if len(out) == 2:
        out.append("es+en")
    return out


def create_backend(lang: str) -> Optional[SpellBackend]:
    """Crea el motor para ese idioma ('es', 'en' o 'es+en'), o None si no hay ninguno utilizable."""
    exe = find_hunspell()
    if exe:
        dicts = hunspell_dictionaries()
        if all(k in dicts for k in lang.split("+")):
            try:
                return HunspellBackend(exe, dicts, lang)
            except (OSError, RuntimeError):
                pass
    try:
        return PySpellBackend(lang)
    except (ImportError, RuntimeError, OSError):
        return None


def install_hint() -> str:
    if sys.platform.startswith("win"):
        return "El corrector no está disponible en esta instalación."
    return "Para activar el corrector instala: sudo apt install hunspell-es hunspell-en-us"
