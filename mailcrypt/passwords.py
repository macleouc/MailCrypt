"""Generador de frases de paso (lista de 2048 palabras) y estimación de fortaleza."""

from __future__ import annotations

import math
import re
import secrets
import string
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import List

DEFAULT_WORDS = 7  # 7 x 11 bits = 77 bits
_WORDLIST = Path(__file__).resolve().parent / "data" / "wordlist_es.txt"

_COMMON = {
    "password", "contraseña", "contrasena", "123456", "12345678", "qwerty", "abc123",
    "letmein", "iloveyou", "admin", "welcome", "monkey", "dragon", "football", "secreto",
}


@lru_cache(maxsize=1)
def load_wordlist() -> List[str]:
    words = [w.strip() for w in _WORDLIST.read_text(encoding="utf-8").splitlines() if w.strip()]
    if len(words) != 2048 or len(set(words)) != 2048:
        raise RuntimeError("La lista de palabras está dañada (se esperaban 2048 palabras únicas).")
    return words


def passphrase_entropy_bits(word_count: int) -> float:
    return word_count * math.log2(len(load_wordlist()))


def generate_passphrase(word_count: int = DEFAULT_WORDS) -> str:
    """Frase estilo Diceware con `secrets` (CSPRNG). 7 palabras ≈ 77 bits de entropía."""
    if not 4 <= word_count <= 12:
        raise ValueError("El número de palabras debe estar entre 4 y 12.")
    words = load_wordlist()
    return "-".join(secrets.choice(words) for _ in range(word_count))


@dataclass(frozen=True)
class Strength:
    bits: float
    label: str
    level: int  # 0 = muy débil ... 4 = muy robusta


def estimate_strength(password: str) -> Strength:
    """
    Estimación ORIENTATIVA de entropía. Detecta frases generadas por MailCrypt (con entropía
    exacta) y penaliza repeticiones, secuencias y contraseñas comunes en el resto de casos.
    """
    if not password:
        return Strength(0.0, "Sin contraseña", 0)

    try:
        wl = set(load_wordlist())
    except Exception:  # pragma: no cover
        wl = set()
    parts = [p for p in re.split(r"[-\s]+", password.lower()) if p]
    if len(parts) >= 4 and all(p in wl for p in parts):
        bits = len(parts) * math.log2(2048)
    else:
        if password.lower() in _COMMON:
            return Strength(5.0, "Muy débil (contraseña común)", 0)
        pool = 0
        pool += 26 if any(c.islower() for c in password) else 0
        pool += 26 if any(c.isupper() for c in password) else 0
        pool += 10 if any(c.isdigit() for c in password) else 0
        pool += 33 if any(c in string.punctuation or c == " " for c in password) else 0
        pool += 40 if any(ord(c) > 127 for c in password) else 0
        pool = max(pool, 2)
        distinct = len(set(password))
        effective = distinct + 0.25 * (len(password) - distinct)
        sequences = sum(
            1
            for i in range(len(password) - 2)
            if ord(password[i + 1]) - ord(password[i]) == ord(password[i + 2]) - ord(password[i + 1]) in (-1, 1)
        )
        effective = max(0.0, effective - 0.75 * sequences)
        bits = effective * math.log2(pool) * 0.85  # 0,85: las contraseñas humanas no son uniformes

    if bits < 35:
        return Strength(bits, f"Muy débil (~{bits:.0f} bits)", 0)
    if bits < 50:
        return Strength(bits, f"Débil (~{bits:.0f} bits)", 1)
    if bits < 64:
        return Strength(bits, f"Aceptable (~{bits:.0f} bits)", 2)
    if bits < 75:
        return Strength(bits, f"Robusta (~{bits:.0f} bits)", 3)
    return Strength(bits, f"Muy robusta (~{bits:.0f} bits)", 4)
