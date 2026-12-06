"""
Aspecto «suave» para la interfaz: botones, campos, casillas y barras de desplazamiento con esquinas redondeadas.

Todo se dibuja aquí, en tiempo de ejecución (PNG con transparencia generado en Python puro y usado como elementos de imagen
de ttk), así que no hace falta Pillow ni archivos de imagen. Si algo falla (Tk sin soporte PNG, por ejemplo), la
interfaz conserva el estilo plano de siempre.
"""

from __future__ import annotations

import base64
import struct
import zlib
from typing import Callable, Dict, List, Optional, Tuple

RGBA = Tuple[int, int, int, float]
Sampler = Callable[[float, float], Optional[RGBA]]

_SS = 4  # muestras por eje y píxel (suavizado de bordes)


def _rgb(color: str) -> Tuple[int, int, int]:
    c = color.lstrip("#")
    return int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16)


def _png(w: int, h: int, rows: List[bytes]) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + r for r in rows)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def render_png(w: int, h: int, sampler: Sampler) -> bytes:
    rows: List[bytes] = []
    n = _SS * _SS
    for y in range(h):
        row = bytearray()
        for x in range(w):
            r = g = b = a = 0.0
            for sy in range(_SS):
                for sx in range(_SS):
                    c = sampler(x + (sx + 0.5) / _SS, y + (sy + 0.5) / _SS)
                    if c is not None and c[3] > 0:
                        r += c[0] * c[3]
                        g += c[1] * c[3]
                        b += c[2] * c[3]
                        a += c[3]
            if a <= 0:
                row += b"\x00\x00\x00\x00"
            else:
                row += bytes((int(r / a + 0.5), int(g / a + 0.5), int(b / a + 0.5), min(255, int(255 * a / n + 0.5))))
        rows.append(bytes(row))
    return _png(w, h, rows)


def _inside(px: float, py: float, x0: float, y0: float, x1: float, y1: float, rad: float) -> bool:
    if px < x0 or px > x1 or py < y0 or py > y1:
        return False
    rad = max(0.0, min(rad, (x1 - x0) / 2, (y1 - y0) / 2))
    cx = min(max(px, x0 + rad), x1 - rad)
    cy = min(max(py, y0 + rad), y1 - rad)
    return (px - cx) ** 2 + (py - cy) ** 2 <= rad * rad


def rounded(w: int, h: int, radius: float, fill: Optional[str], border: Optional[str], bw: float = 1.0) -> Sampler:
    """Rectángulo redondeado con relleno y borde opcionales (None = transparente)."""
    f = _rgb(fill) + (1.0,) if fill else None
    b = _rgb(border) + (1.0,) if border else None
    inset = bw if border else 0.0

    def sample(px: float, py: float) -> Optional[RGBA]:
        if not _inside(px, py, 0, 0, w, h, radius):
            return None
        if b is not None and not _inside(px, py, inset, inset, w - inset, h - inset, radius - inset):
            return b
        return f if f is not None else (b if b is not None and inset == 0 else None)

    return sample


def _seg_dist(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return ((px - ax - t * dx) ** 2 + (py - ay - t * dy) ** 2) ** 0.5


def checkbox(size: int, fill: str, border: str, tick: Optional[str], radius: float = 4.5) -> Sampler:
    base = rounded(size, size, radius, fill, border, 1.4)
    t = _rgb(tick) + (1.0,) if tick else None
    k = size / 18.0
    pts = [(4.6 * k, 9.3 * k), (7.7 * k, 12.3 * k), (13.2 * k, 5.8 * k)]
    half = 1.05 * k

    def sample(px: float, py: float) -> Optional[RGBA]:
        if t is not None:
            d = min(_seg_dist(px, py, *pts[0], *pts[1]), _seg_dist(px, py, *pts[1], *pts[2]))
            if d <= half:
                return t
        return base(px, py)

    return sample


def radio(size: int, fill: str, border: str, dot: Optional[str]) -> Sampler:
    c = size / 2.0
    f, b = _rgb(fill) + (1.0,), _rgb(border) + (1.0,)
    d = _rgb(dot) + (1.0,) if dot else None

    def sample(px: float, py: float) -> Optional[RGBA]:
        r2 = (px - c) ** 2 + (py - c) ** 2
        if r2 > c * c:
            return None
        if d is not None and r2 <= (size * 0.2) ** 2:
            return d
        return b if r2 > (c - 1.4) ** 2 else f

    return sample


# --------------------------------------------------------------------------- instalación en ttk
def install(style, root, C: Dict[str, str]) -> List[object]:
    """Crea los elementos de imagen y los asigna a los estilos de MailCrypt. Devuelve las imágenes (hay que conservarlas)."""
    import tkinter as tk

    keep: List[object] = []

    def img(w: int, h: int, sampler: Sampler) -> "tk.PhotoImage":
        data = base64.b64encode(render_png(w, h, sampler))
        im = tk.PhotoImage(master=root, data=data, format="png")
        keep.append(im)
        return im

    R = 7.5
    N = 18  # imagen base 18×18; con borde 8 la parte central se estira
    B = (8, 8, 8, 8)
    Z = (0, 0, 0, 0)

    def box(fill, border, r=R, bw=1.0, size=N):
        return img(size, size, rounded(size, size, r, fill, border, bw))

    # ---- botones
    def button(name: str, normal, hover, pressed, disabled, focus=None) -> None:
        specs = []
        if focus is not None:
            specs.append(("disabled", disabled))
            specs.append(("pressed", pressed))
            specs.append(("focus", focus))
        else:
            specs.append(("disabled", disabled))
            specs.append(("pressed", pressed))
        specs.append(("active", hover))
        style.element_create(name, "image", normal, *specs, border=B, padding=Z, sticky="nswe")

    def button_layout(style_name: str, element: str) -> None:
        style.layout(style_name, [(element, {"sticky": "nswe", "children": [
            ("Button.padding", {"sticky": "nswe", "children": [("Button.label", {"sticky": "nswe"})]})]})])

    button("Soft.Primary", box(C["accent"], C["accent"]), box(C["accent_h"], C["accent_h"]), box("#1d3a9e", "#1d3a9e"),
           box("#b9c6f5", "#b9c6f5"), box(C["accent"], "#9db3f7", bw=2.2))
    button_layout("Primary.TButton", "Soft.Primary")
    button("Soft.Ghost", box(C["bg"], C["field_line"]), box(C["hover"], "#c3c9d4"), box("#e3e7ee", "#c3c9d4"),
           box(C["bg"], C["line"]), box(C["bg"], C["accent"], bw=1.6))
    button_layout("Ghost.TButton", "Soft.Ghost")
    button("Soft.Danger", box(C["bg"], "#f3c1c1"), box("#fef2f2", "#e8a0a0"), box("#fde4e4", "#e8a0a0"),
           box(C["bg"], C["line"]), box(C["bg"], C["bad"], bw=1.6))
    button_layout("Danger.TButton", "Soft.Danger")

    # ---- navegación lateral y control segmentado (píldoras sobre el color de fondo)
    style.element_create("Soft.NavOn", "image", box(C["accent_soft"], None, 8.0), ("active", box(C["accent_soft"], None, 8.0)),
                         border=B, padding=Z, sticky="nswe")
    style.element_create("Soft.Nav", "image", box(None, None, 8.0), ("active", box(C["hover"], None, 8.0)),
                         border=B, padding=Z, sticky="nswe")
    for nm, el in (("Nav.TButton", "Soft.Nav"), ("NavOn.TButton", "Soft.NavOn")):
        button_layout(nm, el)
    seg_on = box(C["bg"], C["line"], 7.0)
    style.element_create("Soft.Seg", "image", box(None, None, 7.0), ("selected", seg_on), ("active", box(C["hover"], None, 7.0)),
                         border=B, padding=Z, sticky="nswe")
    style.layout("Seg.Toolbutton", [("Soft.Seg", {"sticky": "nswe", "children": [
        ("Radiobutton.padding", {"sticky": "nswe", "children": [("Radiobutton.label", {"sticky": "nswe"})]})]})])

    # ---- campos de texto y desplegables
    ent = box(C["field"], C["field_line"], 6.5)
    style.element_create("Soft.Entry", "image", ent, ("disabled", box(C["side"], C["line"], 6.5)),
                         ("focus", box(C["field"], C["accent"], 6.5, 1.6)), ("active", box(C["field"], "#b7bfcc", 6.5)),
                         border=(7, 7, 7, 7), padding=(2, 2, 2, 2), sticky="nswe")
    for nm in ("Field.TEntry", "TEntry"):
        style.layout(nm, [("Soft.Entry", {"sticky": "nswe", "border": "1", "children": [
            ("Entry.padding", {"sticky": "nswe", "children": [("Entry.textarea", {"sticky": "nswe"})]})]})])
    style.layout("TCombobox", [("Soft.Entry", {"sticky": "nswe", "children": [
        ("Combobox.downarrow", {"side": "right", "sticky": "ns"}),
        ("Combobox.padding", {"expand": "1", "sticky": "nswe", "children": [("Combobox.textarea", {"sticky": "nswe"})]})]})])

    # ---- casillas y radios
    S = 18
    W = S + 7  # margen transparente a la derecha: separa la casilla del texto

    def cb(fill, border, tick):
        return img(W, S, checkbox(S, fill, border, tick))

    off = cb(C["field"], "#b4bbc8", None)
    off_h = cb(C["field"], C["accent"], None)
    off_d = cb(C["side"], C["line"], None)
    on = cb(C["accent"], C["accent"], "#ffffff")
    on_h = cb(C["accent_h"], C["accent_h"], "#ffffff")
    on_d = cb("#b9c6f5", "#b9c6f5", "#ffffff")
    style.element_create("Soft.Check", "image", off, ("disabled", "selected", on_d), ("disabled", off_d),
                         ("selected", "active", on_h), ("selected", on), ("active", off_h), sticky="w")
    for nm in ("Quiet.TCheckbutton", "Side.TCheckbutton", "TCheckbutton"):
        style.layout(nm, [("Checkbutton.padding", {"sticky": "nswe", "children": [
            ("Soft.Check", {"side": "left", "sticky": ""}),
            ("Checkbutton.focus", {"side": "left", "sticky": "w", "children": [("Checkbutton.label", {"sticky": "nswe"})]})]})])

    # ---- barras de desplazamiento finas, sin flechas
    def thumb(vertical: bool, name: str) -> None:
        w, h = (10, 28) if vertical else (28, 10)
        rr = 5.0
        norm = img(w, h, rounded(w, h, rr, "#cdd2dc", None))
        act = img(w, h, rounded(w, h, rr, "#b3bac7", None))
        prs = img(w, h, rounded(w, h, rr, "#9aa3b3", None))
        style.element_create(name, "image", norm, ("pressed", prs), ("active", act), border=(5, 5, 5, 5), padding=Z, sticky="nswe")

    thumb(True, "Soft.Vthumb")
    thumb(False, "Soft.Hthumb")
    style.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [
        ("Soft.Vthumb", {"expand": "1", "sticky": "nswe"})]})])
    style.layout("Horizontal.TScrollbar", [("Horizontal.Scrollbar.trough", {"sticky": "we", "children": [
        ("Soft.Hthumb", {"expand": "1", "sticky": "nswe"})]})])
    return keep
