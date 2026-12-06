#!/usr/bin/env python3
"""
Interfaz gráfica (Tkinter) de MailCrypt v3 — diseño minimalista con barra lateral.

  LOCAL   Mensajes (cifrar / descifrar texto)  ·  Documentos (cifrar / descifrar archivos)
  P2P     Conexión (crear o usar una invitación)  ·  Chat  ·  Archivos

La conexión P2P es independiente de lo que se haga después: una vez establecida, el chat y las
transferencias de archivos comparten la misma sesión cifrada, sin servidor intermedio.
Las operaciones pesadas (scrypt, archivos, red) se ejecutan en hilos de trabajo.
"""

from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:  # pragma: no cover
    tk = None  # type: ignore[assignment]

from . import __version__
from .core import (
    CryptoMailError,
    check_new_password,
    decrypt_file,
    decrypt_message,
    encrypt_file,
    encrypt_message,
)
from . import softstyle, sound, spell, tailscale_net, tor_net
from .p2p import (
    DEFAULT_TTL,
    Invitation,
    P2PCancelled,
    P2PError,
    P2PHost,
    P2PSession,
    SecureChannel,
    connect,
)
from .passwords import estimate_strength, generate_passphrase

CLIPBOARD_CLEAR_MS = 45_000

if sys.platform.startswith("win"):
    FONT_UI, FONT_MONO = "Segoe UI", "Consolas"
elif sys.platform == "darwin":
    FONT_UI, FONT_MONO = "Helvetica Neue", "Menlo"
else:
    FONT_UI, FONT_MONO = "DejaVu Sans", "DejaVu Sans Mono"


_UI_PREFERENCE = ("Inter", "Segoe UI Variable Text", "Segoe UI", "SF Pro Text", "Helvetica Neue", "Cantarell", "Noto Sans",
                  "Ubuntu", "Open Sans", "Roboto", "Liberation Sans", "DejaVu Sans")
_MONO_PREFERENCE = ("JetBrains Mono", "Cascadia Mono", "Consolas", "Menlo", "Ubuntu Mono", "Liberation Mono", "DejaVu Sans Mono")


def pick_fonts(root) -> None:
    """Elige la mejor tipografía disponible en este equipo (más suave que la de Tk por defecto)."""
    global FONT_UI, FONT_MONO
    try:
        from tkinter import font as tkfont

        have = {f.lower(): f for f in tkfont.families(root)}
        for name in _UI_PREFERENCE:
            if name.lower() in have:
                FONT_UI = have[name.lower()]
                break
        for name in _MONO_PREFERENCE:
            if name.lower() in have:
                FONT_MONO = have[name.lower()]
                break
        for named in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont", "TkCaptionFont"):
            tkfont.nametofont(named).configure(family=FONT_UI)
    except tk.TclError:
        pass


def font(size: int = 10, bold: bool = False, italic: bool = False, mono: bool = False):
    style = " ".join(x for x in ("bold" if bold else "", "italic" if italic else "") if x) or "normal"
    return (FONT_MONO if mono else FONT_UI, size, style)


C = {
    "bg": "#ffffff",
    "side": "#f6f7f9",
    "hover": "#eceff3",
    "line": "#e5e7eb",
    "text": "#15181e",
    "muted": "#6b7280",
    "faint": "#9ca3af",
    "accent": "#2f5bea",
    "accent_h": "#2347c4",
    "accent_soft": "#eef2ff",
    "field": "#ffffff",
    "field_line": "#d5d9e0",
    "ok": "#15803d",
    "warn": "#b45309",
    "bad": "#dc2626",
}
STRENGTH_COLORS = ["#dc2626", "#c2410c", "#b45309", "#15803d", "#166534"]

EMAIL_TEMPLATE = (
    "Hola,\n\n"
    "Te envío información confidencial protegida con MailCrypt. Para leerla, copia el bloque "
    "completo de abajo en MailCrypt (Mensajes › Descifrar) e introduce la contraseña que te "
    "facilito por un canal separado:\n\n{block}\n"
)


def fmt_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"  # pragma: no cover


def open_folder(path: Path) -> None:
    try:
        if sys.platform.startswith("win"):
            os.startfile(str(path))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# Widgets pequeños y reutilizables
# --------------------------------------------------------------------------- #
class Segmented(ttk.Frame):
    """Control segmentado (dos o más opciones excluyentes)."""

    def __init__(self, parent, options: List[Tuple[str, str]], variable, command: Optional[Callable[[], None]] = None):
        super().__init__(parent, style="Seg.TFrame", padding=2)
        for value, text in options:
            ttk.Radiobutton(self, text=text, value=value, variable=variable, style="Seg.Toolbutton", command=command).pack(side="left")


class PasswordPanel(ttk.Frame):
    """Contraseña con confirmación opcional, generador de frases y fortaleza estimada."""

    def __init__(self, parent, app: "MailCryptApp", confirm: bool = True):
        super().__init__(parent, style="Page.TFrame")
        self.app, self.confirm = app, confirm
        self.pwd, self.pwd2 = tk.StringVar(), tk.StringVar()
        self.show = tk.BooleanVar(value=False)
        self.strength = tk.StringVar(value="")
        ttk.Label(self, text="Contraseña", style="Field.TLabel").grid(row=0, column=0, sticky="w")
        self.e1 = ttk.Entry(self, textvariable=self.pwd, show="•", style="Field.TEntry")
        self.e1.grid(row=1, column=0, sticky="we", padx=(0, 10))
        self.e2: Optional[ttk.Entry] = None
        if confirm:
            ttk.Label(self, text="Confirmar", style="Field.TLabel").grid(row=0, column=1, sticky="w")
            self.e2 = ttk.Entry(self, textvariable=self.pwd2, show="•", style="Field.TEntry")
            self.e2.grid(row=1, column=1, sticky="we", padx=(0, 10))
        bar = ttk.Frame(self, style="Page.TFrame")
        bar.grid(row=1, column=2, sticky="e")
        self.show_chk = ttk.Checkbutton(bar, text="Mostrar", variable=self.show, style="Quiet.TCheckbutton", command=self._toggle)
        self.show_chk.pack(side="left", padx=(0, 8))
        self.gen_btn = None
        if confirm:
            self.gen_btn = ttk.Button(bar, text="Generar frase segura", style="Ghost.TButton", command=self.generate)
            self.gen_btn.pack(side="left")
            self.lbl = ttk.Label(self, textvariable=self.strength, style="Hint.TLabel")
            self.lbl.grid(row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))
            self.pwd.trace_add("write", self._update_strength)
        self.columnconfigure(0, weight=1)
        if confirm:
            self.columnconfigure(1, weight=1)

    def _toggle(self) -> None:
        ch = "" if self.show.get() else "•"
        self.e1.config(show=ch)
        if self.e2 is not None:
            self.e2.config(show=ch)

    def _update_strength(self, *_a) -> None:
        pw = self.pwd.get()
        s = estimate_strength(pw)
        self.strength.set(f"Fortaleza estimada: {s.label}" if pw else "")
        self.lbl.config(foreground=STRENGTH_COLORS[s.level])

    def generate(self) -> None:
        phrase = generate_passphrase()
        self.pwd.set(phrase)
        self.pwd2.set(phrase)
        self.show.set(True)
        self._toggle()
        self.app.copy_secret(phrase, "Frase de paso (envíala por un canal distinto al archivo)")

    def get(self) -> str:
        return self.pwd.get()

    def error(self) -> Optional[str]:
        try:
            check_new_password(self.pwd.get())
        except CryptoMailError as exc:
            return str(exc)
        if self.confirm and self.pwd.get() != self.pwd2.get():
            return "Las contraseñas no coinciden."
        return None

    def set_enabled(self, enabled: bool) -> None:
        flag = ["!disabled"] if enabled else ["disabled"]
        for w in (self.e1, self.e2, self.show_chk, self.gen_btn):
            if w is not None:
                w.state(flag)


# --------------------------------------------------------------------------- #
# Aplicación
# --------------------------------------------------------------------------- #
class MailCryptApp(tk.Tk if tk else object):  # type: ignore[misc]
    NAV = [
        ("LOCAL", None),
        ("msg", "Mensajes"),
        ("doc", "Documentos"),
        ("P2P", None),
        ("conn", "Conexión"),
        ("chat", "Chat"),
        ("files", "Archivos"),
    ]

    def __init__(self) -> None:
        super().__init__(className="mailcrypt")
        self.title(f"MailCrypt {__version__}")
        self.geometry("1080x740")
        self.minsize(940, 640)
        self.configure(bg=C["bg"])
        self._set_window_icon()

        self._ui_queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._clip_timer = None
        self._clip_value: Optional[str] = None
        self._busy = 0
        self.auto_clear_var = tk.BooleanVar(value=True)

        # estado P2P
        self.session: Optional[P2PSession] = None
        self._conn_cancel: Optional[threading.Event] = None
        self._conn_state = "idle"  # idle | waiting | connecting | connected
        self._rows: Dict[Tuple[str, int], dict] = {}
        self._send_list: List[str] = []

        pick_fonts(self)
        self._setup_styles()
        self._build_ui()
        self._bind_shortcuts()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(50, self._pump)
        self.show_page("msg")

    def _set_window_icon(self) -> None:
        """Icono de la ventana: mailcrypt/data/mailcrypt.png (o el instalado por el .deb), si existe."""
        candidates = [Path(__file__).resolve().parent / "data" / "mailcrypt.png",
                      Path("/usr/share/icons/hicolor/256x256/apps/mailcrypt.png")]
        for path in candidates:
            try:
                if path.is_file():
                    self._icon_img = tk.PhotoImage(file=str(path))  # referencia para que no se libere
                    self.iconphoto(True, self._icon_img)
                    return
            except tk.TclError:
                continue

    # ------------------------------------------------------------------ hilos
    def ui(self, fn: Callable[[], None]) -> None:
        """Encola una acción para el hilo de la interfaz (seguro desde cualquier hilo)."""
        self._ui_queue.put(fn)

    def _pump(self) -> None:
        self.after(40, self._pump)  # se reprograma primero: un diálogo modal no detiene el bucle
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except tk.TclError:
                pass

    def run_bg(self, work, on_ok, on_err=None, status: str = "Procesando...") -> None:
        self._begin_busy(status)

        def runner() -> None:
            try:
                result = work()
            except BaseException as exc:  # noqa: BLE001
                self.ui(lambda e=exc: self._finish_bg(e, on_ok, on_err, None))
            else:
                self.ui(lambda r=result: self._finish_bg(None, on_ok, on_err, r))

        threading.Thread(target=runner, daemon=True).start()

    def _finish_bg(self, exc, on_ok, on_err, result) -> None:
        self._end_busy()
        if exc is None:
            on_ok(result)
        elif on_err is not None:
            on_err(exc)
        else:
            self.show_error("Error", exc)

    def show_error(self, title: str, exc: BaseException) -> None:
        if isinstance(exc, (CryptoMailError, P2PError, OSError)):
            messagebox.showerror(title, str(exc))
        else:
            messagebox.showerror(title, f"Error inesperado ({type(exc).__name__}): {exc}")
        self.status(f"{title}: {exc}")

    def status(self, text: str) -> None:
        self.status_var.set(text)

    def _begin_busy(self, status: str) -> None:
        self._busy += 1
        self.status(status)
        self.progress.config(mode="indeterminate")
        self.progress.start(12)

    def _end_busy(self) -> None:
        self._busy = max(0, self._busy - 1)
        if self._busy == 0:
            self.progress.stop()
            self.progress.config(mode="determinate", value=0)

    def progress_cb(self, label: str) -> Callable[[int, int], None]:
        def cb(done: int, total: int) -> None:
            self.ui(lambda: self._set_progress(label, done, total))

        return cb

    def _set_progress(self, label: str, done: int, total: int) -> None:
        pct = 100.0 if total <= 0 else min(100.0, done * 100.0 / total)
        if str(self.progress.cget("mode")) != "determinate":
            self.progress.stop()
            self.progress.config(mode="determinate")
        self.progress.config(value=pct)
        self.status(f"{label}: {pct:.0f} %")

    # ------------------------------------------------------------------ estilos
    def _setup_styles(self) -> None:
        st = ttk.Style(self)
        if "clam" in st.theme_names():
            st.theme_use("clam")
        st.configure(".", background=C["bg"], foreground=C["text"], font=font(10), bordercolor=C["line"],
                     lightcolor=C["bg"], darkcolor=C["bg"], focuscolor=C["bg"])
        st.configure("Page.TFrame", background=C["bg"])
        st.configure("Side.TFrame", background=C["side"])
        st.configure("Line.TFrame", background=C["line"])
        st.configure("Status.TFrame", background=C["side"])
        st.configure("Card.TFrame", background=C["side"])
        st.configure("Seg.TFrame", background=C["side"])

        st.configure("H1.TLabel", font=font(19, True), foreground=C["text"], background=C["bg"])
        st.configure("Lead.TLabel", font=font(10), foreground=C["muted"], background=C["bg"])
        st.configure("H2.TLabel", font=font(11, True), foreground=C["text"], background=C["bg"])
        st.configure("Field.TLabel", font=font(9), foreground=C["muted"], background=C["bg"])
        st.configure("Hint.TLabel", font=font(9), foreground=C["muted"], background=C["bg"])
        st.configure("Body.TLabel", font=font(10), foreground=C["text"], background=C["bg"])
        st.configure("Big.TLabel", font=font(26, True, mono=True), foreground=C["ok"], background=C["bg"])
        st.configure("Brand.TLabel", font=font(13, True), foreground=C["text"], background=C["side"])
        st.configure("Ver.TLabel", font=font(8), foreground=C["faint"], background=C["side"])
        st.configure("Group.TLabel", font=font(8, True), foreground=C["faint"], background=C["side"])
        st.configure("SideText.TLabel", font=font(9), foreground=C["muted"], background=C["side"])
        st.configure("SideStrong.TLabel", font=font(9, True), foreground=C["text"], background=C["side"])
        st.configure("Status.TLabel", font=font(9), foreground=C["muted"], background=C["side"], padding=(14, 6))
        st.configure("Empty.TLabel", font=font(11), foreground=C["muted"], background=C["bg"])

        st.configure("Nav.TButton", background=C["side"], foreground=C["muted"], anchor="w", padding=(16, 8),
                     borderwidth=0, relief="flat", font=font(10))
        st.map("Nav.TButton", foreground=[("active", C["text"])])
        st.configure("NavOn.TButton", background=C["side"], foreground=C["accent"], anchor="w", padding=(16, 8),
                     borderwidth=0, relief="flat", font=font(10, True))

        st.configure("Primary.TButton", background=C["bg"], foreground="#ffffff", borderwidth=0, padding=(18, 8),
                     font=font(10, True), relief="flat")
        st.map("Primary.TButton", foreground=[("disabled", "#ffffff")])
        st.configure("Ghost.TButton", background=C["bg"], foreground=C["text"], borderwidth=1, bordercolor=C["field_line"],
                     lightcolor=C["field_line"], darkcolor=C["field_line"], padding=(12, 6), font=font(9), relief="flat")
        st.map("Ghost.TButton", foreground=[("disabled", C["faint"])],
               bordercolor=[("disabled", C["line"])])
        st.configure("Danger.TButton", background=C["bg"], foreground=C["bad"], borderwidth=1, bordercolor="#f3c1c1",
                     lightcolor="#f3c1c1", darkcolor="#f3c1c1", padding=(12, 6), font=font(9), relief="flat")
        st.map("Danger.TButton", foreground=[("disabled", C["faint"])])

        st.configure("Field.TEntry", fieldbackground=C["field"], foreground=C["text"], bordercolor=C["field_line"],
                     lightcolor=C["field_line"], darkcolor=C["field_line"], padding=(8, 6), relief="flat", borderwidth=1)
        st.map("Field.TEntry", bordercolor=[("focus", C["accent"])], lightcolor=[("focus", C["accent"])],
               darkcolor=[("focus", C["accent"])], fieldbackground=[("disabled", C["side"])],
               foreground=[("disabled", C["faint"])])
        st.configure("Quiet.TCheckbutton", background=C["bg"], foreground=C["muted"], font=font(9))
        st.map("Quiet.TCheckbutton", background=[("active", C["bg"])])
        st.configure("Side.TCheckbutton", background=C["side"], foreground=C["muted"], font=font(8))
        st.map("Side.TCheckbutton", background=[("active", C["side"])])

        st.configure("Seg.Toolbutton", background=C["side"], foreground=C["muted"], padding=(16, 6), borderwidth=0,
                     relief="flat", font=font(9, True))
        st.map("Seg.Toolbutton", foreground=[("selected", C["text"])])

        st.configure("Treeview", background=C["bg"], fieldbackground=C["bg"], foreground=C["text"], rowheight=30,
                     borderwidth=0, font=font(10))
        st.configure("Treeview.Heading", background=C["side"], foreground=C["muted"], relief="flat", font=font(9, True),
                     padding=(8, 6), borderwidth=0)
        st.map("Treeview", background=[("selected", C["accent_soft"])], foreground=[("selected", C["text"])])
        st.map("Treeview.Heading", background=[("active", C["hover"])])
        st.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])

        st.configure("Thin.Horizontal.TProgressbar", troughcolor=C["line"], background=C["accent"], thickness=4,
                     bordercolor=C["line"], lightcolor=C["accent"], darkcolor=C["accent"])
        st.configure("Vertical.TScrollbar", background=C["line"], troughcolor=C["bg"], bordercolor=C["bg"],
                     arrowcolor=C["muted"], relief="flat")
        st.configure("TSeparator", background=C["line"])

        # esquinas redondeadas, casillas modernas y barras finas (si Tk no puede, queda el estilo plano de arriba)
        try:
            self._soft_images = softstyle.install(st, self, C)
        except tk.TclError:
            self._soft_images = []
        st.configure("TCombobox", padding=(8, 5), arrowcolor=C["muted"], background=C["bg"], arrowsize=14,
                     fieldbackground=C["field"], foreground=C["text"])
        st.map("TCombobox", fieldbackground=[("readonly", C["field"])], selectbackground=[("readonly", C["field"])],
               selectforeground=[("readonly", C["text"])], foreground=[("readonly", C["text"])])
        st.configure("Vertical.TScrollbar", troughcolor=C["bg"], borderwidth=0, background=C["bg"])
        st.configure("Horizontal.TScrollbar", troughcolor=C["bg"], borderwidth=0, background=C["bg"])
        for opt, val in (("*Menu.background", C["bg"]), ("*Menu.foreground", C["text"]), ("*Menu.activeBackground", C["accent_soft"]),
                         ("*Menu.activeForeground", C["text"]), ("*Menu.relief", "flat"), ("*Menu.borderWidth", 1),
                         ("*Menu.activeBorderWidth", 0), ("*Menu.selectColor", C["accent"]),
                         ("*TCombobox*Listbox.background", C["field"]), ("*TCombobox*Listbox.foreground", C["text"]),
                         ("*TCombobox*Listbox.selectBackground", C["accent_soft"]), ("*TCombobox*Listbox.selectForeground", C["text"]),
                         ("*TCombobox*Listbox.relief", "flat")):
            self.option_add(opt, val)

    def _text_box(self, parent, height: int = 8, wrap: str = "word", mono: bool = False, readonly: bool = False):
        outer = tk.Frame(parent, bg=C["field"], bd=0, highlightthickness=1, highlightbackground=C["line"],
                         highlightcolor=C["accent"])
        txt = tk.Text(outer, height=height, wrap=wrap, bg=C["field"], fg=C["text"], insertbackground=C["accent"],
                      selectbackground="#c7d4fb", selectforeground=C["text"], relief="flat", bd=0, padx=10, pady=8,
                      font=font(10, mono=mono), undo=not readonly)
        scroll = ttk.Scrollbar(outer, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        if readonly:
            txt.config(state="disabled")
        return outer, txt

    # ------------------------------------------------------------------ estructura
    def _build_ui(self) -> None:
        side = ttk.Frame(self, style="Side.TFrame", width=230)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        ttk.Frame(self, style="Line.TFrame", width=1).pack(side="left", fill="y")

        brand = ttk.Frame(side, style="Side.TFrame")
        brand.pack(fill="x", padx=18, pady=(20, 14))
        ttk.Label(brand, text="MailCrypt", style="Brand.TLabel").pack(anchor="w")
        ttk.Label(brand, text=f"v{__version__} · cifrado local y P2P", style="Ver.TLabel").pack(anchor="w")

        self.nav_buttons: Dict[str, ttk.Button] = {}
        self._nav_labels: Dict[str, str] = {}
        for key, label in self.NAV:
            if label is None:
                ttk.Label(side, text=key, style="Group.TLabel").pack(anchor="w", padx=18, pady=(14, 4))
                continue
            btn = ttk.Button(side, text=label, style="Nav.TButton", command=lambda k=key: self.show_page(k))
            btn.pack(fill="x", padx=8, pady=1)
            self.nav_buttons[key] = btn
            self._nav_labels[key] = label

        # pie de la barra lateral: estado de conexión
        foot = ttk.Frame(side, style="Side.TFrame")
        foot.pack(side="bottom", fill="x", padx=18, pady=14)
        ttk.Checkbutton(foot, text="Vaciar portapapeles a los 45 s", variable=self.auto_clear_var,
                        style="Side.TCheckbutton").pack(anchor="w", pady=(0, 10))
        row = ttk.Frame(foot, style="Side.TFrame")
        row.pack(fill="x")
        self.dot = tk.Label(row, text="●", bg=C["side"], fg=C["faint"], font=font(10))
        self.dot.pack(side="left")
        self.conn_label = tk.StringVar(value="Sin conexión")
        ttk.Label(row, textvariable=self.conn_label, style="SideStrong.TLabel").pack(side="left", padx=(6, 0))
        self.conn_detail = tk.StringVar(value="")
        ttk.Label(foot, textvariable=self.conn_detail, style="SideText.TLabel", wraplength=190).pack(anchor="w", pady=(2, 0))

        main = ttk.Frame(self, style="Page.TFrame")
        main.pack(side="left", fill="both", expand=True)

        bar = ttk.Frame(main, style="Status.TFrame")
        bar.pack(side="bottom", fill="x")
        ttk.Frame(main, style="Line.TFrame", height=1).pack(side="bottom", fill="x")
        self.status_var = tk.StringVar(value="Listo. Todo se procesa localmente.")
        ttk.Label(bar, textvariable=self.status_var, style="Status.TLabel", anchor="w").pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(bar, length=160, mode="determinate", maximum=100, style="Thin.Horizontal.TProgressbar")
        self.progress.pack(side="right", padx=14)

        container = ttk.Frame(main, style="Page.TFrame")
        container.pack(fill="both", expand=True)
        container.rowconfigure(0, weight=1)
        container.columnconfigure(0, weight=1)
        self.pages: Dict[str, ttk.Frame] = {}
        builders = {
            "msg": self._build_msg_page,
            "doc": self._build_doc_page,
            "conn": self._build_conn_page,
            "chat": self._build_chat_page,
            "files": self._build_files_page,
        }
        for key, build in builders.items():
            page = ttk.Frame(container, style="Page.TFrame", padding=(34, 26, 34, 18))
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[key] = page
            build(page)
        self._update_connection_ui()

    def show_page(self, key: str) -> None:
        self.pages[key].tkraise()
        self.current_page = key
        for k, btn in self.nav_buttons.items():
            btn.config(style="NavOn.TButton" if k == key else "Nav.TButton")
        if key in ("chat", "files"):
            self._set_badge(key, False)

    def _set_badge(self, key: str, on: bool) -> None:
        self.nav_buttons[key].config(text=self._nav_labels[key] + ("   ●" if on else ""))

    def _header(self, page, title: str, lead: str) -> None:
        ttk.Label(page, text=title, style="H1.TLabel").pack(anchor="w")
        ttk.Label(page, text=lead, style="Lead.TLabel", wraplength=760, justify="left").pack(anchor="w", pady=(4, 16))

    def _swap(self, frames: Dict[str, ttk.Frame], key: str) -> None:
        for k, f in frames.items():
            if k == key:
                f.pack(fill="both", expand=True)
            else:
                f.pack_forget()

    # ------------------------------------------------------------------ página: mensajes
    def _build_msg_page(self, page) -> None:
        self._header(page, "Mensajes", "Cifra un texto para pegarlo en un correo, o descifra el bloque que has recibido.")
        self.msg_mode = tk.StringVar(value="enc")
        subs: Dict[str, ttk.Frame] = {}
        Segmented(page, [("enc", "Cifrar"), ("dec", "Descifrar")], self.msg_mode,
                  lambda: self._swap(subs, self.msg_mode.get())).pack(anchor="w", pady=(0, 14))

        # Cifrar
        enc = subs["enc"] = ttk.Frame(page, style="Page.TFrame")
        row = ttk.Frame(enc, style="Page.TFrame")
        row.pack(fill="x")
        ttk.Label(row, text="Mensaje confidencial", style="H2.TLabel").pack(side="left")
        ttk.Button(row, text="Cargar .txt…", style="Ghost.TButton", command=self._load_plain_file).pack(side="right")
        box, self.txt_plain = self._text_box(enc, height=6)
        box.pack(fill="both", expand=True, pady=(6, 12))
        self.pw_text = PasswordPanel(enc, self)
        self.pw_text.pack(fill="x", pady=(0, 12))
        row = ttk.Frame(enc, style="Page.TFrame")
        row.pack(fill="x", pady=(0, 10))
        ttk.Button(row, text="Cifrar para correo", style="Primary.TButton", command=self.action_encrypt_text).pack(side="left")
        ttk.Button(row, text="Guardar .enc…", style="Ghost.TButton", command=self._save_cipher_file).pack(side="right")
        ttk.Button(row, text="Copiar con plantilla", style="Ghost.TButton", command=self._copy_email_template).pack(side="right", padx=6)
        ttk.Button(row, text="Copiar bloque", style="Ghost.TButton",
                   command=lambda: self._copy_widget(self.txt_cipher, "Bloque cifrado")).pack(side="right")
        box, self.txt_cipher = self._text_box(enc, height=5, wrap="none", mono=True)
        box.pack(fill="both", expand=True)

        # Descifrar
        dec = subs["dec"] = ttk.Frame(page, style="Page.TFrame")
        row = ttk.Frame(dec, style="Page.TFrame")
        row.pack(fill="x")
        ttk.Label(row, text="Correo o bloque MAILCRYPT recibido", style="H2.TLabel").pack(side="left")
        ttk.Button(row, text="Abrir .enc…", style="Ghost.TButton", command=self._load_cipher_file).pack(side="right")
        ttk.Button(row, text="Pegar", style="Ghost.TButton", command=self._paste_cipher_input).pack(side="right", padx=6)
        box, self.txt_dec_in = self._text_box(dec, height=6, wrap="none", mono=True)
        box.pack(fill="both", expand=True, pady=(6, 12))
        ttk.Label(dec, text="Contraseña (recibida por otro canal)", style="Field.TLabel").pack(anchor="w")
        row = ttk.Frame(dec, style="Page.TFrame")
        row.pack(fill="x", pady=(2, 12))
        self.dec_pwd = tk.StringVar()
        self.dec_show = tk.BooleanVar(value=False)
        self.entry_dec = ttk.Entry(row, textvariable=self.dec_pwd, show="•", style="Field.TEntry")
        self.entry_dec.pack(side="left", fill="x", expand=True)
        ttk.Checkbutton(row, text="Mostrar", variable=self.dec_show, style="Quiet.TCheckbutton",
                        command=lambda: self.entry_dec.config(show="" if self.dec_show.get() else "•")).pack(side="left", padx=10)
        ttk.Button(row, text="Descifrar mensaje", style="Primary.TButton", command=self.action_decrypt_text).pack(side="left")
        row = ttk.Frame(dec, style="Page.TFrame")
        row.pack(fill="x", pady=(0, 6))
        ttk.Label(row, text="Contenido descifrado", style="H2.TLabel").pack(side="left")
        ttk.Button(row, text="Guardar…", style="Ghost.TButton", command=self._save_plain_file).pack(side="right")
        ttk.Button(row, text="Copiar", style="Ghost.TButton",
                   command=lambda: self._copy_widget(self.txt_dec_out, "Texto descifrado")).pack(side="right", padx=6)
        box, self.txt_dec_out = self._text_box(dec, height=6)
        box.pack(fill="both", expand=True)
        self._swap(subs, "enc")

    # ------------------------------------------------------------------ página: documentos
    def _build_doc_page(self, page) -> None:
        self._header(page, "Documentos", "Cifra PDF, DOCX, XLSX, ZIP o imágenes en un contenedor .mcrypt autenticado, o restaura uno recibido. "
                                         "Los archivos grandes se procesan por trozos.")
        self.doc_mode = tk.StringVar(value="enc")
        subs: Dict[str, ttk.Frame] = {}
        Segmented(page, [("enc", "Cifrar"), ("dec", "Descifrar")], self.doc_mode,
                  lambda: self._swap(subs, self.doc_mode.get())).pack(anchor="w", pady=(0, 14))

        enc = subs["enc"] = ttk.Frame(page, style="Page.TFrame")
        self.f_src = tk.StringVar()
        self.f_compress = tk.BooleanVar(value=True)
        ttk.Label(enc, text="Documento", style="Field.TLabel").pack(anchor="w")
        row = ttk.Frame(enc, style="Page.TFrame")
        row.pack(fill="x", pady=(2, 14))
        ttk.Entry(row, textvariable=self.f_src, style="Field.TEntry").pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Examinar…", style="Ghost.TButton", command=self._pick_file_to_encrypt).pack(side="left", padx=(8, 0))
        self.pw_file = PasswordPanel(enc, self)
        self.pw_file.pack(fill="x", pady=(0, 12))
        ttk.Checkbutton(enc, text="Comprimir antes de cifrar (recomendado para documentos)", variable=self.f_compress,
                        style="Quiet.TCheckbutton").pack(anchor="w", pady=(0, 14))
        ttk.Button(enc, text="Cifrar documento", style="Primary.TButton", command=self.action_encrypt_file).pack(anchor="w")

        dec = subs["dec"] = ttk.Frame(page, style="Page.TFrame")
        self.d_src = tk.StringVar()
        self.d_pwd = tk.StringVar()
        self.d_show = tk.BooleanVar(value=False)
        ttk.Label(dec, text="Archivo .mcrypt", style="Field.TLabel").pack(anchor="w")
        row = ttk.Frame(dec, style="Page.TFrame")
        row.pack(fill="x", pady=(2, 14))
        ttk.Entry(row, textvariable=self.d_src, style="Field.TEntry").pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Examinar…", style="Ghost.TButton", command=self._pick_file_to_decrypt).pack(side="left", padx=(8, 0))
        ttk.Label(dec, text="Contraseña", style="Field.TLabel").pack(anchor="w")
        row = ttk.Frame(dec, style="Page.TFrame")
        row.pack(fill="x", pady=(2, 14))
        self.entry_dfile = ttk.Entry(row, textvariable=self.d_pwd, show="•", style="Field.TEntry")
        self.entry_dfile.pack(side="left", fill="x", expand=True)
        ttk.Checkbutton(row, text="Mostrar", variable=self.d_show, style="Quiet.TCheckbutton",
                        command=lambda: self.entry_dfile.config(show="" if self.d_show.get() else "•")).pack(side="left", padx=10)
        ttk.Button(dec, text="Descifrar y guardar", style="Primary.TButton", command=self.action_decrypt_file).pack(anchor="w")
        self._swap(subs, "enc")

    # ------------------------------------------------------------------ página: conexión
    def _build_conn_page(self, page) -> None:
        self._header(page, "Conexión P2P", "Conexión entre dos equipos mediante una invitación de un solo uso, sin servidores intermedios "
                                           "ni abrir puertos en el router. Una vez conectados podéis chatear y enviaros archivos.")
        self.alias_var = tk.StringVar()
        self.conn_mode = tk.StringVar(value="host")
        self.conn_net = tk.StringVar(value="tor")
        self.p2p_addr = tk.StringVar()
        self.p2p_port = tk.StringVar(value="0")
        self.p2p_ttl = tk.StringVar(value=str(DEFAULT_TTL // 60))
        self.p2p_inv_in = tk.StringVar()
        self.p2p_inv_in.trace_add("write", lambda *_: self._update_ts_visibility())
        self._guest_needs_ts = False
        self._ts_status = None
        self.ts_text = tk.StringVar(value="")
        self.ts_dot_color = C["faint"]
        self.sas_var = tk.StringVar(value="")
        self.peer_var = tk.StringVar(value="")

        # --- configuración (sin sesión) ---
        self.conn_setup = ttk.Frame(page, style="Page.TFrame")
        self.conn_setup.pack(fill="both", expand=True)
        ttk.Label(self.conn_setup, text="Tu nombre (opcional; lo verá el otro extremo)", style="Field.TLabel").pack(anchor="w")
        self.alias_entry = ttk.Entry(self.conn_setup, textvariable=self.alias_var, style="Field.TEntry", width=32)
        self.alias_entry.pack(anchor="w", pady=(2, 16))

        self._conn_subs: Dict[str, ttk.Frame] = {}
        self.conn_seg = Segmented(self.conn_setup, [("host", "Crear invitación"), ("guest", "Usar invitación")], self.conn_mode,
                                  lambda: (self._swap(self._conn_subs, self.conn_mode.get()), self._update_ts_visibility()))
        self.conn_seg.pack(anchor="w", pady=(0, 14))
        holder = ttk.Frame(self.conn_setup, style="Page.TFrame")
        holder.pack(fill="x")
        self.ts_slot = ttk.Frame(self.conn_setup, style="Page.TFrame")
        self.ts_slot.pack(fill="x")
        self._build_ts_panel()

        host = self._conn_subs["host"] = ttk.Frame(holder, style="Page.TFrame")
        ttk.Label(host, text="Genera una invitación y pásala por un canal seguro a la otra persona. "
                             "Esta aplicación esperará su conexión.", style="Lead.TLabel", wraplength=760).pack(anchor="w", pady=(0, 10))
        self.net_seg = Segmented(host, [("tor", "Automático (Tor)"), ("ts", "Tailscale"), ("direct", "Directo")], self.conn_net, self._apply_net_mode)
        self.net_seg.pack(anchor="w", pady=(0, 6))
        self.net_hint = tk.StringVar()
        ttk.Label(host, textvariable=self.net_hint, style="Hint.TLabel", wraplength=760, justify="left").pack(anchor="w", pady=(0, 10))
        row = ttk.Frame(host, style="Page.TFrame")
        row.pack(anchor="w")
        self.host_fields: List[ttk.Entry] = []
        for label, var, width in (("Dirección a anunciar (opcional)", self.p2p_addr, 28), ("Puerto (0 = automático)", self.p2p_port, 10),
                                  ("Validez (minutos)", self.p2p_ttl, 8)):
            col = ttk.Frame(row, style="Page.TFrame")
            col.pack(side="left", padx=(0, 14))
            ttk.Label(col, text=label, style="Field.TLabel").pack(anchor="w")
            e = ttk.Entry(col, textvariable=var, style="Field.TEntry", width=width)
            e.pack(anchor="w", pady=(2, 0))
            self.host_fields.append(e)
        self.host_btn = ttk.Button(host, text="Crear invitación", style="Primary.TButton", command=self._conn_start_host)
        self.host_btn.pack(anchor="w", pady=(14, 0))
        self._apply_net_mode()

        guest = self._conn_subs["guest"] = ttk.Frame(holder, style="Page.TFrame")
        ttk.Label(guest, text="Pega la invitación que te han enviado y conéctate directamente.", style="Lead.TLabel").pack(anchor="w", pady=(0, 10))
        ttk.Label(guest, text="Invitación", style="Field.TLabel").pack(anchor="w")
        row = ttk.Frame(guest, style="Page.TFrame")
        row.pack(fill="x", pady=(2, 0))
        self.inv_entry = ttk.Entry(row, textvariable=self.p2p_inv_in, style="Field.TEntry")
        self.inv_entry.pack(side="left", fill="x", expand=True)
        self.paste_btn = ttk.Button(row, text="Pegar", style="Ghost.TButton", command=self._paste_invitation)
        self.paste_btn.pack(side="left", padx=(8, 0))
        self.guest_btn = ttk.Button(guest, text="Conectar", style="Primary.TButton", command=self._conn_start_guest)
        self.guest_btn.pack(anchor="w", pady=(14, 0))
        self._swap(self._conn_subs, "host")

        # invitación generada / estado de espera
        self.wait_box = ttk.Frame(self.conn_setup, style="Page.TFrame")
        ttk.Separator(self.wait_box).pack(fill="x", pady=(0, 14))
        self.wait_title = tk.StringVar(value="")
        wait_head = ttk.Frame(self.wait_box, style="Page.TFrame")
        wait_head.pack(fill="x")
        ttk.Label(wait_head, textvariable=self.wait_title, style="H2.TLabel").pack(side="left")
        self.cancel_btn = ttk.Button(wait_head, text="Cancelar", style="Ghost.TButton", command=self._conn_cancel_wait)
        self.cancel_btn.pack(side="right")
        self.inv_frame = ttk.Frame(self.wait_box, style="Page.TFrame")
        box, self.inv_text = self._text_box(self.inv_frame, height=3, wrap="char", mono=True, readonly=True)
        box.pack(fill="x", pady=(8, 8))
        row = ttk.Frame(self.inv_frame, style="Page.TFrame")
        row.pack(fill="x")
        ttk.Button(row, text="Copiar invitación", style="Ghost.TButton", command=self._copy_invitation).pack(side="left")
        ttk.Label(row, text="Es de un solo uso y caduca. Envíala por un canal seguro.", style="Hint.TLabel").pack(side="left", padx=12)

        ttk.Label(self.conn_setup, text="Modo Directo: sin servidor no hay atravesado de NAT, así que quien crea la invitación debe ser "
                                        "alcanzable (red local, VPN, IPv6 o puerto redirigido). El modo Automático usa la red Tor y no lo necesita.",
                  style="Hint.TLabel", wraplength=760, justify="left").pack(side="bottom", anchor="w")

        # --- sesión activa ---
        self.conn_active = ttk.Frame(page, style="Page.TFrame")
        ttk.Label(self.conn_active, textvariable=self.peer_var, style="H2.TLabel").pack(anchor="w", pady=(6, 14))
        ttk.Label(self.conn_active, text="Código de verificación", style="Field.TLabel").pack(anchor="w")
        ttk.Label(self.conn_active, textvariable=self.sas_var, style="Big.TLabel").pack(anchor="w", pady=(2, 2))
        ttk.Label(self.conn_active, text="Debe ser idéntico en los dos equipos. Si no coincide, desconecta: alguien podría haber "
                                         "interceptado la invitación.", style="Hint.TLabel", wraplength=700, justify="left").pack(anchor="w")
        row = ttk.Frame(self.conn_active, style="Page.TFrame")
        row.pack(anchor="w", pady=22)
        ttk.Button(row, text="Abrir chat", style="Primary.TButton", command=lambda: self.show_page("chat")).pack(side="left")
        ttk.Button(row, text="Enviar archivos", style="Ghost.TButton", command=lambda: self.show_page("files")).pack(side="left", padx=8)
        ttk.Button(row, text="Desconectar", style="Danger.TButton", command=self._disconnect).pack(side="left")

    # ------------------------------------------------------------------ página: chat
    def _build_chat_page(self, page) -> None:
        self._header(page, "Chat", "Mensajes directos y cifrados de extremo a extremo con la persona conectada. "
                                   "No se guardan en ningún sitio al cerrar la aplicación.")
        self.chat_empty = self._empty_state(page, "No hay ninguna conexión activa.")
        self.chat_body = ttk.Frame(page, style="Page.TFrame")
        box, self.chat_log = self._text_box(self.chat_body, height=10, wrap="word", readonly=True)
        box.pack(fill="both", expand=True)
        t = self.chat_log
        t.config(padx=14, pady=10, spacing1=0)
        t.tag_config("me", foreground=C["accent"], font=font(10, True), spacing1=8)
        t.tag_config("peer", foreground=C["text"], font=font(10, True), spacing1=8)
        t.tag_config("stamp", foreground=C["faint"], font=font(8))
        t.tag_config("msg", lmargin1=2, lmargin2=2, spacing3=4)
        t.tag_config("sys", foreground=C["muted"], font=font(9, italic=True), justify="center", spacing1=8, spacing3=4)
        opts = ttk.Frame(self.chat_body, style="Page.TFrame")
        opts.pack(fill="x", pady=(8, 0))
        self.sound_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text="Sonido de aviso", variable=self.sound_var, style="Quiet.TCheckbutton").pack(side="left")
        self._spell_langs = spell.available_languages()
        self.spell_var = tk.BooleanVar(value=bool(self._spell_langs))
        self.spell_cb = ttk.Checkbutton(opts, text="Corrector ortográfico", variable=self.spell_var, style="Quiet.TCheckbutton",
                                        command=self._spell_toggle)
        self.spell_cb.pack(side="left", padx=(16, 0))
        self.spell_lang = tk.StringVar()
        if self._spell_langs:
            self.spell_lang.set(spell.LANGUAGES[self._spell_langs[0]])
            self.spell_combo = ttk.Combobox(opts, textvariable=self.spell_lang, state="readonly", width=17,
                                            values=[spell.LANGUAGES[k] for k in self._spell_langs])
            self.spell_combo.pack(side="left", padx=(8, 0))
            self.spell_combo.bind("<<ComboboxSelected>>", lambda _e: self._spell_reload())
        else:
            self.spell_cb.state(["disabled"])
            ttk.Label(opts, text=spell.install_hint(), style="Hint.TLabel").pack(side="left", padx=(8, 0))
        comp = ttk.Frame(self.chat_body, style="Page.TFrame")
        comp.pack(fill="x", pady=(6, 0))
        self.chat_send_btn = ttk.Button(comp, text="Enviar", style="Primary.TButton", command=self._chat_send)
        self.chat_send_btn.pack(side="right", padx=(10, 0), anchor="s")
        box, self.chat_input = self._text_box(comp, height=3, wrap="word")
        box.pack(side="left", fill="x", expand=True)
        self.chat_input.bind("<Return>", self._chat_return)
        self._spell_init()
        ttk.Label(self.chat_body, text="Intro envía · Mayús+Intro nueva línea", style="Hint.TLabel").pack(anchor="w", pady=(4, 0))

    def _empty_state(self, page, text: str) -> ttk.Frame:
        f = ttk.Frame(page, style="Page.TFrame")
        ttk.Label(f, text=text, style="Empty.TLabel").pack(pady=(70, 12))
        ttk.Button(f, text="Ir a Conexión", style="Primary.TButton", command=lambda: self.show_page("conn")).pack()
        return f

    # ------------------------------------------------------------------ página: archivos
    def _build_files_page(self, page) -> None:
        self._header(page, "Archivos", "Envía y recibe archivos por la conexión P2P activa. Cada oferta entrante se acepta o se rechaza "
                                       "manualmente; nunca se sobrescribe nada.")
        self.files_empty = self._empty_state(page, "No hay ninguna conexión activa.")
        self.files_body = ttk.Frame(page, style="Page.TFrame")
        self.files_body.columnconfigure(0, weight=3, uniform="c")
        self.files_body.columnconfigure(1, weight=2, uniform="c")
        self.files_body.rowconfigure(1, weight=1)
        body = self.files_body

        # enviar
        send = ttk.Frame(body, style="Page.TFrame")
        send.grid(row=0, column=0, sticky="nsew", padx=(0, 24))
        ttk.Label(send, text="Enviar", style="H2.TLabel").pack(anchor="w")
        lf = ttk.Frame(send, style="Page.TFrame")
        lf.pack(fill="x", pady=(6, 6))
        self.p2p_list = tk.Listbox(lf, height=3, bg=C["field"], fg=C["text"], relief="flat", highlightthickness=1,
                                   highlightbackground=C["line"], highlightcolor=C["accent"], selectmode="extended",
                                   font=font(10), activestyle="none", selectbackground=C["accent_soft"], selectforeground=C["text"])
        self.p2p_list.pack(side="left", fill="x", expand=True)
        bf = ttk.Frame(lf, style="Page.TFrame")
        bf.pack(side="left", padx=(8, 0))
        ttk.Button(bf, text="Añadir…", style="Ghost.TButton", command=self._files_add).pack(fill="x", pady=(0, 4))
        ttk.Button(bf, text="Quitar", style="Ghost.TButton", command=self._files_remove).pack(fill="x")
        self.p2p_encrypt = tk.BooleanVar(value=True)
        ttk.Checkbutton(send, text="Cifrar con contraseña (.mcrypt) antes de enviar — recomendado",
                        variable=self.p2p_encrypt, style="Quiet.TCheckbutton", command=self._files_refresh).pack(anchor="w", pady=(4, 6))
        self.pw_p2p = PasswordPanel(send, self)
        self.pw_p2p.pack(fill="x")
        ttk.Button(send, text="Enviar archivos", style="Primary.TButton", command=self._files_send).pack(anchor="w", pady=(12, 0))

        # recibir
        recv = ttk.Frame(body, style="Page.TFrame")
        recv.grid(row=0, column=1, sticky="nsew")
        ttk.Label(recv, text="Recibir", style="H2.TLabel").pack(anchor="w")
        ttk.Label(recv, text="Guardar en", style="Field.TLabel").pack(anchor="w", pady=(6, 0))
        downloads = Path.home() / "Descargas"
        self.p2p_dest = tk.StringVar(value=str(downloads if downloads.is_dir() else Path.home()))
        row = ttk.Frame(recv, style="Page.TFrame")
        row.pack(fill="x", pady=(2, 8))
        ttk.Entry(row, textvariable=self.p2p_dest, style="Field.TEntry").pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Elegir…", style="Ghost.TButton", command=self._files_pick_dest).pack(side="left", padx=(8, 0))
        self.ask_folder_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(recv, text="Preguntar dónde guardar cada archivo", variable=self.ask_folder_var,
                        style="Quiet.TCheckbutton").pack(anchor="w")
        self.auto_accept_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(recv, text="Aceptar ofertas automáticamente", variable=self.auto_accept_var,
                        style="Quiet.TCheckbutton", command=self._files_sync_session).pack(anchor="w", pady=(2, 0))
        ttk.Button(recv, text="Abrir carpeta", style="Ghost.TButton",
                   command=lambda: open_folder(Path(self.p2p_dest.get()))).pack(anchor="w", pady=(10, 0))
        self.p2p_dest.trace_add("write", lambda *_: self._files_sync_session())

        # transferencias
        tr = ttk.Frame(body, style="Page.TFrame")
        tr.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(20, 0))
        tr.rowconfigure(1, weight=1)
        tr.columnconfigure(0, weight=1)
        top = ttk.Frame(tr, style="Page.TFrame")
        top.grid(row=0, column=0, sticky="we", pady=(0, 6))
        ttk.Label(top, text="Transferencias", style="H2.TLabel").pack(side="left")
        ttk.Button(top, text="Limpiar finalizadas", style="Ghost.TButton", command=self._tree_clear_done).pack(side="right")
        ttk.Button(top, text="Cancelar", style="Danger.TButton", command=lambda: self._tree_action("cancel")).pack(side="right", padx=6)
        ttk.Button(top, text="Rechazar", style="Ghost.TButton", command=lambda: self._tree_action("reject")).pack(side="right")
        ttk.Button(top, text="Aceptar", style="Primary.TButton", command=lambda: self._tree_action("accept")).pack(side="right", padx=6)
        wrap = tk.Frame(tr, bg=C["field"], highlightthickness=1, highlightbackground=C["line"])
        wrap.grid(row=1, column=0, sticky="nsew")
        self.tree = ttk.Treeview(wrap, columns=("dir", "name", "size", "status"), show="headings", selectmode="browse", height=6)
        for col, text, width, anchor in (("dir", "", 120, "w"), ("name", "Archivo", 300, "w"), ("size", "Tamaño", 90, "e"), ("status", "Estado", 280, "w")):
            self.tree.heading(col, text=text, anchor=anchor)
            self.tree.column(col, width=width, anchor=anchor, stretch=(col in ("name", "status")))
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        for tag, color in (("pending", C["warn"]), ("ok", C["ok"]), ("bad", C["bad"]), ("muted", C["muted"])):
            self.tree.tag_configure(tag, foreground=color)
        self.tree.bind("<Double-1>", self._tree_open)

    # ================================================================== P2P: conexión
    def _set_conn_state(self, state: str, detail: str = "") -> None:
        self._conn_state = state
        label, color = {
            "idle": ("Sin conexión", C["faint"]),
            "waiting": ("Esperando conexión…", C["warn"]),
            "connecting": ("Conectando…", C["warn"]),
            "connected": ("Conectado", C["ok"]),
        }[state]
        self.conn_label.set(label)
        self.conn_detail.set(detail)
        self.dot.config(fg=color)
        self._update_connection_ui()

    def _update_connection_ui(self) -> None:
        connected = self._conn_state == "connected"
        busy = self._conn_state in ("waiting", "connecting")
        if connected:
            self.conn_setup.pack_forget()
            self.conn_active.pack(fill="both", expand=True)
        else:
            self.conn_active.pack_forget()
            self.conn_setup.pack(fill="both", expand=True)
        flag = ["disabled"] if busy else ["!disabled"]
        for w in [self.alias_entry, self.host_btn, self.guest_btn, self.inv_entry, self.paste_btn, *self.host_fields]:
            w.state(flag)
        for seg_child in [*self.conn_seg.winfo_children(), *self.net_seg.winfo_children()]:
            seg_child.state(flag)
        if not busy:
            self._apply_net_mode()
        if self._conn_state == "waiting":
            self.wait_box.pack(fill="x", pady=(18, 0))
            self.inv_frame.pack(fill="x")
            self.wait_title.set("Esperando a que la otra persona se conecte…")
        elif self._conn_state == "connecting":
            self.wait_box.pack(fill="x", pady=(18, 0))
            self.inv_frame.pack_forget()
            self.wait_title.set(self._connecting_title)
        else:
            self.wait_box.pack_forget()
        # chat y archivos dependen de la sesión
        for empty, body in ((self.chat_empty, self.chat_body), (self.files_empty, self.files_body)):
            if connected:
                empty.pack_forget()
                body.pack(fill="both", expand=True)
            else:
                body.pack_forget()
                empty.pack(fill="both", expand=True)
        self.chat_send_btn.state(["!disabled"] if connected else ["disabled"])

    def _conn_alias(self) -> str:
        return self.alias_var.get().strip()

    def _conn_new_cancel(self) -> threading.Event:
        self._conn_cancel = threading.Event()
        return self._conn_cancel

    _connecting_title = "Conectando con el otro equipo…"

    def _build_ts_panel(self) -> None:
        panel = self.ts_panel = ttk.Frame(self.ts_slot, style="Page.TFrame")
        ttk.Separator(panel).pack(fill="x", pady=(14, 10))
        head = ttk.Frame(panel, style="Page.TFrame")
        head.pack(fill="x")
        ttk.Label(head, text="Tailscale", style="H2.TLabel").pack(side="left")
        self.ts_dot = tk.Label(head, text="●", bg=C["bg"], fg=C["faint"], font=font(10))
        self.ts_dot.pack(side="left", padx=(10, 4))
        ttk.Label(head, textvariable=self.ts_text, style="Body.TLabel").pack(side="left")
        row = ttk.Frame(panel, style="Page.TFrame")
        row.pack(fill="x", pady=(8, 0))
        self.ts_btns = {
            "up": ttk.Button(row, text="Activar", style="Primary.TButton", command=self._ts_activate),
            "check": ttk.Button(row, text="Comprobar", style="Ghost.TButton", command=self._ts_refresh),
            "down": ttk.Button(row, text="Desactivar", style="Ghost.TButton", command=self._ts_deactivate),
            "copy": ttk.Button(row, text="Copiar mi IP", style="Ghost.TButton", command=self._ts_copy_ip),
        }
        for b in self.ts_btns.values():
            b.pack(side="left", padx=(0, 8))
        self.ts_note = tk.StringVar()
        ttk.Label(panel, textvariable=self.ts_note, style="Hint.TLabel", wraplength=760, justify="left").pack(anchor="w", pady=(8, 0))
        self._ts_busy = False

    def _update_ts_visibility(self) -> None:
        """El panel se ve al crear una invitación con Tailscale, o al usar una invitación con IP de Tailscale."""
        try:
            inv = Invitation.decode(self.p2p_inv_in.get())
            self._guest_needs_ts = any(tailscale_net.is_tailscale_ip(a) for a in inv.addresses)
        except P2PError:
            self._guest_needs_ts = False
        show = (self.conn_mode.get() == "host" and self.conn_net.get() == "ts") or (
            self.conn_mode.get() == "guest" and self._guest_needs_ts)
        if show and not self.ts_panel.winfo_ismapped():
            self.ts_panel.pack(fill="x")
            self._ts_refresh()
        elif not show:
            self.ts_panel.pack_forget()
        if show:
            self._ts_default_note()

    def _ts_default_note(self) -> None:
        if self.conn_mode.get() == "guest":
            self.ts_note.set("Esta invitación usa Tailscale: actívalo en este equipo (y asegúrate de tener acceso a la red del anfitrión) antes de conectar.")
        else:
            self.ts_note.set("Se escucha solo en tu IP de Tailscale: el puerto no queda expuesto a tu red local ni a Internet. "
                             "La otra persona debe tener Tailscale y acceso a tu red (invitación o equipo compartido). "
                             "Si usas un cortafuegos (ufw), permite el puerto por la interfaz tailscale0.")

    def _ts_set(self, st) -> None:
        self._ts_status = st
        color = C["ok"] if st.running else (C["warn"] if st.installed and st.state in ("stopped", "needs_login", "starting") else C["bad"])
        self.ts_dot.config(fg=color)
        text = st.summary
        if st.state == "needs_login" and st.auth_url:
            text += " (pulsa Activar para abrir el inicio de sesión)"
        if st.error and not st.running and st.state in ("unknown", "not_installed"):
            text = st.error
        self.ts_text.set(text)
        if st.running:  # ya no hace falta el aviso de inicio de sesión
            self._ts_default_note()
        busy = self._ts_busy
        self.ts_btns["up"].state(["disabled"] if busy or st.running or not st.installed else ["!disabled"])
        self.ts_btns["down"].state(["disabled"] if busy or not st.running else ["!disabled"])
        self.ts_btns["copy"].state(["disabled"] if not st.running else ["!disabled"])
        self.ts_btns["check"].state(["disabled"] if busy else ["!disabled"])

    def _ts_thread(self, work, done=None) -> None:
        self._ts_busy = True
        for b in self.ts_btns.values():
            b.state(["disabled"])

        def runner() -> None:
            try:
                result = work()
                err = None
            except P2PCancelled:
                result, err = None, None
            except BaseException as exc:  # noqa: BLE001
                result, err = None, exc

            def finish() -> None:
                self._ts_busy = False
                if err is not None:
                    self.status(f"Tailscale: {err}")
                    messagebox.showerror("Tailscale", str(err))
                    result_st = tailscale_net.status()
                else:
                    result_st = result if result is not None else tailscale_net.status()
                self._ts_set(result_st)
                if done:
                    done(result_st)

            self.ui(finish)

        threading.Thread(target=runner, daemon=True).start()

    def _ts_refresh(self) -> None:
        self.ts_text.set("Comprobando…")
        self._ts_thread(tailscale_net.status)

    def _ts_activate(self) -> None:
        self.ts_text.set("Activando…")

        def on_url(url: str) -> None:
            def show() -> None:
                self.ts_text.set("Falta iniciar sesión: se ha abierto el navegador (o abre el enlace de abajo).")
                self.ts_note.set(f"Inicia sesión en: {url}")
                try:
                    webbrowser.open(url)
                except Exception:  # noqa: BLE001
                    pass
            self.ui(show)

        self._ts_thread(lambda: tailscale_net.up(on_auth_url=on_url, log=lambda m: self.ui(lambda: self.status(m))))

    def _ts_deactivate(self) -> None:
        self.ts_text.set("Desactivando…")
        self._ts_thread(lambda: (tailscale_net.down(), tailscale_net.status())[1])

    def _ts_copy_ip(self) -> None:
        st = self._ts_status
        if st is not None and st.ip4:
            self.copy_secret(st.ip4, "IP de Tailscale")

    def _apply_net_mode(self) -> None:
        """Muestra u oculta las opciones avanzadas según el método (Tor, Tailscale o directo)."""
        mode = self.conn_net.get()
        self.net_hint.set({
            "tor": "No hace falta abrir puertos ni conocer tu IP: la conexión pasa por la red Tor (gratuita) y ninguno ve la IP del otro. "
                   "Crear la invitación puede tardar hasta un minuto. Requiere Tor instalado.",
            "ts": "Para equipos conectados por Tailscale (gratuito para uso personal). Rápido y sin tocar el router; los dos necesitan Tailscale.",
            "direct": "Conexión directa por IP: úsala en una red local, con otra VPN, IPv6 o un puerto redirigido en el router.",
        }[mode])
        if self._conn_state not in ("waiting", "connecting"):
            addr_off = mode in ("tor", "ts")  # en Tailscale la dirección se toma sola
            self.host_fields[0].state(["disabled"] if addr_off else ["!disabled"])
            self.host_fields[1].state(["disabled"] if mode == "tor" else ["!disabled"])
            self.host_fields[2].state(["!disabled"])
        if hasattr(self, "ts_panel"):
            self._update_ts_visibility()

    def _conn_start_host(self) -> None:
        mode = self.conn_net.get()
        tor, vpn = mode == "tor", mode == "ts"
        try:
            port = 0 if tor else int(self.p2p_port.get() or 0)
            ttl = int(float(self.p2p_ttl.get() or 10) * 60)
            if not (0 <= port <= 65535) or ttl <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Conexión", "El puerto (0-65535) o la validez no son válidos.")
            return
        addr = "" if (tor or vpn) else self.p2p_addr.get().strip()
        cancel = self._conn_new_cancel()
        self._set_conn_state("waiting", "Comparte la invitación por un canal seguro.")
        if tor:
            self.wait_title.set("Preparando la conexión por Tor…")
            self._set_text(self.inv_text, "Conectando con la red Tor. Puede tardar hasta un minuto…")
        else:
            self._set_text(self.inv_text, "")
        log = lambda m: self.ui(lambda: self.status(m))  # noqa: E731

        def work() -> None:
            bind = ""
            if vpn:  # se escucha solo en la IP de Tailscale y se anuncia esa misma
                st = tailscale_net.require_running()
                bind, addr_ts = st.ip4 or "", st.ip4 or ""
            host = P2PHost(bind_address=bind, port=port, advertise=[addr_ts] if vpn else ([addr] if addr else None),
                           ttl=ttl, cancel=cancel, log=log, onion=tor)
            try:
                def ready() -> None:
                    self._set_text(self.inv_text, host.invitation_text)
                    self.wait_title.set("Esperando a que la otra persona se conecte…")
                    self.status("Esperando conexión por Tor…" if tor else
                                f"Esperando conexión en {host.invitation.addresses[0]}:{host.invitation.port}…")

                self.ui(ready)
                chan = host.wait_for_peer()
            finally:
                host.close()
            self.ui(lambda: self._attach_session(chan))

        self._conn_thread(work, cancel)

    def _conn_start_guest(self) -> None:
        try:
            inv = Invitation.decode(self.p2p_inv_in.get())
        except P2PError as exc:
            messagebox.showerror("Invitación", str(exc))
            return
        cancel = self._conn_new_cancel()
        via_tor = any(tor_net.is_onion(a) for a in inv.addresses)
        self._connecting_title = ("Conectando por Tor (puede tardar hasta un minuto)…" if via_tor
                                  else "Conectando con el otro equipo…")
        self._set_conn_state("connecting", "")
        log = lambda m: self.ui(lambda: self.status(m))  # noqa: E731

        uses_ts = any(tailscale_net.is_tailscale_ip(a) for a in inv.addresses)

        def work() -> None:
            if uses_ts:
                st = tailscale_net.status()
                if not st.running:
                    raise P2PError("Esta invitación usa Tailscale y no está activo en este equipo. "
                                   "Actívalo en esta pantalla (botón Activar) e inténtalo de nuevo.")
            chan = connect(inv, cancel=cancel, log=log)
            self.ui(lambda: self._attach_session(chan))

        self._conn_thread(work, cancel)

    def _conn_thread(self, work: Callable[[], None], cancel: threading.Event) -> None:
        def runner() -> None:
            try:
                work()
            except P2PCancelled:
                self.ui(lambda: self._conn_failed(None))
            except BaseException as exc:  # noqa: BLE001
                self.ui(lambda e=exc: self._conn_failed(e))

        threading.Thread(target=runner, daemon=True).start()

    def _conn_failed(self, exc: Optional[BaseException]) -> None:
        if self._conn_state == "connected":
            return
        self._set_conn_state("idle")
        if exc is None:
            self.status("Conexión cancelada.")
        else:
            self.show_error("Conexión", exc)

    def _conn_cancel_wait(self) -> None:
        if self._conn_cancel is not None:
            self._conn_cancel.set()
        self.status("Cancelando…")

    def _attach_session(self, chan: SecureChannel) -> None:
        if self._conn_state == "idle":  # cancelado justo al conectar
            chan.close()
            return
        self.session = P2PSession(chan, alias=self._conn_alias(), dest_dir=self._dest_dir_or_none(),
                                  on_event=lambda e: self.ui(lambda: self._on_session_event(e)),
                                  auto_accept=self.auto_accept_var.get())
        try:
            self.session.start()
        except P2PError as exc:
            self.session = None
            self._set_conn_state("idle")
            self.show_error("Conexión", exc)
            return
        self.sas_var.set(chan.sas)
        self.peer_var.set(f"Conectado con {chan.peer}")
        self._set_conn_state("connected", f"{chan.peer}\nCódigo: {chan.sas}")
        self._chat_add_sys(f"Sesión iniciada con {chan.peer}. Código de verificación: {chan.sas}")
        self.status("Conexión P2P establecida. Compara el código de verificación con la otra persona.")
        self.show_page("conn")

    def _disconnect(self) -> None:
        if self.session is not None:
            self.session.close()

    def _on_session_event(self, e: dict) -> None:
        kind = e["type"]
        if kind == "hello":
            name = e["alias"] or "Otro extremo"
            self.peer_var.set(f"Conectado con {name} ({self.session.peer if self.session else ''})")
            self.conn_detail.set(f"{name}\nCódigo: {self.sas_var.get()}")
            self._chat_add_sys(f"{name} se ha unido a la conversación.")
        elif kind == "chat":
            self._chat_add(False, e["text"], e["ts"])
            if getattr(self, "current_page", "") != "chat":
                self._set_badge("chat", True)
            self._chat_notify_sound()
        elif kind == "offer":
            self._tree_upsert("in", e["id"], e["name"], e["size"], "Esperando tu respuesta", "pending")
            self._chat_add_sys(f"Oferta de archivo: «{e['name']}» ({fmt_size(e['size'])}). Respóndela en Archivos.")
            if self.auto_accept_var.get():
                self._tree_upsert("in", e["id"], status="Recibiendo…", tag="muted")
            elif getattr(self, "current_page", "") != "files":
                self._set_badge("files", True)
                self.status(f"Te ofrecen el archivo «{e['name']}». Ve a Archivos para aceptarlo o rechazarlo.")
        elif kind == "progress":
            pct = 100 if e["total"] <= 0 else int(e["done"] * 100 / e["total"])
            verb = "Enviando" if e["dir"] == "out" else "Recibiendo"
            self._tree_upsert(e["dir"], e["id"], e["name"], e["total"], f"{verb}… {pct} %", "muted")
        elif kind == "file_done":
            tag = {"ok": "ok", "rejected": "muted", "cancelled": "muted", "failed": "bad"}[e["status"]]
            text = {"ok": "Completado ✓", "rejected": "Rechazado", "cancelled": "Cancelado", "failed": "Error"}[e["status"]]
            if e["status"] in ("failed", "rejected", "cancelled") and e.get("msg"):
                text += f" — {e['msg']}"
            self._tree_upsert(e["dir"], e["id"], e["name"], None, text, tag, final=True, path=e.get("path"))
            if e["dir"] == "in" and e["status"] == "ok":
                self._chat_add_sys(f"Archivo recibido: «{e['name']}» → {Path(e['path']).parent}")
            elif e["status"] == "failed":
                self._chat_add_sys(f"Transferencia fallida: {e['msg']}")
        elif kind == "closed":
            self._session_closed(e)

    def _session_closed(self, e: dict) -> None:
        self.session = None
        self._chat_add_sys(f"Sesión terminada: {e['reason']}")
        self._set_conn_state("idle")
        self.status(f"Sesión P2P terminada: {e['reason']}")
        for key, row in self._rows.items():
            if not row["final"]:
                self._tree_upsert(key[0], key[1], status="Interrumpido", tag="muted", final=True)
        self.show_page("conn")

    def _copy_invitation(self) -> None:
        text = self.inv_text.get("1.0", "end-1c").strip()
        if text.startswith("MC1-"):  # no copiar el texto de «conectando…»
            self.copy_secret(text, "Invitación")

    def _paste_invitation(self) -> None:
        try:
            self.p2p_inv_in.set(self.clipboard_get().strip())
        except tk.TclError:
            pass

    @staticmethod
    def _set_text(widget: tk.Text, text: str) -> None:
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.config(state="disabled")

    # ================================================================== chat
    def _chat_add(self, mine: bool, text: str, ts: Optional[float] = None) -> None:
        name = "Tú" if mine else ((self.session.peer_alias if self.session else "") or "Otro extremo")
        stamp = time.strftime("%H:%M", time.localtime(ts or time.time()))
        t = self.chat_log
        t.config(state="normal")
        t.insert("end", name, "me" if mine else "peer")
        t.insert("end", f"   {stamp}\n", "stamp")
        t.insert("end", text + "\n", "msg")
        t.see("end")
        t.config(state="disabled")

    def _chat_add_sys(self, text: str) -> None:
        t = self.chat_log
        t.config(state="normal")
        t.insert("end", text + "\n", "sys")
        t.see("end")
        t.config(state="disabled")

    # ---- corrector ortográfico (local: nada sale del equipo)
    def _spell_init(self) -> None:
        self._spell_backend: Optional[spell.SpellBackend] = None
        self._spell_job = None
        self._spell_seq = 0
        self._spell_ignored: set = set()
        t = self.chat_input
        t.tag_config("misspelled", foreground=C["bad"], underline=True)
        t.bind("<KeyRelease>", lambda _e: self._spell_schedule())
        t.bind("<<Paste>>", lambda _e: self._spell_schedule(), add="+")
        t.bind("<Button-3>", self._spell_menu)
        t.bind("<Button-2>", self._spell_menu)
        t.bind("<Control-Button-1>", self._spell_menu)
        self._spell_reload()

    def _spell_code(self) -> str:
        label = self.spell_lang.get()
        for k, v in spell.LANGUAGES.items():
            if v == label:
                return k
        return self._spell_langs[0] if self._spell_langs else "es"

    def _spell_reload(self) -> None:
        old, self._spell_backend = self._spell_backend, None
        if old is not None:
            old.close()
        self.chat_input.tag_remove("misspelled", "1.0", "end")
        if not (self._spell_langs and self.spell_var.get()):
            return
        code = self._spell_code()

        def work() -> None:  # cargar el diccionario puede tardar un instante
            backend = spell.create_backend(code)
            self.ui(lambda: self._spell_ready(backend, code))

        threading.Thread(target=work, daemon=True).start()

    def _spell_ready(self, backend: Optional[spell.SpellBackend], code: str) -> None:
        if code != self._spell_code() or not self.spell_var.get():
            if backend is not None:
                backend.close()
            return
        self._spell_backend = backend
        if backend is None:
            self.spell_var.set(False)
            self.status("El corrector ortográfico no se pudo iniciar.")
            return
        self._spell_schedule(0)

    def _spell_toggle(self) -> None:
        self._spell_reload()

    def _spell_schedule(self, delay: int = 350) -> None:
        if self._spell_backend is None:
            return
        if self._spell_job is not None:
            self.after_cancel(self._spell_job)
        self._spell_job = self.after(delay, self._spell_run)

    def _spell_run(self) -> None:
        self._spell_job = None
        backend = self._spell_backend
        if backend is None:
            return
        text = self.chat_input.get("1.0", "end-1c")
        self._spell_seq += 1
        seq = self._spell_seq
        words = spell.split_words(text)

        def work() -> None:
            bad = backend.misspelled({w for _s, _e, w in words}) - self._spell_ignored
            self.ui(lambda: self._spell_apply(seq, text, words, bad))

        threading.Thread(target=work, daemon=True).start()

    def _spell_apply(self, seq: int, text: str, words: list, bad: set) -> None:
        # descarta resultados viejos: el usuario sigue escribiendo
        if seq != self._spell_seq or self.chat_input.get("1.0", "end-1c") != text:
            return
        t = self.chat_input
        t.tag_remove("misspelled", "1.0", "end")
        for start, end, w in words:
            if w in bad:
                t.tag_add("misspelled", f"1.0+{start}c", f"1.0+{end}c")

    def _spell_menu(self, event) -> str:
        t = self.chat_input
        t.focus_set()
        idx = t.index(f"@{event.x},{event.y}")
        word_range = None
        if self._spell_backend is not None and "misspelled" in t.tag_names(idx):
            r = t.tag_prevrange("misspelled", f"{idx}+1c")
            if r and t.compare(r[0], "<=", idx) and t.compare(idx, "<", r[1]):
                word_range = r
        menu = tk.Menu(t, tearoff=0)
        if word_range:
            word = t.get(*word_range)
            sugg = self._spell_backend.suggest(word) if self._spell_backend else []
            for s_ in sugg:
                menu.add_command(label=s_, font=font(10, True), command=lambda s_=s_, r=word_range: self._spell_replace(r, s_))
            if not sugg:
                menu.add_command(label="(sin sugerencias)", state="disabled")
            menu.add_separator()
            menu.add_command(label=f"Ignorar «{word}»", command=lambda: self._spell_ignore(word))
            menu.add_separator()
        menu.add_command(label="Cortar", command=lambda: t.event_generate("<<Cut>>"))
        menu.add_command(label="Copiar", command=lambda: t.event_generate("<<Copy>>"))
        menu.add_command(label="Pegar", command=lambda: t.event_generate("<<Paste>>"))
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()
        return "break"

    def _spell_replace(self, r, new: str) -> None:
        t = self.chat_input
        t.delete(*r)
        t.insert(r[0], new)
        self._spell_schedule(0)

    def _spell_ignore(self, word: str) -> None:
        self._spell_ignored.add(word)
        self._spell_schedule(0)

    def _chat_notify_sound(self) -> None:
        """Aviso sonoro de mensaje nuevo, salvo que ya estés mirando el chat con la ventana activa."""
        if not self.sound_var.get():
            return
        try:
            looking = getattr(self, "current_page", "") == "chat" and self.focus_displayof() is not None
        except tk.TclError:
            looking = False
        if looking:
            return
        threading.Thread(target=lambda: sound.play_notification(fallback=lambda: self.ui(self.bell)), daemon=True).start()

    def _chat_return(self, event) -> str:
        if event.state & 0x1:  # Mayús+Intro → nueva línea
            return ""
        self._chat_send()
        return "break"

    def _chat_send(self) -> None:
        text = self.chat_input.get("1.0", "end-1c").strip()
        if not text:
            return
        if self.session is None or self.session.closed:
            self._chat_add_sys("No hay conexión: el mensaje no se ha enviado.")
            return
        try:
            self.session.send_chat(text)
        except (P2PError, OSError) as exc:
            self._chat_add_sys(f"No se pudo enviar: {exc}")
            return
        self._chat_add(True, text)
        self.chat_input.delete("1.0", "end")
        self._spell_schedule(0)

    # ================================================================== archivos
    def _dest_dir_or_none(self) -> Optional[Path]:
        p = Path(self.p2p_dest.get().strip()) if hasattr(self, "p2p_dest") else None
        return p

    def _files_sync_session(self) -> None:
        if self.session is not None:
            self.session.auto_accept = self.auto_accept_var.get()
            self.session.dest_dir = self._dest_dir_or_none()

    def _files_refresh(self) -> None:
        self.pw_p2p.set_enabled(self.p2p_encrypt.get())

    def _files_add(self) -> None:
        for p in filedialog.askopenfilenames(title="Selecciona los archivos a enviar"):
            if p not in self._send_list:
                self._send_list.append(p)
                self.p2p_list.insert("end", f"{Path(p).name}   ·   {Path(p).parent}")

    def _files_remove(self) -> None:
        for idx in reversed(self.p2p_list.curselection()):
            self.p2p_list.delete(idx)
            del self._send_list[idx]

    def _files_pick_dest(self) -> None:
        d = filedialog.askdirectory(title="Carpeta donde guardar los archivos recibidos", initialdir=self.p2p_dest.get())
        if d:
            self.p2p_dest.set(d)

    def _files_send(self) -> None:
        session = self.session
        if session is None or session.closed:
            messagebox.showwarning("Sin conexión", "No hay una conexión P2P activa.")
            return
        files = list(self._send_list)
        if not files:
            messagebox.showwarning("Faltan archivos", "Añade al menos un archivo para enviar.")
            return
        encrypt = self.p2p_encrypt.get()
        password = ""
        if encrypt:
            err = self.pw_p2p.error()
            if err:
                messagebox.showerror("Contraseña", err)
                return
            password = self.pw_p2p.get()
        elif not messagebox.askyesno(
            "Enviar sin contenedor .mcrypt",
            "Los archivos viajarán cifrados por el canal P2P, pero se guardarán SIN cifrar en el equipo receptor.\n\n¿Continuar?",
        ):
            return

        def work() -> int:
            count = 0
            for src in files:
                s = Path(src)
                if encrypt and s.suffix.lower() != ".mcrypt":
                    td = tempfile.mkdtemp(prefix="mailcrypt-p2p-")
                    try:
                        out = encrypt_file(s, Path(td) / (s.name + ".mcrypt"), password,
                                           progress=self.progress_cb(f"Cifrando {s.name}"))
                        tid = session.send_file(out, cleanup=lambda d=td: shutil.rmtree(d, ignore_errors=True))
                    except BaseException:
                        shutil.rmtree(td, ignore_errors=True)
                        raise
                    shown, size = out.name, out.stat().st_size
                else:
                    tid = session.send_file(s)
                    shown, size = s.name, s.stat().st_size
                self.ui(lambda t=tid, n=shown, z=size: self._tree_upsert("out", t, n, z, "Esperando respuesta…", "pending"))
                count += 1
            return count

        def ok(n) -> None:
            self._send_list.clear()
            self.p2p_list.delete(0, "end")
            self.status(f"{n} archivo(s) ofrecidos. Esperando a que el receptor los acepte…")

        self.run_bg(work, ok, status="Preparando archivos…")

    # -- tabla de transferencias ------------------------------------------- #
    def _tree_upsert(self, direction: str, tid: int, name: Optional[str] = None, size: Optional[int] = None,
                     status: Optional[str] = None, tag: Optional[str] = None, final: bool = False,
                     path: Optional[str] = None) -> None:
        key = (direction, tid)
        iid = f"{direction}:{tid}"
        row = self._rows.get(key)
        if row is None:
            row = self._rows[key] = {"name": name or "", "size": size or 0, "final": False, "path": None, "tag": "muted"}
            self.tree.insert("", "end", iid=iid, values=("↑ Envío" if direction == "out" else "↓ Recepción", "", "", ""))
        if row["final"] and not final:
            return
        if name:
            row["name"] = name
        if size is not None:
            row["size"] = size
        if tag:
            row["tag"] = tag
        row["final"] = row["final"] or final
        if path:
            row["path"] = path
        values = list(self.tree.item(iid, "values"))
        values[1], values[2] = row["name"], fmt_size(row["size"]) if row["size"] else ""
        if status is not None:
            values[3] = status
        self.tree.item(iid, values=values, tags=(row["tag"],))

    def _tree_selected(self) -> Optional[Tuple[str, int]]:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Transferencias", "Selecciona primero una transferencia de la lista.")
            return None
        d, t = sel[0].split(":")
        return d, int(t)

    def _tree_action(self, action: str) -> None:
        key = self._tree_selected()
        if key is None or self.session is None:
            return
        direction, tid = key
        row = self._rows.get(key, {})
        if row.get("final"):
            return
        try:
            if action == "accept":
                if direction != "in":
                    return
                dest = self._dest_dir_or_none()
                if self.ask_folder_var.get():
                    name = row.get("name", "el archivo")
                    chosen = filedialog.askdirectory(
                        title=f"¿Dónde guardar «{name}»?", initialdir=str(dest) if dest else None, mustexist=True)
                    if not chosen:  # canceló: la oferta sigue pendiente
                        return
                    dest = Path(chosen)
                    self.p2p_dest.set(chosen)  # la próxima vez se propone la misma carpeta
                self.session.dest_dir = dest
                self.session.accept(tid, dest_dir=dest)
                self._tree_upsert("in", tid, status="Recibiendo…", tag="muted")
            elif action == "reject":
                if direction == "in":
                    self.session.reject(tid)
            else:
                self.session.cancel_transfer(direction, tid)
        except P2PError as exc:
            messagebox.showerror("Transferencias", str(exc))

    def _tree_clear_done(self) -> None:
        for key in [k for k, r in self._rows.items() if r["final"]]:
            self.tree.delete(f"{key[0]}:{key[1]}")
            del self._rows[key]

    def _tree_open(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        d, t = sel[0].split(":")
        path = self._rows.get((d, int(t)), {}).get("path")
        if path:
            open_folder(Path(path).parent)

    # ================================================================== portapapeles
    def copy_secret(self, text: str, label: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()
        self._clip_value = text
        if self._clip_timer is not None:
            self.after_cancel(self._clip_timer)
            self._clip_timer = None
        if self.auto_clear_var.get():
            self._clip_timer = self.after(CLIPBOARD_CLEAR_MS, self._clear_clipboard_now)
            self.status(f"{label} copiado al portapapeles (se vaciará en 45 s).")
        else:
            self.status(f"{label} copiado al portapapeles.")

    def _clear_clipboard_now(self) -> None:
        self._clip_timer = None
        try:
            if self.clipboard_get() == self._clip_value:  # no borra lo que el usuario copiara después
                self.clipboard_clear()
                self.status("Portapapeles vaciado automáticamente por seguridad.")
        except tk.TclError:
            pass
        self._clip_value = None

    def _copy_widget(self, widget: tk.Text, label: str) -> None:
        content = widget.get("1.0", "end-1c")
        if not content.strip():
            messagebox.showwarning("Aviso", f"No hay contenido en «{label}» para copiar.")
            return
        self.copy_secret(content, label)

    def _copy_email_template(self) -> None:
        block = self.txt_cipher.get("1.0", "end-1c").strip()
        if not block:
            messagebox.showwarning("Aviso", "Primero cifra un mensaje para generar el bloque.")
            return
        self.copy_secret(EMAIL_TEMPLATE.format(block=block), "Correo completo con instrucciones")

    # ================================================================== atajos y cierre
    def _bind_shortcuts(self) -> None:
        for i, key in enumerate(("msg", "doc", "conn", "chat", "files"), start=1):
            self.bind(f"<Control-Key-{i}>", lambda e, k=key: self.show_page(k))
        self.bind("<Control-Return>", lambda e: self._shortcut_execute())

    def _shortcut_execute(self) -> None:
        page = getattr(self, "current_page", "")
        if page == "msg":
            (self.action_encrypt_text if self.msg_mode.get() == "enc" else self.action_decrypt_text)()
        elif page == "doc":
            (self.action_encrypt_file if self.doc_mode.get() == "enc" else self.action_decrypt_file)()
        elif page == "chat":
            self._chat_send()

    def _on_close(self) -> None:
        if self._conn_cancel is not None:
            self._conn_cancel.set()
        if self.session is not None:
            self.session.close()
        if getattr(self, "_spell_backend", None) is not None:
            self._spell_backend.close()
        self.destroy()

    # ================================================================== texto
    def action_encrypt_text(self) -> None:
        plaintext = self.txt_plain.get("1.0", "end-1c")
        if not plaintext.strip():
            messagebox.showwarning("Texto vacío", "Escribe o carga un mensaje antes de cifrar.")
            return
        err = self.pw_text.error()
        if err:
            messagebox.showerror("Contraseña", err)
            return
        pwd = self.pw_text.get()

        def ok(armored) -> None:
            self.txt_cipher.delete("1.0", "end")
            self.txt_cipher.insert("1.0", armored)
            self.status("Mensaje cifrado con AES-256-GCM. Listo para copiar o guardar.")

        self.run_bg(lambda: encrypt_message(plaintext, pwd), ok, status="Cifrando mensaje…")

    def action_decrypt_text(self) -> None:
        armored, pwd = self.txt_dec_in.get("1.0", "end-1c"), self.dec_pwd.get()

        def ok(plain) -> None:
            self.txt_dec_out.delete("1.0", "end")
            self.txt_dec_out.insert("1.0", plain)
            self.status("Mensaje descifrado y verificado correctamente.")

        self.run_bg(lambda: decrypt_message(armored, pwd), ok, status="Descifrando mensaje…")

    def _load_plain_file(self) -> None:
        path = filedialog.askopenfilename(title="Seleccionar archivo de texto")
        if not path:
            return
        try:
            data = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            messagebox.showerror("Error", f"No se pudo leer como texto UTF-8 (para PDF/DOCX/XLSX usa Documentos):\n{exc}")
            return
        self.txt_plain.delete("1.0", "end")
        self.txt_plain.insert("1.0", data)
        self.status(f"Archivo cargado: {path}")

    def _save_cipher_file(self) -> None:
        content = self.txt_cipher.get("1.0", "end-1c").strip()
        if not content:
            messagebox.showwarning("Aviso", "No hay ningún bloque cifrado para guardar.")
            return
        path = filedialog.asksaveasfilename(title="Guardar mensaje cifrado", defaultextension=".enc",
                                            filetypes=[("Mensaje cifrado MailCrypt", "*.enc"), ("Todos", "*.*")])
        if path:
            try:
                Path(path).write_text(content + "\n", encoding="utf-8")
            except OSError as exc:
                messagebox.showerror("Error al guardar", str(exc))
                return
            self.status(f"Bloque cifrado guardado en: {path}")

    def _load_cipher_file(self) -> None:
        path = filedialog.askopenfilename(title="Abrir bloque cifrado", filetypes=[("Mensaje cifrado", "*.enc *.txt"), ("Todos", "*.*")])
        if path:
            try:
                data = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                messagebox.showerror("Error", str(exc))
                return
            self.txt_dec_in.delete("1.0", "end")
            self.txt_dec_in.insert("1.0", data)
            self.status(f"Archivo cargado: {path}")

    def _paste_cipher_input(self) -> None:
        try:
            data = self.clipboard_get()
        except tk.TclError:
            return
        self.txt_dec_in.delete("1.0", "end")
        self.txt_dec_in.insert("1.0", data)

    def _save_plain_file(self) -> None:
        content = self.txt_dec_out.get("1.0", "end-1c")
        if not content:
            messagebox.showwarning("Aviso", "No hay texto descifrado para guardar.")
            return
        path = filedialog.asksaveasfilename(title="Guardar texto descifrado", defaultextension=".txt",
                                            filetypes=[("Archivo de texto", "*.txt"), ("Todos", "*.*")])
        if path:
            try:
                Path(path).write_text(content, encoding="utf-8")
            except OSError as exc:
                messagebox.showerror("Error al guardar", str(exc))
                return
            self.status(f"Texto guardado en: {path}")

    # ================================================================== documentos
    def _pick_file_to_encrypt(self) -> None:
        path = filedialog.askopenfilename(title="Seleccionar documento a cifrar", filetypes=[
            ("Documentos habituales", "*.pdf *.doc *.docx *.xls *.xlsx *.odt *.ods *.zip"), ("Todos", "*.*")])
        if path:
            self.f_src.set(path)

    def _pick_file_to_decrypt(self) -> None:
        path = filedialog.askopenfilename(title="Seleccionar contenedor .mcrypt",
                                          filetypes=[("Contenedor MailCrypt", "*.mcrypt"), ("Todos", "*.*")])
        if path:
            self.d_src.set(path)

    def action_encrypt_file(self) -> None:
        src = self.f_src.get().strip()
        if not src:
            messagebox.showwarning("Falta archivo", "Selecciona primero el documento que deseas cifrar.")
            return
        err = self.pw_file.error()
        if err:
            messagebox.showerror("Contraseña", err)
            return
        src_path, pwd, compress = Path(src), self.pw_file.get(), self.f_compress.get()
        dst = filedialog.asksaveasfilename(
            title="Guardar documento cifrado", initialdir=str(src_path.parent), initialfile=src_path.name + ".mcrypt",
            defaultextension=".mcrypt", filetypes=[("Contenedor cifrado MailCrypt", "*.mcrypt")])
        if not dst:
            return

        def ok(saved) -> None:
            self.status(f"Documento cifrado guardado en: {saved}")
            messagebox.showinfo("Documento cifrado", f"Documento cifrado en:\n{saved}\n\n"
                                "Adjúntalo al correo (o envíalo por P2P) y comparte la contraseña por otro canal.")

        self.run_bg(lambda: encrypt_file(src_path, dst, pwd, compress=compress, overwrite=True,
                                         progress=self.progress_cb("Cifrando")), ok, status="Cifrando documento…")

    def action_decrypt_file(self) -> None:
        src, pwd = self.d_src.get().strip(), self.d_pwd.get()
        if not src:
            messagebox.showwarning("Falta archivo", "Selecciona primero un archivo .mcrypt.")
            return
        out_dir = filedialog.askdirectory(title="Carpeta donde restaurar el documento original", initialdir=str(Path(src).parent))
        if not out_dir:
            return

        def ok(restored) -> None:
            self.status(f"Documento restaurado en: {restored}")
            messagebox.showinfo("Documento descifrado", f"Documento verificado y restaurado:\n\n{restored}")

        self.run_bg(lambda: decrypt_file(src, out_dir, pwd, progress=self.progress_cb("Descifrando")), ok,
                    status="Descifrando documento…")


def main() -> None:
    if tk is None:
        print("Falta Tkinter. En Debian/Ubuntu: sudo apt install python3-tk", file=sys.stderr)
        raise SystemExit(1)
    app = MailCryptApp()
    app.mainloop()


if __name__ == "__main__":
    main()
