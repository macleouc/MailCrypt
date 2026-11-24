#!/usr/bin/env python3
"""
Interfaz gráfica de escritorio (Tkinter) para MailCrypt v2 con estilo visual suavizado.
Incluye:
1. Preparar para correo (Cifrar texto)
2. Leer de correo (Descifrar texto)
3. Cifrar / Descifrar Documentos (PDF, DOCX, XLSX, ZIP, imágenes...)
4. Generador de frases de paso seguras y limpieza automática del portapapeles.
"""

import secrets
import string
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from crypto_mail_core import (
    CryptoMailError,
    decrypt_file,
    decrypt_message,
    encrypt_file,
    encrypt_message,
)

PALABRAS_DICEWARE_ES = [
    "roble", "cumbre", "bruma", "faro", "sendero", "pluma", "norte", "cristal",
    "bosque", "puente", "marea", "piedra", "relampago", "viento", "cauce", "estrella",
    "muralla", "olivo", "cobre", "alba", "horno", "trigo", "sierra", "canto",
    "vereda", "torre", "espejo", "nube", "barco", "llave", "tinta", "cedro",
]

# Paleta cálida y suavizada (sin bordes duros tipo "sunken" ni gris crudo)
PALETTE = {
    "bg_app": "#f4f6f8",
    "bg_card": "#ffffff",
    "bg_subtle": "#eef2f6",
    "bg_input": "#f9fbfd",
    "border": "#dce3ec",
    "border_focus": "#2563eb",
    "text_main": "#1e293b",
    "text_muted": "#64748b",
    "accent": "#2563eb",
    "accent_hover": "#1d4ed8",
    "accent_soft": "#eff6ff",
    "btn_sec_bg": "#edf2f7",
    "btn_sec_hover": "#e2e8f0",
    "status_bg": "#e9eff5",
}


def generar_frase_segura() -> str:
    palabras = [secrets.choice(PALABRAS_DICEWARE_ES) for _ in range(4)]
    numero = secrets.randbelow(900) + 100
    simbolo = secrets.choice("!@#$%&*+-=")
    return f"{'-'.join(palabras)}-{numero}{simbolo}"


def evaluar_fortaleza(password: str) -> tuple[str, str]:
    if not password:
        return "Sin contraseña", PALETTE["text_muted"]
    longitud = len(password)
    variedad = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(c in string.punctuation for c in password),
    ])
    if longitud < 8:
        return "Débil (mínimo 8 caracteres)", "#dc2626"
    if longitud >= 14 and variedad >= 3:
        return "Muy robusta", "#15803d"
    if longitud >= 10 and variedad >= 2:
        return "Aceptable", "#b45309"
    return "Mejorable (añade longitud o símbolos)", "#c2410c"


class MailCryptApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("MailCrypt v2 — Cifrado Seguro para Correo y Documentos")
        self.geometry("920x710")
        self.minsize(800, 620)
        self.configure(bg=PALETTE["bg_app"])

        self._clipboard_timer_id = None
        self.auto_clear_var = tk.BooleanVar(value=True)

        self._setup_styles()
        self._build_ui()
        self._bind_shortcuts()

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        # Intentar usar 'clam' para permitir colores limpios y consistentes en Linux/Windows
        if "clam" in style.theme_names():
            style.theme_use("clam")

        font_ui = ("DejaVu Sans", 10)
        font_bold = ("DejaVu Sans", 10, "bold")
        font_title = ("DejaVu Sans", 15, "bold")
        font_small = ("DejaVu Sans", 9)

        style.configure(".", background=PALETTE["bg_app"], foreground=PALETTE["text_main"], font=font_ui)
        style.configure("App.TFrame", background=PALETTE["bg_app"])
        style.configure("Card.TFrame", background=PALETTE["bg_card"])

        style.configure("Title.TLabel", background=PALETTE["bg_app"], foreground="#0f172a", font=font_title)
        style.configure("Subtitle.TLabel", background=PALETTE["bg_app"], foreground=PALETTE["text_muted"], font=font_small)
        style.configure("Section.TLabel", background=PALETTE["bg_card"], foreground="#0f172a", font=font_bold)
        style.configure("CardText.TLabel", background=PALETTE["bg_card"], foreground=PALETTE["text_main"], font=font_ui)
        style.configure("MutedCard.TLabel", background=PALETTE["bg_card"], foreground=PALETTE["text_muted"], font=font_small)

        style.configure(
            "Card.TLabelframe",
            background=PALETTE["bg_card"],
            bordercolor=PALETTE["border"],
            lightcolor=PALETTE["border"],
            darkcolor=PALETTE["border"],
            relief="solid",
            borderwidth=1,
            padding=12,
        )
        style.configure(
            "Card.TLabelframe.Label",
            background=PALETTE["bg_card"],
            foreground="#1e3a8a",
            font=font_bold,
        )

        # Pestañas suaves
        style.configure(
            "TNotebook",
            background=PALETTE["bg_app"],
            borderwidth=0,
            tabmargins=[4, 6, 4, 0],
        )
        style.configure(
            "TNotebook.Tab",
            background=PALETTE["bg_subtle"],
            foreground=PALETTE["text_muted"],
            padding=[16, 9],
            borderwidth=0,
            font=font_bold,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", PALETTE["bg_card"]), ("active", "#e6ecf3")],
            foreground=[("selected", "#0f172a"), ("active", PALETTE["text_main"])],
        )

        # Botones principales y secundarios suavizados
        style.configure(
            "Primary.TButton",
            background=PALETTE["accent"],
            foreground="#ffffff",
            borderwidth=0,
            focusthickness=0,
            padding=[14, 7],
            font=font_bold,
        )
        style.map(
            "Primary.TButton",
            background=[("active", PALETTE["accent_hover"]), ("pressed", "#1e40af")],
        )

        style.configure(
            "Soft.TButton",
            background=PALETTE["btn_sec_bg"],
            foreground=PALETTE["text_main"],
            borderwidth=0,
            focusthickness=0,
            padding=[11, 6],
            font=font_small,
        )
        style.map(
            "Soft.TButton",
            background=[("active", PALETTE["btn_sec_hover"]), ("pressed", "#cbd5e1")],
        )

        # Entradas suaves
        style.configure(
            "Soft.TEntry",
            fieldbackground=PALETTE["bg_input"],
            foreground=PALETTE["text_main"],
            bordercolor=PALETTE["border"],
            lightcolor=PALETTE["border"],
            darkcolor=PALETTE["border"],
            padding=[8, 5],
            relief="flat",
        )
        style.map(
            "Soft.TEntry",
            bordercolor=[("focus", PALETTE["border_focus"])],
            fieldbackground=[("focus", "#ffffff")],
        )

        style.configure(
            "Soft.TCheckbutton",
            background=PALETTE["bg_card"],
            foreground=PALETTE["text_main"],
            font=font_small,
        )
        style.map("Soft.TCheckbutton", background=[("active", PALETTE["bg_card"])])

        style.configure(
            "Header.TCheckbutton",
            background=PALETTE["bg_app"],
            foreground=PALETTE["text_muted"],
            font=font_small,
        )
        style.map("Header.TCheckbutton", background=[("active", PALETTE["bg_app"])])

        style.configure(
            "Status.TLabel",
            background=PALETTE["status_bg"],
            foreground="#334155",
            font=font_small,
            padding=[12, 6],
        )

    def _create_text_box(self, parent: tk.Widget, height: int = 8, wrap: str = "word") -> tk.Frame:
        """Crea un área de texto con borde fino y acolchado suave."""
        outer = tk.Frame(
            parent,
            bg=PALETTE["border"],
            bd=0,
            highlightthickness=1,
            highlightbackground=PALETTE["border"],
            highlightcolor=PALETTE["border_focus"],
        )
        txt = tk.Text(
            outer,
            height=height,
            wrap=wrap,
            bg=PALETTE["bg_input"],
            fg=PALETTE["text_main"],
            insertbackground=PALETTE["accent"],
            selectbackground="#bfdbfe",
            selectforeground="#0f172a",
            relief="flat",
            bd=0,
            padx=10,
            pady=8,
            font=("DejaVu Sans Mono" if wrap == "none" else "DejaVu Sans", 10),
            undo=True,
        )
        scroll = ttk.Scrollbar(outer, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=scroll.set)

        scroll.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        outer.text_widget = txt  # type: ignore[attr-defined]
        return outer

    def _build_ui(self) -> None:
        # Cabecera superior suavizada
        header = ttk.Frame(self, style="App.TFrame", padding=(18, 14, 18, 6))
        header.pack(fill="x")

        title_box = ttk.Frame(header, style="App.TFrame")
        title_box.pack(side="left")

        ttk.Label(title_box, text="MailCrypt v2", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            title_box,
            text="AES-256-GCM · PBKDF2-HMAC-SHA256 · Procesamiento 100 % local",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        ttk.Checkbutton(
            header,
            text="Limpiar portapapeles tras 45 s",
            variable=self.auto_clear_var,
            style="Header.TCheckbutton",
        ).pack(side="right", anchor="center")

        # Cuaderno de pestañas
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(4, 10))

        self.tab_encrypt = ttk.Frame(self.notebook, style="Card.TFrame", padding=16)
        self.tab_decrypt = ttk.Frame(self.notebook, style="Card.TFrame", padding=16)
        self.tab_files = ttk.Frame(self.notebook, style="Card.TFrame", padding=16)

        self.notebook.add(self.tab_encrypt, text="  1. Preparar correo (Cifrar)  ")
        self.notebook.add(self.tab_decrypt, text="  2. Leer correo (Descifrar)  ")
        self.notebook.add(self.tab_files, text="  3. Documentos (PDF / DOCX / XLSX)  ")

        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_files_tab()

        # Barra de estado inferior limpia
        self.status_var = tk.StringVar(value="Listo. Todas las operaciones se realizan localmente.")
        ttk.Label(
            self,
            textvariable=self.status_var,
            style="Status.TLabel",
            anchor="w",
        ).pack(fill="x", side="bottom")

    # ---------------- PESTAÑA 1: CIFRAR CORREO ----------------
    def _build_encrypt_tab(self) -> None:
        top_bar = ttk.Frame(self.tab_encrypt, style="Card.TFrame")
        top_bar.pack(fill="x", pady=(0, 6))
        ttk.Label(top_bar, text="Mensaje confidencial a proteger", style="Section.TLabel").pack(side="left")
        ttk.Button(top_bar, text="Limpiar", style="Soft.TButton", command=lambda: self.txt_plain.delete("1.0", "end")).pack(side="right")
        ttk.Button(top_bar, text="Cargar archivo .txt...", style="Soft.TButton", command=self._load_plain_file).pack(side="right", padx=(0, 6))

        plain_wrap = self._create_text_box(self.tab_encrypt, height=8, wrap="word")
        plain_wrap.pack(fill="both", expand=True)
        self.txt_plain = plain_wrap.text_widget  # type: ignore[attr-defined]

        # Panel de contraseña
        pwd_frame = ttk.LabelFrame(self.tab_encrypt, text="Contraseña de cifrado", style="Card.TLabelframe")
        pwd_frame.pack(fill="x", pady=12)

        self.enc_pwd_var = tk.StringVar()
        self.enc_pwd2_var = tk.StringVar()
        self.enc_show_var = tk.BooleanVar(value=False)
        self.enc_strength_var = tk.StringVar(value="Fortaleza: Sin contraseña")

        self.enc_pwd_var.trace_add("write", self._update_strength_label)

        ttk.Label(pwd_frame, text="Contraseña:", style="CardText.TLabel").grid(row=0, column=0, sticky="w")
        self.entry_enc_pwd = ttk.Entry(pwd_frame, textvariable=self.enc_pwd_var, show="•", style="Soft.TEntry", width=28)
        self.entry_enc_pwd.grid(row=0, column=1, padx=8, sticky="we")

        ttk.Label(pwd_frame, text="Confirmar:", style="CardText.TLabel").grid(row=0, column=2, sticky="w", padx=(6, 0))
        self.entry_enc_pwd2 = ttk.Entry(pwd_frame, textvariable=self.enc_pwd2_var, show="•", style="Soft.TEntry", width=28)
        self.entry_enc_pwd2.grid(row=0, column=3, padx=8, sticky="we")

        ttk.Checkbutton(
            pwd_frame,
            text="Mostrar",
            variable=self.enc_show_var,
            style="Soft.TCheckbutton",
            command=self._toggle_enc_pwd,
        ).grid(row=0, column=4, padx=6)

        ttk.Button(
            pwd_frame,
            text="Generar frase segura",
            style="Soft.TButton",
            command=self._fill_generated_password,
        ).grid(row=0, column=5, padx=(4, 0))

        self.lbl_strength = ttk.Label(pwd_frame, textvariable=self.enc_strength_var, foreground=PALETTE["text_muted"], background=PALETTE["bg_card"], font=("DejaVu Sans", 9))
        self.lbl_strength.grid(row=1, column=1, columnspan=4, sticky="w", padx=8, pady=(6, 0))

        pwd_frame.columnconfigure(1, weight=1)
        pwd_frame.columnconfigure(3, weight=1)

        # Botones de acción
        act_bar = ttk.Frame(self.tab_encrypt, style="Card.TFrame")
        act_bar.pack(fill="x", pady=(0, 6))

        ttk.Button(act_bar, text="Cifrar para correo (Ctrl+Enter)", style="Primary.TButton", command=self.action_encrypt_text).pack(side="left")
        ttk.Button(act_bar, text="Guardar .enc...", style="Soft.TButton", command=self._save_cipher_file).pack(side="right")
        ttk.Button(act_bar, text="Copiar con plantilla", style="Soft.TButton", command=self._copy_email_template).pack(side="right", padx=(0, 6))
        ttk.Button(act_bar, text="Copiar bloque", style="Soft.TButton", command=lambda: self._copy_widget(self.txt_cipher, "Bloque cifrado")).pack(side="right", padx=(0, 6))

        cipher_wrap = self._create_text_box(self.tab_encrypt, height=8, wrap="none")
        cipher_wrap.pack(fill="both", expand=True)
        self.txt_cipher = cipher_wrap.text_widget  # type: ignore[attr-defined]

    # ---------------- PESTAÑA 2: DESCIFRAR CORREO ----------------
    def _build_decrypt_tab(self) -> None:
        top_bar = ttk.Frame(self.tab_decrypt, style="Card.TFrame")
        top_bar.pack(fill="x", pady=(0, 6))
        ttk.Label(top_bar, text="Pega el correo o el bloque MAILCRYPT recibido", style="Section.TLabel").pack(side="left")
        ttk.Button(top_bar, text="Limpiar", style="Soft.TButton", command=lambda: self.txt_dec_in.delete("1.0", "end")).pack(side="right")
        ttk.Button(top_bar, text="Pegar", style="Soft.TButton", command=self._paste_cipher_input).pack(side="right", padx=(0, 6))
        ttk.Button(top_bar, text="Abrir archivo .enc...", style="Soft.TButton", command=self._load_cipher_file).pack(side="right", padx=(0, 6))

        dec_in_wrap = self._create_text_box(self.tab_decrypt, height=8, wrap="none")
        dec_in_wrap.pack(fill="both", expand=True)
        self.txt_dec_in = dec_in_wrap.text_widget  # type: ignore[attr-defined]

        pwd_frame = ttk.LabelFrame(self.tab_decrypt, text="Contraseña del remitente (canal alternativo)", style="Card.TLabelframe")
        pwd_frame.pack(fill="x", pady=12)

        self.dec_pwd_var = tk.StringVar()
        self.dec_show_var = tk.BooleanVar(value=False)

        ttk.Label(pwd_frame, text="Contraseña:", style="CardText.TLabel").pack(side="left")
        self.entry_dec_pwd = ttk.Entry(pwd_frame, textvariable=self.dec_pwd_var, show="•", style="Soft.TEntry", width=40)
        self.entry_dec_pwd.pack(side="left", padx=10, fill="x", expand=True)

        ttk.Checkbutton(
            pwd_frame,
            text="Mostrar",
            variable=self.dec_show_var,
            style="Soft.TCheckbutton",
            command=self._toggle_dec_pwd,
        ).pack(side="left", padx=(0, 8))

        ttk.Button(pwd_frame, text="Descifrar mensaje (Ctrl+Enter)", style="Primary.TButton", command=self.action_decrypt_text).pack(side="right")

        out_bar = ttk.Frame(self.tab_decrypt, style="Card.TFrame")
        out_bar.pack(fill="x", pady=(0, 6))
        ttk.Label(out_bar, text="Contenido descifrado", style="Section.TLabel").pack(side="left")
        ttk.Button(out_bar, text="Guardar texto...", style="Soft.TButton", command=self._save_plain_file).pack(side="right")
        ttk.Button(out_bar, text="Copiar texto", style="Soft.TButton", command=lambda: self._copy_widget(self.txt_dec_out, "Texto descifrado")).pack(side="right", padx=(0, 6))

        dec_out_wrap = self._create_text_box(self.tab_decrypt, height=8, wrap="word")
        dec_out_wrap.pack(fill="both", expand=True)
        self.txt_dec_out = dec_out_wrap.text_widget  # type: ignore[attr-defined]

    # ---------------- PESTAÑA 3: DOCUMENTOS BINARIOS ----------------
    def _build_files_tab(self) -> None:
        ttk.Label(
            self.tab_files,
            text=(
                "Cifra documentos completos (PDF, DOCX, XLSX, ZIP, imágenes...) en un contenedor autenticado .mcrypt\n"
                "para adjuntarlos al correo electrónico, o descifra un archivo .mcrypt restaurando su nombre original."
            ),
            style="MutedCard.TLabel",
        ).pack(anchor="w", pady=(0, 14))

        # Bloque 1: Cifrar archivo
        box_enc = ttk.LabelFrame(self.tab_files, text="Cifrar documento para adjuntar por correo", style="Card.TLabelframe")
        box_enc.pack(fill="x", pady=(0, 14))

        self.file_enc_src_var = tk.StringVar()
        self.file_enc_pwd_var = tk.StringVar()
        self.file_enc_pwd2_var = tk.StringVar()
        self.file_compress_var = tk.BooleanVar(value=True)

        ttk.Label(box_enc, text="Archivo origen:", style="CardText.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(box_enc, textvariable=self.file_enc_src_var, style="Soft.TEntry").grid(row=0, column=1, columnspan=3, sticky="we", padx=8)
        ttk.Button(box_enc, text="Seleccionar archivo...", style="Soft.TButton", command=self._pick_file_to_encrypt).grid(row=0, column=4)

        ttk.Label(box_enc, text="Contraseña:", style="CardText.TLabel").grid(row=1, column=0, sticky="w", pady=(10, 0))
        ttk.Entry(box_enc, textvariable=self.file_enc_pwd_var, show="•", style="Soft.TEntry").grid(row=1, column=1, sticky="we", padx=8, pady=(10, 0))

        ttk.Label(box_enc, text="Confirmar:", style="CardText.TLabel").grid(row=1, column=2, sticky="w", padx=(8, 0), pady=(10, 0))
        ttk.Entry(box_enc, textvariable=self.file_enc_pwd2_var, show="•", style="Soft.TEntry").grid(row=1, column=3, sticky="we", padx=8, pady=(10, 0))

        ttk.Button(
            box_enc,
            text="Generar frase",
            style="Soft.TButton",
            command=self._fill_file_generated_password,
        ).grid(row=1, column=4, pady=(10, 0))

        ttk.Checkbutton(
            box_enc,
            text="Comprimir antes de cifrar (recomendado para PDF/DOCX/XLSX)",
            variable=self.file_compress_var,
            style="Soft.TCheckbutton",
        ).grid(row=2, column=1, columnspan=3, sticky="w", padx=8, pady=(10, 0))

        ttk.Button(
            box_enc,
            text="Cifrar documento (.mcrypt)",
            style="Primary.TButton",
            command=self.action_encrypt_binary_file,
        ).grid(row=3, column=1, columnspan=2, sticky="w", padx=8, pady=(14, 2))

        box_enc.columnconfigure(1, weight=1)
        box_enc.columnconfigure(3, weight=1)

        # Bloque 2: Descifrar archivo
        box_dec = ttk.LabelFrame(self.tab_files, text="Descifrar documento recibido (.mcrypt)", style="Card.TLabelframe")
        box_dec.pack(fill="x")

        self.file_dec_src_var = tk.StringVar()
        self.file_dec_pwd_var = tk.StringVar()

        ttk.Label(box_dec, text="Archivo .mcrypt:", style="CardText.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(box_dec, textvariable=self.file_dec_src_var, style="Soft.TEntry").grid(row=0, column=1, sticky="we", padx=8)
        ttk.Button(box_dec, text="Seleccionar .mcrypt...", style="Soft.TButton", command=self._pick_file_to_decrypt).grid(row=0, column=2)

        ttk.Label(box_dec, text="Contraseña:", style="CardText.TLabel").grid(row=1, column=0, sticky="w", pady=(10, 0))
        ttk.Entry(box_dec, textvariable=self.file_dec_pwd_var, show="•", style="Soft.TEntry").grid(row=1, column=1, sticky="we", padx=8, pady=(10, 0))

        ttk.Button(
            box_dec,
            text="Descifrar y guardar documento",
            style="Primary.TButton",
            command=self.action_decrypt_binary_file,
        ).grid(row=2, column=1, sticky="w", padx=8, pady=(14, 2))

        box_dec.columnconfigure(1, weight=1)

    # ---------------- UTILIDADES Y EVENTOS ----------------
    def _bind_shortcuts(self) -> None:
        self.bind("<Control-Return>", self._shortcut_execute)
        self.bind("<Control-o>", lambda e: self._shortcut_open())
        self.bind("<Control-s>", lambda e: self._shortcut_save())

    def _shortcut_execute(self, _event=None) -> None:
        idx = self.notebook.index(self.notebook.select())
        if idx == 0:
            self.action_encrypt_text()
        elif idx == 1:
            self.action_decrypt_text()
        else:
            self.action_encrypt_binary_file()

    def _shortcut_open(self) -> None:
        idx = self.notebook.index(self.notebook.select())
        if idx == 0:
            self._load_plain_file()
        elif idx == 1:
            self._load_cipher_file()
        else:
            self._pick_file_to_encrypt()

    def _shortcut_save(self) -> None:
        idx = self.notebook.index(self.notebook.select())
        if idx == 0:
            self._save_cipher_file()
        elif idx == 1:
            self._save_plain_file()

    def _toggle_enc_pwd(self) -> None:
        char = "" if self.enc_show_var.get() else "•"
        self.entry_enc_pwd.config(show=char)
        self.entry_enc_pwd2.config(show=char)

    def _toggle_dec_pwd(self) -> None:
        char = "" if self.dec_show_var.get() else "•"
        self.entry_dec_pwd.config(show=char)

    def _update_strength_label(self, *_args) -> None:
        texto, color = evaluar_fortaleza(self.enc_pwd_var.get())
        self.enc_strength_var.set(f"Fortaleza: {texto}")
        self.lbl_strength.config(foreground=color)

    def _fill_generated_password(self) -> None:
        frase = generar_frase_segura()
        self.enc_pwd_var.set(frase)
        self.enc_pwd2_var.set(frase)
        self.enc_show_var.set(True)
        self._toggle_enc_pwd()
        self._set_clipboard(frase, "Frase de paso generada (envíala por un canal separado del correo)")

    def _fill_file_generated_password(self) -> None:
        frase = generar_frase_segura()
        self.file_enc_pwd_var.set(frase)
        self.file_enc_pwd2_var.set(frase)
        self._set_clipboard(frase, "Frase de paso generada y copiada al portapapeles")
        messagebox.showinfo(
            "Frase de paso generada",
            f"Contraseña generada y copiada al portapapeles:\n\n{frase}\n\n"
            "Compártela con el destinatario por un canal distinto al correo electrónico.",
        )

    def _set_clipboard(self, text: str, label: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update()
        if self._clipboard_timer_id is not None:
            self.after_cancel(self._clipboard_timer_id)
            self._clipboard_timer_id = None

        if self.auto_clear_var.get():
            self._clipboard_timer_id = self.after(45_000, self._clear_clipboard_now)
            self.status_var.set(f"{label} copiado al portapapeles (se vaciará en 45 s).")
        else:
            self.status_var.set(f"{label} copiado al portapapeles.")

    def _clear_clipboard_now(self) -> None:
        try:
            self.clipboard_clear()
            self.status_var.set("Portapapeles vaciado automáticamente por seguridad.")
        except tk.TclError:
            pass
        self._clipboard_timer_id = None

    def _copy_widget(self, widget: tk.Text, label: str) -> None:
        content = widget.get("1.0", "end-1c")
        if not content.strip():
            messagebox.showwarning("Aviso", f"No hay contenido en '{label}' para copiar.")
            return
        self._set_clipboard(content, label)

    def _copy_email_template(self) -> None:
        block = self.txt_cipher.get("1.0", "end-1c").strip()
        if not block:
            messagebox.showwarning("Aviso", "Primero cifra un mensaje para generar el bloque.")
            return
        template = (
            "Hola,\n\n"
            "Te envío información confidencial protegida con MailCrypt. "
            "Para leerla, copia el bloque completo de abajo en MailCrypt (pestaña 'Leer correo') "
            "e introduce la contraseña que te facilito por canal separado:\n\n"
            f"{block}\n"
        )
        self._set_clipboard(template, "Correo completo con instrucciones")

    # ---------------- ACCIONES TEXTO ----------------
    def action_encrypt_text(self) -> None:
        plaintext = self.txt_plain.get("1.0", "end-1c")
        pwd = self.enc_pwd_var.get()
        pwd2 = self.enc_pwd2_var.get()

        if not plaintext.strip():
            messagebox.showwarning("Texto vacío", "Escribe o carga un mensaje antes de cifrar.")
            return
        if pwd != pwd2:
            messagebox.showerror("Error", "Las contraseñas no coinciden.")
            return

        try:
            armored = encrypt_message(plaintext, pwd)
        except CryptoMailError as exc:
            messagebox.showerror("Error de cifrado", str(exc))
            return

        self.txt_cipher.delete("1.0", "end")
        self.txt_cipher.insert("1.0", armored)
        self.status_var.set("Mensaje cifrado con AES-256-GCM. Listo para copiar o guardar.")

    def action_decrypt_text(self) -> None:
        armored = self.txt_dec_in.get("1.0", "end-1c")
        pwd = self.dec_pwd_var.get()

        try:
            plaintext = decrypt_message(armored, pwd)
        except CryptoMailError as exc:
            messagebox.showerror("Error al descifrar", str(exc))
            return

        self.txt_dec_out.delete("1.0", "end")
        self.txt_dec_out.insert("1.0", plaintext)
        self.status_var.set("Mensaje descifrado y verificado correctamente.")

    def _load_plain_file(self) -> None:
        path = filedialog.askopenfilename(title="Seleccionar archivo de texto")
        if not path:
            return
        try:
            data = Path(path).read_text(encoding="utf-8")
            self.txt_plain.delete("1.0", "end")
            self.txt_plain.insert("1.0", data)
            self.status_var.set(f"Archivo cargado: {path}")
        except Exception as exc:
            messagebox.showerror("Error", f"No se pudo leer como texto UTF-8 (usa la pestaña 3 para PDF/DOCX/XLSX):\n{exc}")

    def _save_cipher_file(self) -> None:
        content = self.txt_cipher.get("1.0", "end-1c").strip()
        if not content:
            messagebox.showwarning("Aviso", "No hay ningún bloque cifrado para guardar.")
            return
        path = filedialog.asksaveasfilename(
            title="Guardar mensaje cifrado",
            defaultextension=".enc",
            filetypes=[("Mensaje cifrado MailCrypt", "*.enc"), ("Todos los archivos", "*.*")],
        )
        if path:
            Path(path).write_text(content + "\n", encoding="utf-8")
            self.status_var.set(f"Bloque cifrado guardado en: {path}")

    def _load_cipher_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Abrir bloque cifrado",
            filetypes=[("Mensaje cifrado", "*.enc *.txt"), ("Todos los archivos", "*.*")],
        )
        if path:
            data = Path(path).read_text(encoding="utf-8", errors="replace")
            self.txt_dec_in.delete("1.0", "end")
            self.txt_dec_in.insert("1.0", data)
            self.status_var.set(f"Archivo cargado: {path}")

    def _paste_cipher_input(self) -> None:
        try:
            data = self.clipboard_get()
            self.txt_dec_in.delete("1.0", "end")
            self.txt_dec_in.insert("1.0", data)
        except tk.TclError:
            pass

    def _save_plain_file(self) -> None:
        content = self.txt_dec_out.get("1.0", "end-1c")
        if not content:
            messagebox.showwarning("Aviso", "No hay texto descifrado para guardar.")
            return
        path = filedialog.asksaveasfilename(
            title="Guardar texto descifrado",
            defaultextension=".txt",
            filetypes=[("Archivo de texto", "*.txt"), ("Todos los archivos", "*.*")],
        )
        if path:
            Path(path).write_text(content, encoding="utf-8")
            self.status_var.set(f"Texto guardado en: {path}")

    # ---------------- ACCIONES ARCHIVOS BINARIOS ----------------
    def _pick_file_to_encrypt(self) -> None:
        path = filedialog.askopenfilename(
            title="Seleccionar documento a cifrar",
            filetypes=[
                ("Documentos habituales", "*.pdf *.doc *.docx *.xls *.xlsx *.odt *.ods *.zip"),
                ("Todos los archivos", "*.*"),
            ],
        )
        if path:
            self.file_enc_src_var.set(path)

    def _pick_file_to_decrypt(self) -> None:
        path = filedialog.askopenfilename(
            title="Seleccionar contenedor .mcrypt",
            filetypes=[("Contenedor MailCrypt", "*.mcrypt"), ("Todos los archivos", "*.*")],
        )
        if path:
            self.file_dec_src_var.set(path)

    def action_encrypt_binary_file(self) -> None:
        src = self.file_enc_src_var.get().strip()
        pwd = self.file_enc_pwd_var.get()
        pwd2 = self.file_enc_pwd2_var.get()

        if not src:
            messagebox.showwarning("Falta archivo", "Selecciona primero el documento que deseas cifrar.")
            return
        if pwd != pwd2:
            messagebox.showerror("Error", "Las contraseñas no coinciden.")
            return

        src_path = Path(src)
        dst = filedialog.asksaveasfilename(
            title="Guardar documento cifrado",
            initialdir=str(src_path.parent),
            initialfile=src_path.name + ".mcrypt",
            defaultextension=".mcrypt",
            filetypes=[("Contenedor cifrado MailCrypt", "*.mcrypt")],
        )
        if not dst:
            return

        try:
            saved = encrypt_file(
                input_path=src_path,
                output_path=dst,
                password=pwd,
                compress=self.file_compress_var.get(),
            )
        except (CryptoMailError, OSError) as exc:
            messagebox.showerror("Error al cifrar documento", str(exc))
            return

        self.status_var.set(f"Documento cifrado guardado en: {saved}")
        messagebox.showinfo(
            "Documento cifrado",
            f"El documento se ha cifrado correctamente en:\n{saved}\n\n"
            "Ya puedes adjuntarlo al correo electrónico y enviar la contraseña por otro canal.",
        )

    def action_decrypt_binary_file(self) -> None:
        src = self.file_dec_src_var.get().strip()
        pwd = self.file_dec_pwd_var.get()

        if not src:
            messagebox.showwarning("Falta archivo", "Selecciona primero un archivo .mcrypt.")
            return

        out_dir = filedialog.askdirectory(
            title="Selecciona la carpeta donde restaurar el documento original",
            initialdir=str(Path(src).parent),
        )
        if not out_dir:
            return

        try:
            restored = decrypt_file(
                input_path=src,
                output_dir_or_file=out_dir,
                password=pwd,
            )
        except (CryptoMailError, OSError) as exc:
            messagebox.showerror("Error al descifrar documento", str(exc))
            return

        self.status_var.set(f"Documento restaurado en: {restored}")
        messagebox.showinfo(
            "Documento descifrado",
            f"Documento verificado y restaurado con su nombre original:\n\n{restored}",
        )


def main() -> None:
    app = MailCryptApp()
    app.mainloop()


if __name__ == "__main__":
    main()
