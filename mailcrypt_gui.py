#!/usr/bin/env python3
"""Interfaz gráfica en Tkinter para cifrar y descifrar mensajes de correo (AES-256-GCM)."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from crypto_mail_core import CryptoMailError, cifrar_para_correo, descifrar_de_correo


class MailCryptGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("MailCrypt — Compartir información sensible por correo")
        self.root.geometry("880x680")
        self.root.minsize(700, 540)

        self._construir_ui()
        self._enlazar_atajos()

    def _construir_ui(self) -> None:
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill=tk.BOTH, expand=True)

        self.notebook = ttk.Notebook(main)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self.tab_cifrar = ttk.Frame(self.notebook, padding=10)
        self.tab_descifrar = ttk.Frame(self.notebook, padding=10)

        self.notebook.add(self.tab_cifrar, text="Preparar para correo (Cifrar)")
        self.notebook.add(self.tab_descifrar, text="Leer de correo (Descifrar)")

        self._construir_pestana_cifrar(self.tab_cifrar)
        self._construir_pestana_descifrar(self.tab_descifrar)

        self.lbl_status = ttk.Label(
            main,
            text="Listo. Recuerda enviar la contraseña por un canal distinto al del correo.",
            relief=tk.SUNKEN,
            anchor=tk.W,
            padding=(6, 4),
        )
        self.lbl_status.pack(fill=tk.X, pady=(8, 0))

    def _construir_pestana_cifrar(self, parent: ttk.Frame) -> None:
        ttk.Label(parent, text="Mensaje o texto sensible:").pack(anchor=tk.W)
        self.txt_claro = tk.Text(parent, height=7, wrap=tk.WORD, undo=True)
        self.txt_claro.pack(fill=tk.BOTH, expand=True, pady=(4, 6))

        barra_entrada = ttk.Frame(parent)
        barra_entrada.pack(fill=tk.X, pady=(0, 8))
        ttk.Button(
            barra_entrada,
            text="Abrir archivo...",
            command=lambda: self._abrir_archivo_en(self.txt_claro),
        ).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(
            barra_entrada,
            text="Pegar",
            command=lambda: self._pegar_en(self.txt_claro),
        ).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(
            barra_entrada,
            text="Limpiar",
            command=lambda: self.txt_claro.delete("1.0", tk.END),
        ).pack(side=tk.LEFT)

        # --- Bloque de contraseña ---
        frame_pw = ttk.LabelFrame(parent, text="Contraseña del mensaje", padding=8)
        frame_pw.pack(fill=tk.X, pady=(0, 8))

        self.var_pw_enc = tk.StringVar()
        self.var_pw_enc_conf = tk.StringVar()
        self.var_mostrar_enc = tk.BooleanVar(value=False)

        fila_pw = ttk.Frame(frame_pw)
        fila_pw.pack(fill=tk.X)

        ttk.Label(fila_pw, text="Contraseña:").pack(side=tk.LEFT, padx=(0, 4))
        self.ent_pw_enc = ttk.Entry(fila_pw, textvariable=self.var_pw_enc, show="*", width=24)
        self.ent_pw_enc.pack(side=tk.LEFT, padx=(0, 10))

        ttk.Label(fila_pw, text="Confirmar:").pack(side=tk.LEFT, padx=(0, 4))
        self.ent_pw_enc_conf = ttk.Entry(
            fila_pw, textvariable=self.var_pw_enc_conf, show="*", width=24
        )
        self.ent_pw_enc_conf.pack(side=tk.LEFT, padx=(0, 10))

        ttk.Checkbutton(
            fila_pw,
            text="Mostrar",
            variable=self.var_mostrar_enc,
            command=self._alternar_pw_cifrar,
        ).pack(side=tk.LEFT, padx=(0, 10))

        ttk.Button(
            fila_pw,
            text="Cifrar para correo (Ctrl+Enter)",
            command=self.accion_cifrar,
        ).pack(side=tk.RIGHT)

        # --- Salida lista para correo ---
        ttk.Label(parent, text="Bloque listo para pegar en el correo o adjuntar:").pack(anchor=tk.W)
        self.txt_cifrado_out = tk.Text(parent, height=9, wrap=tk.CHAR, undo=True)
        self.txt_cifrado_out.pack(fill=tk.BOTH, expand=True, pady=(4, 6))

        barra_salida = ttk.Frame(parent)
        barra_salida.pack(fill=tk.X)
        ttk.Button(
            barra_salida,
            text="Copiar bloque",
            command=lambda: self._copiar_widget(self.txt_cifrado_out),
        ).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(
            barra_salida,
            text="Guardar como archivo...",
            command=lambda: self._guardar_archivo_desde(
                self.txt_cifrado_out,
                defecto="mensaje_cifrado.enc",
                filetypes=[
                    ("Archivos cifrados", "*.enc"),
                    ("Archivos de texto", "*.txt"),
                    ("Todos los archivos", "*.*"),
                ],
            ),
        ).pack(side=tk.LEFT)

    def _construir_pestana_descifrar(self, parent: ttk.Frame) -> None:
        ttk.Label(parent, text="Bloque cifrado recibido o archivo adjunto:").pack(anchor=tk.W)
        self.txt_cifrado_in = tk.Text(parent, height=9, wrap=tk.CHAR, undo=True)
        self.txt_cifrado_in.pack(fill=tk.BOTH, expand=True, pady=(4, 6))

        barra_entrada = ttk.Frame(parent)
        barra_entrada.pack(fill=tk.X, pady=(0, 8))
        ttk.Button(
            barra_entrada,
            text="Abrir archivo...",
            command=lambda: self._abrir_archivo_en(self.txt_cifrado_in),
        ).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(
            barra_entrada,
            text="Pegar",
            command=lambda: self._pegar_en(self.txt_cifrado_in),
        ).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(
            barra_entrada,
            text="Limpiar",
            command=lambda: self.txt_cifrado_in.delete("1.0", tk.END),
        ).pack(side=tk.LEFT)

        # --- Contraseña para descifrar ---
        frame_pw = ttk.LabelFrame(parent, text="Contraseña del mensaje", padding=8)
        frame_pw.pack(fill=tk.X, pady=(0, 8))

        self.var_pw_dec = tk.StringVar()
        self.var_mostrar_dec = tk.BooleanVar(value=False)

        fila_pw = ttk.Frame(frame_pw)
        fila_pw.pack(fill=tk.X)

        ttk.Label(fila_pw, text="Contraseña:").pack(side=tk.LEFT, padx=(0, 4))
        self.ent_pw_dec = ttk.Entry(fila_pw, textvariable=self.var_pw_dec, show="*", width=30)
        self.ent_pw_dec.pack(side=tk.LEFT, padx=(0, 10))

        ttk.Checkbutton(
            fila_pw,
            text="Mostrar",
            variable=self.var_mostrar_dec,
            command=self._alternar_pw_descifrar,
        ).pack(side=tk.LEFT)

        ttk.Button(
            fila_pw,
            text="Descifrar mensaje (Ctrl+Enter)",
            command=self.accion_descifrar,
        ).pack(side=tk.RIGHT)

        # --- Texto descifrado ---
        ttk.Label(parent, text="Texto descifrado:").pack(anchor=tk.W)
        self.txt_claro_out = tk.Text(parent, height=7, wrap=tk.WORD, undo=True)
        self.txt_claro_out.pack(fill=tk.BOTH, expand=True, pady=(4, 6))

        barra_salida = ttk.Frame(parent)
        barra_salida.pack(fill=tk.X)
        ttk.Button(
            barra_salida,
            text="Copiar texto",
            command=lambda: self._copiar_widget(self.txt_claro_out),
        ).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(
            barra_salida,
            text="Guardar texto...",
            command=lambda: self._guardar_archivo_desde(
                self.txt_claro_out,
                defecto="mensaje_descifrado.txt",
                filetypes=[
                    ("Archivos de texto", "*.txt"),
                    ("Todos los archivos", "*.*"),
                ],
            ),
        ).pack(side=tk.LEFT)

    def _enlazar_atajos(self) -> None:
        for seq, handler in (
            ("<Control-o>", lambda _e: self._atajo_abrir()),
            ("<Control-O>", lambda _e: self._atajo_abrir()),
            ("<Control-s>", lambda _e: self._atajo_guardar()),
            ("<Control-S>", lambda _e: self._atajo_guardar()),
            ("<Control-Return>", lambda _e: self._atajo_ejecutar()),
            ("<Control-KP_Enter>", lambda _e: self._atajo_ejecutar()),
        ):
            self.root.bind_all(seq, handler)

    def _pestana_activa(self) -> str:
        return self.notebook.select()

    def _atajo_abrir(self) -> None:
        if self._pestana_activa() == str(self.tab_cifrar):
            self._abrir_archivo_en(self.txt_claro)
        else:
            self._abrir_archivo_en(self.txt_cifrado_in)

    def _atajo_guardar(self) -> None:
        if self._pestana_activa() == str(self.tab_cifrar):
            self._guardar_archivo_desde(
                self.txt_cifrado_out,
                defecto="mensaje_cifrado.enc",
                filetypes=[
                    ("Archivos cifrados", "*.enc"),
                    ("Archivos de texto", "*.txt"),
                    ("Todos los archivos", "*.*"),
                ],
            )
        else:
            self._guardar_archivo_desde(
                self.txt_claro_out,
                defecto="mensaje_descifrado.txt",
                filetypes=[
                    ("Archivos de texto", "*.txt"),
                    ("Todos los archivos", "*.*"),
                ],
            )

    def _atajo_ejecutar(self) -> None:
        if self._pestana_activa() == str(self.tab_cifrar):
            self.accion_cifrar()
        else:
            self.accion_descifrar()

    def _alternar_pw_cifrar(self) -> None:
        char = "" if self.var_mostrar_enc.get() else "*"
        self.ent_pw_enc.config(show=char)
        self.ent_pw_enc_conf.config(show=char)

    def _alternar_pw_descifrar(self) -> None:
        self.ent_pw_dec.config(show="" if self.var_mostrar_dec.get() else "*")

    def accion_cifrar(self) -> None:
        texto = self.txt_claro.get("1.0", "end-1c")
        pw = self.var_pw_enc.get()
        pw_conf = self.var_pw_enc_conf.get()

        if pw != pw_conf:
            messagebox.showwarning(
                "Contraseñas distintas",
                "La contraseña y su confirmación no coinciden.",
                parent=self.root,
            )
            self.ent_pw_enc_conf.focus_set()
            return

        try:
            bloque = cifrar_para_correo(texto, pw)
            self.txt_cifrado_out.delete("1.0", tk.END)
            self.txt_cifrado_out.insert("1.0", bloque)
            self.lbl_status.config(
                text="Mensaje cifrado con AES-256-GCM. Listo para copiar o guardar."
            )
        except CryptoMailError as exc:
            messagebox.showerror("Error al cifrar", str(exc), parent=self.root)

    def accion_descifrar(self) -> None:
        bloque = self.txt_cifrado_in.get("1.0", "end-1c")
        pw = self.var_pw_dec.get()

        try:
            claro = descifrar_de_correo(bloque, pw)
            self.txt_claro_out.delete("1.0", tk.END)
            self.txt_claro_out.insert("1.0", claro)
            self.lbl_status.config(
                text="Mensaje autenticado y descifrado correctamente."
            )
        except CryptoMailError as exc:
            messagebox.showerror("Error al descifrar", str(exc), parent=self.root)

    def _abrir_archivo_en(self, widget: tk.Text) -> None:
        ruta = filedialog.askopenfilename(
            title="Abrir archivo",
            filetypes=[
                ("Archivos cifrados y texto", "*.enc *.txt"),
                ("Todos los archivos", "*.*"),
            ],
            parent=self.root,
        )
        if not ruta:
            return
        try:
            contenido = Path(ruta).read_text(encoding="utf-8")
            widget.delete("1.0", tk.END)
            widget.insert("1.0", contenido)
            self.lbl_status.config(text=f"Archivo cargado: {Path(ruta).name}")
        except Exception as exc:
            messagebox.showerror("Error al abrir archivo", str(exc), parent=self.root)

    def _guardar_archivo_desde(
        self,
        widget: tk.Text,
        defecto: str,
        filetypes: list[tuple[str, str]],
    ) -> None:
        contenido = widget.get("1.0", "end-1c")
        if not contenido:
            messagebox.showwarning(
                "Sin contenido",
                "No hay contenido para guardar.",
                parent=self.root,
            )
            return

        ext = Path(defecto).suffix or ".txt"
        ruta = filedialog.asksaveasfilename(
            title="Guardar archivo",
            initialfile=defecto,
            defaultextension=ext,
            filetypes=filetypes,
            parent=self.root,
        )
        if not ruta:
            return
        try:
            Path(ruta).write_text(contenido, encoding="utf-8")
            self.lbl_status.config(text=f"Guardado en: {Path(ruta).name}")
        except Exception as exc:
            messagebox.showerror("Error al guardar archivo", str(exc), parent=self.root)

    def _pegar_en(self, widget: tk.Text) -> None:
        try:
            texto = self.root.clipboard_get()
        except tk.TclError:
            self.lbl_status.config(text="El portapapeles está vacío o no contiene texto.")
            return
        widget.delete("1.0", tk.END)
        widget.insert("1.0", texto)
        self.lbl_status.config(text="Contenido pegado desde el portapapeles.")

    def _copiar_widget(self, widget: tk.Text) -> None:
        contenido = widget.get("1.0", "end-1c")
        if not contenido:
            self.lbl_status.config(text="No hay contenido para copiar.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(contenido)
        self.lbl_status.config(text="Contenido copiado al portapapeles.")


def main() -> None:
    root = tk.Tk()
    MailCryptGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
