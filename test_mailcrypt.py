#!/usr/bin/env python3
"""Pruebas unitarias para crypto_mail_core.py."""

from __future__ import annotations

import base64
import json
import unittest

from crypto_mail_core import (
    CABECERA_FIN,
    CABECERA_INICIO,
    CryptoMailError,
    cifrar_para_correo,
    descifrar_de_correo,
)


class TestCryptoMailCore(unittest.TestCase):
    def test_ida_y_vuelta_por_defecto(self) -> None:
        mensaje = "Informe confidencial\nAcentos: áéíóú ü ñ Ñ €\nEmoji: 🔒"
        clave = "Frase-Larga-De-Prueba-2026!"

        bloque = cifrar_para_correo(mensaje, clave)
        recuperado = descifrar_de_correo(bloque, clave)

        self.assertEqual(recuperado, mensaje)

    def test_no_determinismo_salt_y_nonce_unicos(self) -> None:
        mensaje = "Mismo texto secreto"
        clave = "MismaPassword123!"

        bloque1 = cifrar_para_correo(mensaje, clave, iteraciones=50_000)
        bloque2 = cifrar_para_correo(mensaje, clave, iteraciones=50_000)

        self.assertNotEqual(bloque1, bloque2)
        self.assertEqual(descifrar_de_correo(bloque1, clave), mensaje)
        self.assertEqual(descifrar_de_correo(bloque2, clave), mensaje)

    def test_tolerancia_formato_correo_y_windows_crlf(self) -> None:
        mensaje = "Línea 1\r\nLínea 2 con saltos estilo Windows."
        clave = "ClaveCorreo#99"
        bloque = cifrar_para_correo(mensaje, clave, iteraciones=50_000)

        # Simula copiar todo el correo (saludo, saltos CRLF, espacios y firma)
        correo_simulado = (
            "Hola,\r\n\r\nTe adjunto el bloque cifrado:\r\n\r\n"
            + bloque.replace("\n", "   \r\n")
            + "\r\n\r\nUn saludo,\r\nRemitente"
        )

        self.assertEqual(descifrar_de_correo(correo_simulado, clave), mensaje)

    def test_password_incorrecta_rechazada(self) -> None:
        bloque = cifrar_para_correo("Secreto", "PasswordCorrecta!", iteraciones=50_000)
        with self.assertRaises(CryptoMailError):
            descifrar_de_correo(bloque, "PasswordEquivocada!")

    def test_manipulacion_un_bit_en_ciphertext_rechazada(self) -> None:
        bloque = cifrar_para_correo("Autorizado: 500 EUR", "ClaveSegura#1", iteraciones=50_000)
        cuerpo_b64 = "".join(bloque.splitlines()[1:-1])
        sobre = json.loads(base64.b64decode(cuerpo_b64).decode("utf-8"))

        # Invierte 1 bit del bloque cifrado manteniendo JSON y Base64 válidos
        datos = bytearray(base64.b64decode(sobre["data"]))
        datos[0] ^= 0x01
        sobre["data"] = base64.b64encode(bytes(datos)).decode("ascii")

        nuevo_b64 = base64.b64encode(json.dumps(sobre).encode("utf-8")).decode("ascii")
        bloque_manipulado = f"{CABECERA_INICIO}\n{nuevo_b64}\n{CABECERA_FIN}"

        with self.assertRaises(CryptoMailError):
            descifrar_de_correo(bloque_manipulado, "ClaveSegura#1")

    def test_entradas_vacias_o_invalidas(self) -> None:
        with self.assertRaises(CryptoMailError):
            cifrar_para_correo("", "ClaveValida123")
        with self.assertRaises(CryptoMailError):
            cifrar_para_correo("Texto", "")
        with self.assertRaises(CryptoMailError):
            descifrar_de_correo("Bloque totalmente inventado", "ClaveValida123")


if __name__ == "__main__":
    unittest.main(verbosity=2)
