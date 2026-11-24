import tempfile
import unittest
from pathlib import Path

from crypto_mail_core import (
    CryptoMailError,
    decrypt_bytes,
    decrypt_file,
    decrypt_message,
    encrypt_bytes,
    encrypt_file,
    encrypt_message,
)


class TestMailCryptV2(unittest.TestCase):
    def test_text_roundtrip_unicode(self):
        msg = "Informe confidencial: 12.450,00 € — Ñandú / 東京 / 🔐"
        pwd = "clave-super-segura-2026!"
        armored = encrypt_message(msg, pwd, iterations=10_000)
        self.assertIn("-----BEGIN MAILCRYPT MESSAGE-----", armored)
        self.assertIn("-----END MAILCRYPT MESSAGE-----", armored)
        self.assertEqual(decrypt_message(armored, pwd), msg)

    def test_text_uniqueness_salt_nonce(self):
        msg = "Mismo texto"
        pwd = "misma-password"
        c1 = encrypt_message(msg, pwd, iterations=10_000)
        c2 = encrypt_message(msg, pwd, iterations=10_000)
        self.assertNotEqual(c1, c2)

    def test_text_surrounding_email_noise_and_crlf(self):
        msg = "Datos bancarios ES91 2100 0418 4502 0005 1332"
        pwd = "pass-correo-crlf"
        armored = encrypt_message(msg, pwd, iterations=10_000).replace("\n", "\r\n")
        email_body = f"Hola equipo,\r\n\r\n{armored}\r\n\r\nUn saludo,\r\nFirma"
        self.assertEqual(decrypt_message(email_body, pwd), msg)

    def test_text_wrong_password_or_tamper(self):
        armored = encrypt_message("Secreto", "correcta", iterations=10_000)
        with self.assertRaises(CryptoMailError):
            decrypt_message(armored, "incorrecta")

        lines = armored.splitlines()
        mid = len(lines) // 2
        tampered_char = "A" if lines[mid][0] != "A" else "B"
        lines[mid] = tampered_char + lines[mid][1:]
        with self.assertRaises(CryptoMailError):
            decrypt_message("\n".join(lines), "correcta")

    def test_binary_pdf_and_xlsx_roundtrip(self):
        fake_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n\x00\xff\xfe" * 20
        pwd = "documento-pdf-secreto"

        container = encrypt_bytes(
            fake_pdf,
            password=pwd,
            original_filename="nomina_confidencial_2026.pdf",
            compress=True,
            iterations=10_000,
        )
        restored_name, restored_bytes = decrypt_bytes(container, pwd)
        self.assertEqual(restored_name, "nomina_confidencial_2026.pdf")
        self.assertEqual(restored_bytes, fake_pdf)

    def test_binary_file_disk_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            src = tmp / "presupuesto_interno.xlsx"
            original_content = b"PK\x03\x04fake-xlsx-binary-content" * 50
            src.write_bytes(original_content)

            enc_path = encrypt_file(src, None, "clave-excel-2026")
            self.assertTrue(enc_path.exists())
            self.assertEqual(enc_path.name, "presupuesto_interno.xlsx.mcrypt")

            out_dir = tmp / "restaurado"
            out_dir.mkdir()
            dec_path = decrypt_file(enc_path, out_dir, "clave-excel-2026")
            self.assertEqual(dec_path.name, "presupuesto_interno.xlsx")
            self.assertEqual(dec_path.read_bytes(), original_content)

            # Contraseña errónea
            with self.assertRaises(CryptoMailError):
                decrypt_file(enc_path, out_dir, "clave-equivocada")

            # Alteración de 1 byte en el contenedor
            corrupted = bytearray(enc_path.read_bytes())
            corrupted[-5] ^= 0xFF
            bad_path = tmp / "corrupto.mcrypt"
            bad_path.write_bytes(bytes(corrupted))
            with self.assertRaises(CryptoMailError):
                decrypt_file(bad_path, out_dir, "clave-excel-2026")


if __name__ == "__main__":
    unittest.main()
