import base64
import io
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from mailcrypt import core
from mailcrypt.core import (
    CryptoMailError,
    KdfParams,
    decrypt_bytes,
    decrypt_file,
    decrypt_message,
    encrypt_bytes,
    encrypt_file,
    encrypt_message,
    sanitize_filename,
)

from . import legacy_v2

FAST = KdfParams(14, 8, 1)
PWD = "clave-super-segura-2026!"


class TestText(unittest.TestCase):
    def test_roundtrip_unicode(self):
        msg = "Informe: 12.450,00 € — Ñandú / 東京 / 🔐"
        armored = encrypt_message(msg, PWD, FAST)
        self.assertIn("-----BEGIN MAILCRYPT MESSAGE-----", armored)
        self.assertEqual(decrypt_message(armored, PWD), msg)

    def test_unique_each_time(self):
        self.assertNotEqual(encrypt_message("x", PWD, FAST), encrypt_message("x", PWD, FAST))

    def test_email_noise_and_crlf(self):
        armored = encrypt_message("Datos", PWD, FAST).replace("\n", "\r\n")
        self.assertEqual(decrypt_message(f"Hola,\r\n\r\n{armored}\r\n\r\nSaludos", PWD), "Datos")

    def test_wrong_password_and_tamper_every_region(self):
        armored = encrypt_message("Secreto", PWD, FAST)
        with self.assertRaises(CryptoMailError):
            decrypt_message(armored, "incorrecta-incorrecta")
        raw = bytearray(core._extract_block(armored))
        for pos in (0, 4, 6, 8, 12, 30, 40, len(raw) - 1):  # magic, kdf params, salt, nonce, ct, tag
            bad = bytearray(raw)
            bad[pos] ^= 0x01
            wrapped = f"{core.BEGIN_MARKER}\n{core._wrap_base64(bytes(bad))}\n{core.END_MARKER}"
            with self.assertRaises(CryptoMailError, msg=f"posición {pos}"):
                decrypt_message(wrapped, PWD)

    def test_short_password_rejected_on_encrypt_only(self):
        with self.assertRaises(CryptoMailError):
            encrypt_message("x", "corta", FAST)
        self.assertEqual(decrypt_message(encrypt_message("x", PWD, FAST), PWD), "x")

    def test_malicious_scrypt_params_rejected_without_hanging(self):
        raw = bytearray(core._extract_block(encrypt_message("x", PWD, FAST)))
        raw[len(core.TEXT_MAGIC_V3) + 1] = 40  # log2n = 40 -> memoria absurda
        wrapped = f"{core.BEGIN_MARKER}\n{core._wrap_base64(bytes(raw))}\n{core.END_MARKER}"
        with self.assertRaises(CryptoMailError):
            decrypt_message(wrapped, PWD)

    def test_garbage_inputs(self):
        for bad in ("", "   ", "hola", f"{core.BEGIN_MARKER}\n!!!\n{core.END_MARKER}"):
            with self.assertRaises(CryptoMailError):
                decrypt_message(bad, PWD)


class TestLegacyCompat(unittest.TestCase):
    def test_v1_and_v2_text(self):
        for version in (1, 2):
            block = legacy_v2.text_block("Mensaje antiguo ñ", "password-antigua", version, iterations=20_000)
            self.assertEqual(decrypt_message(block, "password-antigua"), "Mensaje antiguo ñ")

    def test_legacy_iteration_bounds(self):
        for it in (1, 50_000_000):
            block = legacy_v2.text_block("x", "password-antigua", 2, iterations=it) if it == 1 else None
            if block:
                with self.assertRaises(CryptoMailError):
                    decrypt_message(block, "password-antigua")
        # Un bloque que declara 10^10 iteraciones se rechaza al instante (sin cálculo).
        env = {"v": 2, "iter": 10**10, "salt": base64.b64encode(b"s" * 16).decode(),
               "nonce": base64.b64encode(b"n" * 12).decode(), "ct": base64.b64encode(b"c" * 32).decode()}
        raw = base64.b64encode(json.dumps(env).encode()).decode()
        with self.assertRaises(CryptoMailError):
            decrypt_message(f"{core.BEGIN_MARKER}\n{raw}\n{core.END_MARKER}", "password-antigua")

    def test_v2_container_roundtrip_and_bomb(self):
        data = b"%PDF-1.7 fake" * 200
        container = legacy_v2.file_container(data, "password-antigua", "nómina.pdf", iterations=20_000)
        name, out = decrypt_bytes(container, "password-antigua")
        self.assertEqual((name, out), ("nómina.pdf", data))
        old = core.LEGACY_MAX_OUTPUT
        core.LEGACY_MAX_OUTPUT = 1000
        try:
            bomb = legacy_v2.file_container(b"\x00" * 100_000, "password-antigua", "b.bin", iterations=20_000)
            with self.assertRaises(CryptoMailError):
                decrypt_bytes(bomb, "password-antigua")
        finally:
            core.LEGACY_MAX_OUTPUT = old

    def test_v2_container_via_decrypt_file(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "viejo.mcrypt"
            src.write_bytes(legacy_v2.file_container(b"hola", "password-antigua", "doc.txt", iterations=20_000))
            out = decrypt_file(src, d, "password-antigua")
            self.assertEqual((out.name, out.read_bytes()), ("doc.txt", b"hola"))


class TestFilesV3(unittest.TestCase):
    def test_bytes_roundtrip_variants(self):
        for data in (b"", b"a", b"%PDF" * 100_000, bytes(range(256)) * 5000):
            for compress in (True, False):
                c = encrypt_bytes(data, PWD, "inf/ome:2026?.pdf", compress, FAST)
                name, out = decrypt_bytes(c, PWD)
                self.assertEqual(out, data)
                self.assertEqual(name, "ome_2026_.pdf")

    def test_multi_chunk_exact_boundaries(self):
        size = 1 << 12  # trozo mínimo 4 KiB para forzar muchos trozos
        for n in (size - 1, size, size + 1, 3 * size, 3 * size + 7):
            data = bytes((i * 7) % 251 for i in range(n))
            out = io.BytesIO()
            core.encrypt_stream(io.BytesIO(data), out, PWD, "x.bin", n, compress=False, kdf=FAST, chunk_log2=12)
            res = io.BytesIO()
            core.decrypt_stream(io.BytesIO(out.getvalue()), res, PWD)
            self.assertEqual(res.getvalue(), data, f"n={n}")

    def test_wrong_password(self):
        c = encrypt_bytes(b"datos", PWD, "a.txt", True, FAST)
        with self.assertRaises(CryptoMailError):
            decrypt_bytes(c, "otra-contraseña-larga")

    def test_every_byte_region_tamper_detected(self):
        c = encrypt_bytes(b"contenido importante" * 100, PWD, "a.txt", True, FAST)
        for pos in list(range(0, 40, 3)) + [len(c) // 2, len(c) - 20, len(c) - 1]:
            bad = bytearray(c)
            bad[pos] ^= 0x01
            with self.assertRaises(CryptoMailError, msg=f"pos {pos}"):
                decrypt_bytes(bytes(bad), PWD)

    def test_truncation_and_extension_detected(self):
        out = io.BytesIO()
        data = b"x" * 20_000
        core.encrypt_stream(io.BytesIO(data), out, PWD, "x.bin", len(data), compress=False, kdf=FAST, chunk_log2=12)
        c = out.getvalue()
        # Quitar el último trozo entero
        pos, cuts = core.FILE_HEADER_LEN, []
        while pos < len(c):
            cuts.append(pos)
            pos += 4 + struct.unpack(">I", c[pos : pos + 4])[0]
        for cut in (cuts[-1], cuts[-2], len(c) - 1, len(c) - 17):
            with self.assertRaises(CryptoMailError, msg=f"cut {cut}"):
                decrypt_bytes(c[:cut], PWD)
        with self.assertRaises(CryptoMailError):
            decrypt_bytes(c + c[cuts[1] : cuts[2]], PWD)  # trozo extra al final
        # Reordenar dos trozos intermedios
        a, b = c[cuts[1] : cuts[2]], c[cuts[2] : cuts[3]]
        with self.assertRaises(CryptoMailError):
            decrypt_bytes(c[: cuts[1]] + b + a + c[cuts[3] :], PWD)

    def test_decompression_bomb_blocked(self):
        # Contenedor auténtico cuyo tamaño declarado (10) es menor que el real descomprimido.
        salt = b"s" * 16
        header = core.FILE_MAGIC_V3 + core._FILE_HEADER.pack(1, 14, 8, 1, 20, 1, salt)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        aes = AESGCM(core._derive_scrypt(PWD, salt, FAST))
        meta = json.dumps({"name": "b.bin", "size": 10}).encode()
        bomb = zlib.compress(b"\x00" * 50_000_000)
        parts = [aes.encrypt(core._chunk_nonce(0, False), meta, header),
                 aes.encrypt(core._chunk_nonce(1, True), bomb, header)]
        blob = header + b"".join(struct.pack(">I", len(p)) + p for p in parts)
        with self.assertRaises(CryptoMailError):
            decrypt_bytes(blob, PWD)

    def test_size_limit(self):
        c = encrypt_bytes(b"x" * 1000, PWD, "a", False, FAST)
        with self.assertRaises(CryptoMailError):
            core.decrypt_stream(io.BytesIO(c), io.BytesIO(), PWD, max_size=10)

    def test_disk_roundtrip_atomic_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            src = tmp / "presupuesto.xlsx"
            content = b"PK\x03\x04fake" * 5000
            src.write_bytes(content)
            enc = encrypt_file(src, None, PWD, kdf=FAST)
            self.assertEqual(enc.name, "presupuesto.xlsx.mcrypt")
            with self.assertRaises(CryptoMailError):  # no sobrescribe
                encrypt_file(src, None, PWD, kdf=FAST)
            encrypt_file(src, None, PWD, kdf=FAST, overwrite=True)

            out = tmp / "out"
            out.mkdir()
            first = decrypt_file(enc, out, PWD)
            second = decrypt_file(enc, out, PWD)
            self.assertEqual(first.name, "presupuesto.xlsx")
            self.assertEqual(second.name, "presupuesto (1).xlsx")
            self.assertEqual(second.read_bytes(), content)
            exact = out / "elegido.xlsx"
            decrypt_file(enc, exact, PWD)
            with self.assertRaises(CryptoMailError):
                decrypt_file(enc, exact, PWD)
            # Fallo: no quedan restos ni archivo parcial
            before = sorted(p.name for p in out.iterdir())
            with self.assertRaises(CryptoMailError):
                decrypt_file(enc, out, "contraseña-equivocada")
            self.assertEqual(before, sorted(p.name for p in out.iterdir()))
            self.assertFalse(any(p.name.endswith(".part") for p in tmp.rglob("*")))

    def test_corrupt_file_leaves_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "a.bin"
            src.write_bytes(b"z" * 300_000)
            enc = encrypt_file(src, Path(d) / "a.mcrypt", PWD, kdf=FAST)
            data = bytearray(enc.read_bytes())
            data[-5] ^= 0xFF
            enc.write_bytes(bytes(data))
            out = Path(d) / "o"
            out.mkdir()
            with self.assertRaises(CryptoMailError):
                decrypt_file(enc, out, PWD)
            self.assertEqual(list(out.iterdir()), [])

    def test_progress_callback(self):
        seen = []
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "p.bin"
            src.write_bytes(b"q" * 3_000_000)
            enc = encrypt_file(src, None, PWD, kdf=FAST, compress=False, progress=lambda a, b: seen.append((a, b)))
            self.assertEqual(seen[-1], (3_000_000, 3_000_000))
            seen.clear()
            decrypt_file(enc, Path(d) / "x.bin", PWD, progress=lambda a, b: seen.append((a, b)))
            self.assertEqual(seen[-1], (3_000_000, 3_000_000))


class TestSanitize(unittest.TestCase):
    def test_cases(self):
        cases = {
            "../../etc/passwd": "passwd",
            "..\\..\\evil.exe": "evil.exe",
            "C:\\Users\\x\\a.docx": "a.docx",
            "": "archivo_recuperado.bin",
            "..": "archivo_recuperado.bin",
            "CON.txt": "_CON.txt",
            "nul": "_nul",
            "a<b>c|d.txt": "a_b_c_d.txt",
            "informe.pdf. ": "informe.pdf",
            "con\x00trol\n.txt": "control.txt",
        }
        for raw, expected in cases.items():
            self.assertEqual(sanitize_filename(raw), expected, raw)

    def test_long_name_keeps_extension(self):
        out = sanitize_filename("é" * 300 + ".pdf")
        self.assertTrue(out.endswith(".pdf"))
        self.assertLessEqual(len(out.encode()), 180)


if __name__ == "__main__":
    unittest.main()
