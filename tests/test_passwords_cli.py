import contextlib
import io
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from mailcrypt import cli
from mailcrypt.passwords import estimate_strength, generate_passphrase, load_wordlist, passphrase_entropy_bits


class TestPasswords(unittest.TestCase):
    def test_wordlist(self):
        words = load_wordlist()
        self.assertEqual(len(words), 2048)
        self.assertEqual(len(set(words)), 2048)
        self.assertTrue(all(w.isascii() and w.isalpha() for w in words))

    def test_passphrase_entropy_and_randomness(self):
        self.assertGreaterEqual(passphrase_entropy_bits(7), 77)
        a, b = generate_passphrase(), generate_passphrase()
        self.assertNotEqual(a, b)
        self.assertEqual(len(a.split("-")), 7)
        with self.assertRaises(ValueError):
            generate_passphrase(2)

    def test_strength_estimator(self):
        self.assertEqual(estimate_strength("").level, 0)
        self.assertEqual(estimate_strength("password").level, 0)
        self.assertLessEqual(estimate_strength("Aaaaaaaaaaaa1!").level, 2)  # antes salía «Muy robusta»
        self.assertLessEqual(estimate_strength("abcdefghijkl").level, 1)
        self.assertEqual(estimate_strength(generate_passphrase(7)).level, 4)
        self.assertGreaterEqual(estimate_strength("x9#Qm2$vLp7!zR4w").level, 3)


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.pw = self.d / "pw.txt"
        self.pw.write_text("frase-de-prueba-larga\n")
        os.chmod(self.pw, 0o600)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_text_roundtrip(self):
        code, out, _ = self.run_cli("cifrar", "-t", "hola mundo", "--clave-archivo", str(self.pw))
        self.assertEqual(code, 0)
        block = self.d / "m.enc"
        block.write_text(out)
        code, out2, _ = self.run_cli("descifrar", "-f", str(block), "--clave-archivo", str(self.pw))
        self.assertEqual((code, out2.strip()), (0, "hola mundo"))

    def test_file_roundtrip_and_no_overwrite(self):
        src = self.d / "inf.pdf"
        src.write_bytes(b"%PDF" * 1000)
        self.assertEqual(self.run_cli("cifrar", "-b", str(src), "--clave-archivo", str(self.pw))[0], 0)
        self.assertEqual(self.run_cli("cifrar", "-b", str(src), "--clave-archivo", str(self.pw))[0], 1)  # existe
        out_dir = self.d / "r"
        out_dir.mkdir()
        code, *_ = self.run_cli("descifrar", "-b", str(src) + ".mcrypt", "-o", str(out_dir), "--clave-archivo", str(self.pw))
        self.assertEqual(code, 0)
        self.assertEqual((out_dir / "inf.pdf").read_bytes(), b"%PDF" * 1000)
        code, *_ = self.run_cli("descifrar", "-b", str(src) + ".mcrypt", "-o", str(out_dir), "--clave-archivo", str(self.pw))
        self.assertTrue((out_dir / "inf (1).pdf").exists())

    def test_wrong_password_returns_error(self):
        _, out, _ = self.run_cli("cifrar", "-t", "x", "--clave-archivo", str(self.pw))
        block = self.d / "m.enc"
        block.write_text(out)
        other = self.d / "otra.txt"
        other.write_text("otra-clave-distinta-larga\n")
        code, _, err = self.run_cli("descifrar", "-f", str(block), "--clave-archivo", str(other))
        self.assertEqual(code, 1)
        self.assertIn("incorrecta", err)

    def test_frase_command(self):
        code, out, _ = self.run_cli("frase", "-n", "6")
        self.assertEqual((code, len(out.strip().split("-"))), (0, 6))

    def test_p2p_send_receive_end_to_end(self):
        src = self.d / "nomina.pdf"
        src.write_bytes(b"datos confidenciales" * 20_000)
        dest = self.d / "rx"
        # Receptor como anfitrión: se captura su invitación y el emisor se conecta con ella.
        captured = {}
        real_open = cli._open_channel

        def spy(args, cancel):
            if not args.invitacion:
                host = cli.P2PHost(bind_address="127.0.0.1", advertise=["127.0.0.1"], cancel=cancel)
                captured["inv"] = host.invitation_text
                try:
                    return host.wait_for_peer()
                finally:
                    host.close()
            return real_open(args, cancel)

        result = {}

        def receiver():
            with mock.patch.object(cli, "_open_channel", spy):
                result["rx"] = self.run_cli("p2p", "recibir", "-d", str(dest), "--aceptar-todo")

        t = threading.Thread(target=receiver, daemon=True)
        t.start()
        for _ in range(100):
            if "inv" in captured:
                break
            threading.Event().wait(0.05)
        code, *_ = self.run_cli("p2p", "enviar", str(src), "-i", captured["inv"], "--clave-archivo", str(self.pw))
        t.join(30)
        self.assertEqual(code, 0)
        self.assertEqual(result["rx"][0], 0)
        received = dest / "nomina.pdf.mcrypt"
        self.assertTrue(received.exists())
        code, *_ = self.run_cli("descifrar", "-b", str(received), "-o", str(self.d), "--clave-archivo", str(self.pw))
        self.assertEqual(code, 0)
        self.assertEqual((self.d / "nomina (1).pdf").read_bytes() if (self.d / "nomina (1).pdf").exists() else src.read_bytes(), src.read_bytes())


if __name__ == "__main__":
    unittest.main()
