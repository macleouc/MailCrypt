import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path

from mailcrypt import p2p
from mailcrypt.p2p import (
    Invitation,
    P2PAuthError,
    P2PCancelled,
    P2PError,
    P2PHost,
    connect,
    receive_files,
    send_files,
)


def make_host(**kw) -> P2PHost:
    return P2PHost(bind_address="127.0.0.1", advertise=["127.0.0.1"], **kw)


def rx_side(host, dest, **kw):
    with host.wait_for_peer() as chan:
        return receive_files(chan, dest, **kw)


def tx_side(host, files):
    with host.wait_for_peer() as chan:
        return send_files(chan, files)


class Box:
    """Ejecuta una función en un hilo y guarda resultado o excepción."""

    def __init__(self, fn):
        self.result = self.error = None
        self.t = threading.Thread(target=self._run, args=(fn,), daemon=True)
        self.t.start()

    def _run(self, fn):
        try:
            self.result = fn()
        except BaseException as exc:  # noqa: BLE001
            self.error = exc

    def join(self, timeout=20):
        self.t.join(timeout)
        assert not self.t.is_alive(), "el hilo no terminó"
        return self


class TestInvitation(unittest.TestCase):
    def test_roundtrip(self):
        inv = Invitation(os.urandom(32), 51234, ("192.168.1.20", "2001:db8::5", "equipo.ejemplo.org"), int(time.time()) + 60)
        text = inv.encode()
        self.assertTrue(text.startswith("MC1-"))
        self.assertEqual(Invitation.decode(text), inv)
        self.assertEqual(Invitation.decode(text.lower().replace("-", " ")), inv)

    def test_detects_typos_and_garbage(self):
        inv = Invitation(os.urandom(32), 4000, ("10.0.0.2",), int(time.time()) + 60)
        text = inv.encode()
        bad = text[:10] + ("A" if text[10] != "A" else "B") + text[11:]
        for broken in (bad, text[:-3], "hola", "MC1-", ""):
            with self.assertRaises(P2PError):
                Invitation.decode(broken)

    def test_expiry(self):
        inv = Invitation(os.urandom(32), 4000, ("10.0.0.2",), int(time.time()) - 5)
        self.assertTrue(inv.expired)
        with self.assertRaises(P2PError):
            connect(inv)

    def test_default_bind_works_without_ipv6(self):
        real = socket.socket

        def no_v6(family=-1, *a, **k):
            if family == socket.AF_INET6:
                raise OSError(97, "Address family not supported by protocol")
            return real(family, *a, **k)

        from unittest import mock

        with mock.patch.object(p2p.socket, "socket", no_v6):
            host = P2PHost(advertise=["127.0.0.1"])
        self.addCleanup(host.close)
        self.assertGreater(host.invitation.port, 0)

    def test_tokens_unique(self):
        a, b = make_host(), make_host()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        self.assertNotEqual(a.invitation.token, b.invitation.token)


class TestTransfer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.dest = self.root / "recibidos"
        self.dest.mkdir()

    def _file(self, name: str, data: bytes) -> Path:
        p = self.root / name
        p.write_bytes(data)
        return p

    def test_host_receives_guest_sends(self):
        data = os.urandom(300_000)
        f1, f2 = self._file("a.mcrypt", data), self._file("vacio.bin", b"")
        host = make_host()
        rx = Box(lambda: rx_side(host, self.dest))
        chan = connect(host.invitation)
        with chan:
            delivered = send_files(chan, [f1, f2])
        rx.join()
        self.assertIsNone(rx.error, repr(rx.error))
        self.assertEqual(len(delivered), 2)
        self.assertEqual((self.dest / "a.mcrypt").read_bytes(), data)
        self.assertEqual((self.dest / "vacio.bin").read_bytes(), b"")
        self.assertEqual(sorted(p.name for p in self.dest.iterdir()), ["a.mcrypt", "vacio.bin"])

    def test_host_sends_guest_receives_and_sas_matches(self):
        data = b"contenido" * 50_000
        f = self._file("x.mcrypt", data)
        host = make_host()
        sas = {}

        def host_side():
            chan = host.wait_for_peer()
            sas["host"] = chan.sas
            with chan:
                return send_files(chan, [f])

        tx = Box(host_side)
        chan = connect(host.invitation)
        sas["guest"] = chan.sas
        with chan:
            got = receive_files(chan, self.dest)
        tx.join()
        self.assertIsNone(tx.error, repr(tx.error))
        self.assertEqual(sas["host"], sas["guest"])
        self.assertRegex(sas["host"], r"^\d{3} \d{3}$")
        self.assertEqual(got[0].read_bytes(), data)

    def test_never_overwrites_and_sanitizes_name(self):
        (self.dest / "doc.pdf").write_bytes(b"original")
        f = self._file("doc.pdf", b"nuevo")
        host = make_host()
        rx = Box(lambda: rx_side(host, self.dest))
        with connect(host.invitation) as chan:
            send_files(chan, [f])
        rx.join()
        self.assertEqual((self.dest / "doc.pdf").read_bytes(), b"original")
        self.assertEqual((self.dest / "doc (1).pdf").read_bytes(), b"nuevo")

    def test_receiver_can_reject(self):
        f = self._file("secreto.mcrypt", b"x" * 1000)
        host = make_host()
        rx = Box(lambda: rx_side(host, self.dest, on_offer=lambda n, s: False))
        with connect(host.invitation) as chan:
            delivered = send_files(chan, [f])
        rx.join()
        self.assertEqual(delivered, [])
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_max_size_enforced_by_receiver(self):
        f = self._file("grande.bin", b"x" * 5000)
        host = make_host()
        rx = Box(lambda: rx_side(host, self.dest, max_size=1000))
        with connect(host.invitation) as chan:
            delivered = send_files(chan, [f])
        rx.join()
        self.assertEqual(delivered, [])
        self.assertEqual(list(self.dest.iterdir()), [])


class TestSecurity(unittest.TestCase):
    def test_wrong_token_rejected_and_host_keeps_waiting(self):
        host = make_host()
        rx = Box(lambda: host.wait_for_peer().sas)
        forged = Invitation(os.urandom(32), host.invitation.port, ("127.0.0.1",), host.invitation.expires_at)
        with self.assertRaises(P2PAuthError):
            connect(forged)
        self.assertTrue(rx.t.is_alive())  # sigue esperando al par legítimo
        chan = connect(host.invitation)  # el legítimo sí entra
        rx.join()
        self.assertIsNone(rx.error, repr(rx.error))
        chan.close()

    def test_replayed_client_hello_cannot_burn_invitation(self):
        """Quien repite un «hello» válido pero no tiene la clave efímera no consume la invitación."""
        host = make_host()
        rx = Box(lambda: host.wait_for_peer())
        psk = p2p._psk(host.invitation.token)
        priv = p2p.X25519PrivateKey.generate()
        cpub, cnonce = p2p._pub_bytes(priv), os.urandom(16)
        hello = p2p.PROTO_MAGIC + cpub + cnonce + p2p._mac(psk, b"C" + cpub + cnonce)
        s = socket.create_connection(("127.0.0.1", host.invitation.port))
        s.sendall(hello)
        s.settimeout(3)
        self.assertEqual(len(s.recv(80)), 80)  # el servidor responde, pero...
        s.close()                              # ...el atacante no puede confirmar la clave
        time.sleep(0.3)
        self.assertTrue(rx.t.is_alive())       # la invitación sigue viva
        chan = connect(host.invitation)        # y el par legítimo entra
        rx.join()
        self.assertIsNone(rx.error, repr(rx.error))
        chan.close()
        rx.result.close()

    def test_invitation_is_single_use(self):
        host = make_host()
        rx = Box(lambda: host.wait_for_peer())
        chan = connect(host.invitation)
        rx.join()
        with self.assertRaises(P2PError):
            connect(host.invitation, timeout=2)
        chan.close()
        rx.result.close()

    def test_garbage_connection_gets_no_bytes(self):
        host = make_host()
        rx = Box(lambda: host.wait_for_peer())
        s = socket.create_connection(("127.0.0.1", host.invitation.port))
        s.sendall(b"GET / HTTP/1.1\r\n" + b"x" * 100)
        s.settimeout(3)
        try:
            self.assertEqual(s.recv(100), b"")  # cierra sin responder
        except ConnectionResetError:
            pass  # también válido: cierre con RST por datos sin leer
        s.close()
        chan = connect(host.invitation)
        rx.join()
        chan.close()
        rx.result.close()

    def test_tampered_frame_detected(self):
        host = make_host()
        rx = Box(lambda: host.wait_for_peer())
        chan = connect(host.invitation)
        rx.join()
        server = rx.result
        # Cifra un registro válido pero invierte un bit antes de enviarlo
        nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", chan._tx_n)
        ct = bytearray(chan._tx.encrypt(nonce, bytes([p2p.T_HELLO]) + b"{}", None))
        ct[3] ^= 1
        chan._sock.sendall(struct.pack(">I", len(ct)) + bytes(ct))
        with self.assertRaises(P2PError):
            server.recv(timeout=5)
        chan.close()
        server.close()

    def test_replayed_frame_detected(self):
        host = make_host()
        rx = Box(lambda: host.wait_for_peer())
        chan = connect(host.invitation)
        rx.join()
        server = rx.result
        nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", chan._tx_n)
        ct = chan._tx.encrypt(nonce, bytes([p2p.T_HELLO]) + b"{}", None)
        frame = struct.pack(">I", len(ct)) + ct
        chan._sock.sendall(frame + frame)  # el mismo registro dos veces
        self.assertEqual(server.recv(timeout=5)[0], p2p.T_HELLO)
        with self.assertRaises(P2PError):
            server.recv(timeout=5)
        chan.close()
        server.close()

    def test_oversized_frame_rejected(self):
        host = make_host()
        rx = Box(lambda: host.wait_for_peer())
        chan = connect(host.invitation)
        rx.join()
        chan._sock.sendall(struct.pack(">I", 0x7FFFFFFF))
        with self.assertRaises(P2PError):
            rx.result.recv(timeout=5)
        chan.close()
        rx.result.close()

    def test_cancel_and_expiry_of_host(self):
        cancel = threading.Event()
        host = make_host(cancel=cancel)
        rx = Box(host.wait_for_peer)
        time.sleep(0.3)
        cancel.set()
        rx.join()
        self.assertIsInstance(rx.error, P2PCancelled)

        host2 = make_host(ttl=1)
        rx2 = Box(host2.wait_for_peer)
        rx2.join(10)
        self.assertIsInstance(rx2.error, P2PError)

    def test_malicious_sender_leaves_nothing_on_disk(self):
        """Un remitente que anuncia un tamaño/huella y envía otra cosa no deja archivos."""
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d)
            host = make_host()
            rx = Box(lambda: rx_side(host, dest))
            chan = connect(host.invitation)
            chan.send(p2p.T_HELLO, p2p._jdump({"proto": p2p.SESSION_PROTO}))
            chan.send(p2p.T_OFFER, p2p._jdump({"id": 7, "name": "../../x.bin", "size": 10}))
            while True:
                mtype, payload = chan.recv()
                if mtype == p2p.T_ACCEPT:
                    break
            chan.send(p2p.T_DATA, (7).to_bytes(4, "big") + b"12345")
            chan.send(p2p.T_END, p2p._jdump({"id": 7, "size": 5, "sha256": "00" * 32}))
            while True:
                mtype, payload = chan.recv()
                if mtype == p2p.T_RESULT:
                    self.assertFalse(p2p._jload(payload)["ok"])
                    break
            chan.send(p2p.T_BYE)
            rx.join()
            self.assertIsInstance(rx.error, P2PError)
            self.assertEqual(list(dest.iterdir()), [])
            chan.close()


if __name__ == "__main__":
    unittest.main()
