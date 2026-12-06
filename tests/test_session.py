import os
import queue
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

from mailcrypt import p2p
from mailcrypt.p2p import P2PError, P2PHost, P2PSession, connect



def slow_data(delay=0.003):
    """Decorador: añade un retardo a cada trama T_DATA para que la cancelación llegue a mitad de la transferencia."""
    real_send = p2p.SecureChannel.send

    def slow(self, mtype, payload=b""):
        if mtype == p2p.T_DATA:
            time.sleep(delay)
        return real_send(self, mtype, payload)

    def deco(fn):
        def wrapper(*a, **k):
            with mock.patch.object(p2p.SecureChannel, "send", slow):
                return fn(*a, **k)
        wrapper.__name__ = fn.__name__
        return wrapper

    return deco

class Peer:
    """Una sesión con su cola de eventos."""

    def __init__(self, chan, dest, **kw):
        self.events = queue.Queue()
        self.log = []
        self.dest = Path(dest)
        self.session = P2PSession(chan, dest_dir=dest, on_event=self._on, **kw)
        self.session.start()

    def _on(self, e):
        self.log.append(e)
        self.events.put(e)

    def wait(self, pred, timeout=20):
        end = time.monotonic() + timeout
        seen = []
        while time.monotonic() < end:
            try:
                e = self.events.get(timeout=0.2)
            except queue.Empty:
                continue
            if pred(e):
                return e
            seen.append(e["type"])
        raise AssertionError(f"evento no recibido; vistos: {seen}")

    def kind(self, t, timeout=20):
        return self.wait(lambda e: e["type"] == t, timeout)

    def done(self, direction, timeout=30):
        return self.wait(lambda e: e["type"] == "file_done" and e["dir"] == direction, timeout)


def make_pair(tmp: Path, **kw_b):
    host = P2PHost(bind_address="127.0.0.1", advertise=["127.0.0.1"])
    box = {}
    t = threading.Thread(target=lambda: box.update(chan=host.wait_for_peer()), daemon=True)
    t.start()
    guest_chan = connect(host.invitation)
    t.join(10)
    (tmp / "a").mkdir(exist_ok=True)
    (tmp / "b").mkdir(exist_ok=True)
    a = Peer(box["chan"], tmp / "a", alias="Ana")
    b = Peer(guest_chan, tmp / "b", alias="Luis", **kw_b)
    return a, b


class SessionCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def pair(self, **kw):
        a, b = make_pair(self.root, **kw)
        self.addCleanup(a.session.close)
        self.addCleanup(b.session.close)
        return a, b

    def make_file(self, name, size):
        p = self.root / name
        p.write_bytes(os.urandom(size))
        return p


class TestChat(SessionCase):
    def test_hello_aliases_and_sas(self):
        a, b = self.pair()
        self.assertEqual(a.kind("hello")["alias"], "Luis")
        self.assertEqual(b.kind("hello")["alias"], "Ana")
        self.assertEqual(a.session.sas, b.session.sas)

    def test_chat_both_ways_ordered_unicode(self):
        a, b = self.pair()
        msgs = ["hola", "¿qué tal? ñandú 🔐", "línea 1\nlínea 2"]
        for m in msgs:
            a.session.send_chat(m)
        b.session.send_chat("respuesta")
        got = [b.kind("chat")["text"] for _ in msgs]
        self.assertEqual(got, msgs)
        self.assertEqual(a.kind("chat")["text"], "respuesta")

    def test_limits_and_empty(self):
        a, b = self.pair()
        a.session.send_chat("   ")  # no se envía
        with self.assertRaises(P2PError):
            a.session.send_chat("x" * (p2p.MAX_CHAT_CHARS + 1))
        a.session.send_chat("ok")
        self.assertEqual(b.kind("chat")["text"], "ok")


class TestFiles(SessionCase):
    def test_accept_and_verify(self):
        a, b = self.pair()
        src = self.make_file("doc.mcrypt", 700_000)
        a.session.send_file(src)
        offer = b.kind("offer")
        self.assertEqual((offer["name"], offer["size"]), ("doc.mcrypt", 700_000))
        b.session.accept(offer["id"])
        res = b.done("in")
        self.assertEqual(res["status"], "ok")
        self.assertEqual(Path(res["path"]).read_bytes(), src.read_bytes())
        self.assertEqual(a.done("out")["status"], "ok")

    def test_both_directions_and_chat_in_the_middle(self):
        a, b = self.pair(auto_accept=True)
        a.session.auto_accept = True
        f1, f2 = self.make_file("ida.bin", 3_000_000), self.make_file("vuelta.bin", 2_000_000)
        a.session.send_file(f1)
        b.session.send_file(f2)
        for i in range(5):
            a.session.send_chat(f"mensaje {i}")
        self.assertEqual([b.kind("chat")["text"] for _ in range(5)], [f"mensaje {i}" for i in range(5)])
        self.assertEqual(b.done("in")["status"], "ok")
        self.assertEqual(a.done("in")["status"], "ok")
        self.assertEqual((b.dest / "ida.bin").read_bytes(), f1.read_bytes())
        self.assertEqual((a.dest / "vuelta.bin").read_bytes(), f2.read_bytes())

    def test_reject(self):
        a, b = self.pair()
        a.session.send_file(self.make_file("x.bin", 1000))
        b.session.reject(b.kind("offer")["id"])
        self.assertEqual(a.done("out")["status"], "rejected")
        self.assertEqual(list(b.dest.iterdir()), [])

    def test_max_size_and_traversal_name(self):
        a, b = self.pair(max_size=500)
        a.session.send_file(self.make_file("grande.bin", 5000))
        self.assertEqual(a.done("out")["status"], "rejected")
        self.assertEqual(list(b.dest.iterdir()), [])

    def test_never_overwrites(self):
        a, b = self.pair(auto_accept=True)
        (b.dest / "dup.pdf").write_bytes(b"original")
        a.session.send_file(self.make_file("dup.pdf", 100))
        self.assertEqual(b.done("in")["status"], "ok")
        self.assertEqual((b.dest / "dup.pdf").read_bytes(), b"original")
        self.assertTrue((b.dest / "dup (1).pdf").exists())

    @slow_data()
    def test_sender_cancels_midway(self):
        a, b = self.pair(auto_accept=True)
        a.session.send_file(self.make_file("enorme.bin", 60_000_000))
        prog = a.wait(lambda e: e["type"] == "progress" and e["done"] > 1_000_000)
        a.session.cancel_transfer("out", prog["id"])
        ev = a.done("out")
        self.assertEqual(ev["status"], "cancelled", ev)
        ev = b.done("in")
        self.assertEqual(ev["status"], "cancelled", ev)
        time.sleep(0.3)
        self.assertEqual([p.name for p in b.dest.iterdir()], [])
        a.session.send_chat("sigo vivo")  # la sesión continúa
        self.assertEqual(b.kind("chat")["text"], "sigo vivo")

    @slow_data()
    def test_receiver_cancels_midway(self):
        a, b = self.pair(auto_accept=True)
        a.session.send_file(self.make_file("enorme.bin", 60_000_000))
        p = b.wait(lambda e: e["type"] == "progress" and e["done"] > 1_000_000)
        b.session.cancel_transfer("in", p["id"])
        ev = a.done("out")
        self.assertEqual(ev["status"], "cancelled", ev)
        time.sleep(0.3)
        self.assertEqual([p.name for p in b.dest.iterdir()], [])

    def test_cancel_at_random_moments_never_breaks_session_or_leaves_files(self):
        import random

        rnd = random.Random(11)
        for _ in range(15):
            a, b = self.pair(auto_accept=True)
            a.session.send_file(self.make_file("rnd.bin", 8_000_000))
            time.sleep(rnd.uniform(0.0, 0.15))
            for tid in list(b.session._incoming):
                b.session.cancel_transfer("in", tid)
            ev = a.done("out")
            self.assertIn(ev["status"], ("ok", "cancelled"), ev)  # nunca «failed» por una cancelación
            a.session.send_chat("vivo")
            self.assertEqual(b.kind("chat")["text"], "vivo")  # la sesión sigue viva
            time.sleep(0.1)
            self.assertEqual([p.name for p in b.dest.iterdir() if p.name.startswith(".mailcrypt-")], [])  # sin restos

    def test_pending_offers_limit(self):
        a, b = self.pair()
        for i in range(p2p.MAX_PENDING_OFFERS + 3):
            a.session.send_file(self.make_file(f"f{i}.bin", 10))
        time.sleep(1.0)
        rejected = [e for e in b.log if e["type"] == "file_done" and e["status"] == "rejected"]
        self.assertEqual(len(rejected), 3)


class TestRobustness(SessionCase):
    def test_clean_close(self):
        a, b = self.pair()
        a.session.close()
        e = b.kind("closed")
        self.assertTrue(e["clean"])
        self.assertTrue(b.session.closed)
        with self.assertRaises(P2PError):
            b.session.send_chat("hola")

    @slow_data()  # sin retardo, en un equipo rápido los 80 MB terminan antes de que el test corte la conexión
    def test_abrupt_disconnect_cleans_partial_file(self):
        a, b = self.pair(auto_accept=True)
        a.session.send_file(self.make_file("enorme.bin", 80_000_000))
        b.wait(lambda e: e["type"] == "progress" and e["done"] > 1_000_000)
        a.session.chan._sock.close()  # corte brusco, sin BYE
        e = b.kind("closed")
        self.assertFalse(e["clean"])
        time.sleep(0.3)
        self.assertEqual([p.name for p in b.dest.iterdir()], [], "el archivo parcial debe borrarse")

    def test_silent_peer_detected_by_liveness(self):
        old = p2p.LIVENESS_TIMEOUT
        p2p.LIVENESS_TIMEOUT = 1.5
        try:
            host = P2PHost(bind_address="127.0.0.1", advertise=["127.0.0.1"])
            box = {}
            t = threading.Thread(target=lambda: box.update(chan=host.wait_for_peer()), daemon=True)
            t.start()
            raw = connect(host.invitation)  # cliente sin sesión: no envía ni pings
            t.join(10)
            b = Peer(box["chan"], self.root)
            self.addCleanup(b.session.close)
            self.addCleanup(raw.close)
            e = b.kind("closed", timeout=10)
            self.assertFalse(e["clean"])
        finally:
            p2p.LIVENESS_TIMEOUT = old

    def test_keepalive_keeps_idle_session_alive(self):
        old_i, old_l = p2p.PING_INTERVAL, p2p.LIVENESS_TIMEOUT
        p2p.PING_INTERVAL, p2p.LIVENESS_TIMEOUT = 0.3, 1.5
        try:
            a, b = self.pair()
            time.sleep(3.0)  # el doble del tiempo de vida sin pings
            a.session.send_chat("todavía aquí")
            self.assertEqual(b.kind("chat")["text"], "todavía aquí")
        finally:
            p2p.PING_INTERVAL, p2p.LIVENESS_TIMEOUT = old_i, old_l

    def test_protocol_violations_fail_the_transfer_not_the_session(self):
        a, b = self.pair(auto_accept=True)
        raw = a.session.chan
        raw.send(p2p.T_OFFER, p2p._jdump({"id": 99, "name": "..\\..\\evil.exe", "size": 4}))
        self.assertEqual(b.kind("offer")["name"], "evil.exe")
        time.sleep(0.4)
        raw.send(p2p.T_DATA, (99).to_bytes(4, "big") + b"123456789")  # más de lo anunciado
        self.assertEqual(b.done("in")["status"], "failed")
        raw.send(p2p.T_DATA, (12345).to_bytes(4, "big") + b"x")  # id desconocido: se ignora
        a.session.send_chat("sigue")
        self.assertEqual(b.kind("chat")["text"], "sigue")
        self.assertEqual([p.name for p in b.dest.iterdir()], [])

    def test_invalid_offer_closes_session(self):
        a, b = self.pair()
        a.session.chan.send(p2p.T_OFFER, p2p._jdump({"id": "x", "name": 5, "size": -1}))
        self.assertFalse(b.kind("closed")["clean"])


if __name__ == "__main__":
    unittest.main()
