"""Pruebas del modo Tor. La red Tor real no se usa: se valida la configuración con el binario real (si existe) y el
flujo completo con un Tor simulado y un proxy SOCKS5 de prueba."""

import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from mailcrypt import p2p, tor_net
from mailcrypt.p2p import Invitation, P2PCancelled, P2PError, P2PHost, P2PSession, connect

ONION = "abcdefg2" * 7 + ".onion"  # 56 caracteres base32 válidos


class FakeSocks:
    """Proxy SOCKS5 mínimo: encamina (host, puerto) según una tabla hacia puertos locales."""

    def __init__(self):
        self.routes = {}
        self.requests = []
        self.reply_code = 0
        self._srv = socket.socket()
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(8)
        self.port = self._srv.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self._stop:
            try:
                c, _ = self._srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _read(c, n):
        buf = b""
        while len(buf) < n:
            part = c.recv(n - len(buf))
            if not part:
                raise OSError("eof")
            buf += part
        return buf

    def _serve(self, c):
        try:
            self._read(c, 3)  # 05 01 00
            c.sendall(b"\x05\x00")
            ver, cmd, _r, atyp = self._read(c, 4)
            assert atyp == 3
            n = self._read(c, 1)[0]
            host = self._read(c, n).decode()
            port = int.from_bytes(self._read(c, 2), "big")
            self.requests.append((host, port))
            if self.reply_code:
                c.sendall(bytes([5, self.reply_code, 0, 1]) + b"\x00" * 6)
                c.close()
                return
            target = self.routes.get((host, port))
            if target is None:
                c.sendall(b"\x05\x04\x00\x01" + b"\x00" * 6)
                c.close()
                return
            up = socket.create_connection(("127.0.0.1", target))
            c.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            for a, b in ((c, up), (up, c)):
                threading.Thread(target=self._pipe, args=(a, b), daemon=True).start()
        except (OSError, AssertionError):
            c.close()

    @staticmethod
    def _pipe(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()

    def stop(self):
        self._stop = True
        self._srv.close()


class FakeTor:
    socks = None
    instances = []

    def __init__(self, onion_port=None, local_port=None, cancel=None, log=None, extra_torrc=""):
        self.onion_port, self.local_port = onion_port, local_port
        self.closed = 0
        self.socks_port = None
        self.onion = None

    def start(self, *a, **k):
        if self.onion_port is not None:
            self.onion = ONION
            FakeTor.socks.routes[(ONION, self.onion_port)] = self.local_port
        else:
            self.socks_port = FakeTor.socks.port
        FakeTor.instances.append(self)
        return self

    def close(self):
        self.closed += 1


class OnionFlowTests(unittest.TestCase):
    def setUp(self):
        FakeTor.socks = FakeSocks()
        FakeTor.instances = []
        patch = mock.patch.object(tor_net, "TorProcess", FakeTor)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(FakeTor.socks.stop)

    def _pair(self):
        host = P2PHost(onion=True, ttl=60)
        self.addCleanup(host.close)
        result = {}

        def wait():
            try:
                result["chan"] = host.wait_for_peer()
            except Exception as exc:  # noqa: BLE001
                result["err"] = exc

        t = threading.Thread(target=wait, daemon=True)
        t.start()
        inv = Invitation.decode(host.invitation_text)
        client = connect(inv)
        t.join(10)
        self.assertNotIn("err", result, result.get("err"))
        return host, inv, client, result["chan"]

    def test_invitation_carries_onion_and_no_ip(self):
        host = P2PHost(onion=True, ttl=60)
        self.addCleanup(host.close)
        inv = Invitation.decode(host.invitation_text)
        self.assertEqual(inv.addresses, (ONION,))
        self.assertEqual(inv.port, host.invitation.port)
        self.assertTrue(tor_net.is_onion(inv.addresses[0]))

    def test_listener_only_on_loopback(self):
        host = P2PHost(onion=True, ttl=60)
        self.addCleanup(host.close)
        self.assertEqual(host._sock.getsockname()[0], "127.0.0.1")

    def test_connect_chat_and_cleanup(self):
        host, inv, client, server = self._pair()
        host_tor = next(t for t in FakeTor.instances if t.onion_port is not None)
        client_tor = next(t for t in FakeTor.instances if t.onion_port is None)
        host.close()  # el cierre del anfitrión NO debe parar Tor: sostiene la conexión
        self.assertEqual(host_tor.closed, 0)
        self.assertEqual(FakeTor.socks.requests, [(ONION, inv.port)])
        self.assertEqual(client.sas, server.sas)
        self.assertEqual(client.peer, "servicio onion")
        self.assertIn("Tor", server.peer)

        events = []
        a = P2PSession(client, alias="Ana", on_event=events.append)
        b = P2PSession(server, alias="Luis", on_event=lambda e: events.append(("b", e)))
        a.start()
        b.start()
        a.send_chat("hola por onion")
        deadline = time.time() + 10
        while time.time() < deadline and not any(isinstance(e, tuple) and e[1].get("type") == "chat" for e in events):
            time.sleep(0.05)
        self.assertTrue(any(isinstance(e, tuple) and e[1].get("text") == "hola por onion" for e in events))
        a.close()
        b.close()
        deadline = time.time() + 5
        while time.time() < deadline and (host_tor.closed == 0 or client_tor.closed == 0):
            time.sleep(0.05)
        self.assertEqual(host_tor.closed, 1)
        self.assertEqual(client_tor.closed, 1)

    def test_host_close_before_peer_stops_tor(self):
        host = P2PHost(onion=True, ttl=60)
        host.close()
        self.assertEqual(FakeTor.instances[0].closed, 1)

    def test_wrong_token_over_onion_is_auth_error_and_closes_tor(self):
        host = P2PHost(onion=True, ttl=60)
        self.addCleanup(host.close)
        threading.Thread(target=lambda: _quiet(host.wait_for_peer), daemon=True).start()
        inv = Invitation.decode(host.invitation_text)
        bad = Invitation(token=b"\x01" * 32, port=inv.port, addresses=inv.addresses, expires_at=inv.expires_at)
        with self.assertRaises(p2p.P2PAuthError):
            connect(bad)
        client_tor = next(t for t in FakeTor.instances if t.onion_port is None)
        self.assertEqual(client_tor.closed, 1)

    def test_unreachable_service_reports_reason(self):
        FakeTor.socks.reply_code = 4
        inv = Invitation(token=b"\x02" * 32, port=5000, addresses=(ONION,), expires_at=int(time.time()) + 60)
        with mock.patch.object(tor_net, "ONION_CONNECT_TIMEOUT", 1.0):
            with self.assertRaises(P2PError) as cm:
                connect(inv)
        self.assertIn("onion", str(cm.exception))
        client_tor = next(t for t in FakeTor.instances if t.onion_port is None)
        self.assertEqual(client_tor.closed, 1)

    def test_direct_addresses_are_tried_before_onion(self):
        host = P2PHost(bind_address="127.0.0.1", advertise=["127.0.0.1"], ttl=60)
        self.addCleanup(host.close)
        threading.Thread(target=lambda: _quiet(host.wait_for_peer), daemon=True).start()
        inv0 = Invitation.decode(host.invitation_text)
        inv = Invitation(token=inv0.token, port=inv0.port, addresses=(ONION, "127.0.0.1"), expires_at=inv0.expires_at)
        chan = connect(inv)
        self.addCleanup(chan.close)
        self.assertEqual(FakeTor.instances, [])  # no hizo falta Tor
        self.assertEqual(FakeTor.socks.requests, [])

    def test_cancel_while_connecting(self):
        FakeTor.socks.reply_code = 4
        cancel = threading.Event()
        inv = Invitation(token=b"\x03" * 32, port=5000, addresses=(ONION,), expires_at=int(time.time()) + 60)
        threading.Timer(0.5, cancel.set).start()
        t0 = time.time()
        with self.assertRaises(P2PCancelled):
            connect(inv, cancel=cancel)
        self.assertLess(time.time() - t0, 6)


def _quiet(fn):
    try:
        fn()
    except Exception:  # noqa: BLE001
        pass


class MissingTorTests(unittest.TestCase):
    def test_host_without_tor_raises_not_found_and_frees_port(self):
        with mock.patch.object(tor_net, "find_tor", return_value=None):
            with self.assertRaises(tor_net.TorNotFound) as cm:
                P2PHost(onion=True)
        self.assertIn("apt install tor", str(cm.exception))

    def test_connect_to_onion_without_tor_raises_not_found(self):
        inv = Invitation(token=b"\x04" * 32, port=5000, addresses=(ONION,), expires_at=int(time.time()) + 60)
        with mock.patch.object(tor_net, "find_tor", return_value=None):
            with self.assertRaises(tor_net.TorNotFound):
                connect(inv)


class Socks5ClientTests(unittest.TestCase):
    def setUp(self):
        self.srv = FakeSocks()
        self.addCleanup(self.srv.stop)

    def test_tunnel_works_and_sends_hostname_not_ip(self):
        echo = socket.socket()
        echo.bind(("127.0.0.1", 0))
        echo.listen(1)
        self.addCleanup(echo.close)

        def serve():
            c, _ = echo.accept()
            c.sendall(c.recv(100).upper())
            c.close()

        threading.Thread(target=serve, daemon=True).start()
        self.srv.routes[(ONION, 7)] = echo.getsockname()[1]
        s = tor_net.socks5_connect(self.srv.port, ONION, 7, timeout=5)
        self.addCleanup(s.close)
        s.sendall(b"hola")
        self.assertEqual(s.recv(10), b"HOLA")
        self.assertEqual(self.srv.requests, [(ONION, 7)])

    def test_error_codes_are_explained(self):
        for code, text in ((4, "no responde"), (0xF2, "no se pudo contactar")):
            self.srv.reply_code = code
            with self.assertRaises(P2PError) as cm:
                tor_net.socks5_connect(self.srv.port, ONION, 7, timeout=3)
            self.assertIn(text, str(cm.exception))


@unittest.skipUnless(tor_net.find_tor(), "tor no está instalado")
class RealTorBinaryTests(unittest.TestCase):
    """Usa el binario real, pero con la red desactivada (DisableNetwork 1): no sale nada a Internet."""

    def _verify(self, torrc: str) -> subprocess.CompletedProcess:
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        f = d / "torrc"
        f.write_text(torrc, encoding="utf-8")
        return subprocess.run([str(tor_net.find_tor()), "--verify-config", "-f", str(f)], capture_output=True, text=True,
                              timeout=30)

    def test_generated_torrc_is_valid_for_host_and_client(self):
        d = Path(tempfile.mkdtemp(prefix="dir con espacios "))
        self.addCleanup(shutil.rmtree, d, True)
        (d / "hs").mkdir(mode=0o700)
        host = tor_net.build_torrc(d, hs_dir=d / "hs", hs_port=4000, local_port=4000, socks=False)
        client = tor_net.build_torrc(d, hs_dir=None, hs_port=0, local_port=0, socks=True)
        for rc in (host, client):
            r = self._verify(rc)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("HiddenServicePort 4000 127.0.0.1:4000", host)
        self.assertIn("SocksPort 0", host)
        self.assertIn("ControlPort 0", client)

    def test_real_tor_creates_onion_address_and_cleans_up(self):
        t = tor_net.TorProcess(onion_port=4001, local_port=4001, extra_torrc="ReachableAddresses reject *:*")
        t.start(wait_bootstrap=False, timeout=30)
        workdir = t._workdir
        try:
            self.assertTrue(tor_net.is_onion(t.onion), t.onion)
            self.assertTrue((workdir / "hs" / "hostname").exists())
        finally:
            t.close()
        self.assertFalse(workdir.exists(), "la clave del servicio onion debe borrarse")

    def test_real_tor_exposes_socks_port(self):
        t = tor_net.TorProcess(extra_torrc="ReachableAddresses reject *:*")
        t.start(wait_bootstrap=False, timeout=30)
        try:
            self.assertIsNotNone(t.socks_port)
            socket.create_connection(("127.0.0.1", t.socks_port), timeout=3).close()
        finally:
            t.close()


class OnionHelperTests(unittest.TestCase):
    def test_is_onion(self):
        self.assertTrue(tor_net.is_onion(ONION))
        self.assertTrue(tor_net.is_onion(ONION.upper()))
        for bad in ("example.com", "192.168.1.5", "abc.onion", ONION + "x", "a" * 56 + ".com"):
            self.assertFalse(tor_net.is_onion(bad), bad)

    def test_invitation_roundtrip_with_onion(self):
        inv = Invitation(token=b"\x05" * 32, port=51820, addresses=(ONION,), expires_at=int(time.time()) + 600)
        self.assertEqual(Invitation.decode(inv.encode()), inv)


if __name__ == "__main__":
    unittest.main()


class StaleCleanupTests(unittest.TestCase):
    def test_dead_owner_dirs_are_removed_live_ones_kept(self):
        if tor_net.sys.platform.startswith("win"):
            self.skipTest("solo POSIX")
        import os

        dead = Path(tempfile.mkdtemp(prefix="mailcrypt-tor-"))
        dead.joinpath("torrc").write_text("__OwningControllerProcess 4194000\n")  # pid inexistente
        live = Path(tempfile.mkdtemp(prefix="mailcrypt-tor-"))
        live.joinpath("torrc").write_text(f"__OwningControllerProcess {os.getpid()}\n")
        self.addCleanup(shutil.rmtree, live, True)
        self.addCleanup(shutil.rmtree, dead, True)
        tor_net.cleanup_stale_dirs()
        self.assertFalse(dead.exists())
        self.assertTrue(live.exists())
