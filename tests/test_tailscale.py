"""Pruebas de la integración con Tailscale usando un ejecutable falso que imita la salida de la CLI real."""

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from mailcrypt import tailscale_net as ts
from mailcrypt.p2p import P2PCancelled, P2PHost, connect

FAKE = r"""#!/bin/bash
D="$FAKE_TS_DIR"
state=$(cat "$D/state")
case "$1" in
  status)
    case "$state" in
      running) echo '{"BackendState":"Running","TailscaleIPs":["fd7a:115c:a1e0::1","100.101.102.103"],"Self":{"HostName":"pc","DNSName":"pc.tail1234.ts.net.","TailscaleIPs":["fd7a:115c:a1e0::1","100.101.102.103"],"Online":true}}' ;;
      needs_login) echo '{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/abc123","TailscaleIPs":null,"Self":null}' ;;
      stopped) echo '{"BackendState":"Stopped","TailscaleIPs":null,"Self":null}' ;;
      broken) echo 'Failed to connect to local Tailscale service; is Tailscaled running?' >&2; exit 1 ;;
      evil) echo '{"BackendState":"NeedsLogin","AuthURL":"https://evil.example.com/a/x","TailscaleIPs":["8.8.8.8","100.64.0.5"]}' ;;
    esac ;;
  up)
    if [ -f "$D/deny" ] && [ ! -f "$D/operator" ]; then echo "Access denied: checkprefs access denied" >&2; exit 1; fi
    echo "To authenticate, visit:" >&2
    echo "  https://login.tailscale.com/a/abc123" >&2
    echo "  http://evil.example.com/steal" >&2
    sleep "${FAKE_TS_DELAY:-0.3}"
    echo running > "$D/state"; echo "Success." ;;
  set) echo "$@" > "$D/operator" ;;
  down) if [ -f "$D/deny" ] && [ ! -f "$D/operator" ]; then echo "Access denied" >&2; exit 1; fi; echo stopped > "$D/state" ;;
esac
"""


class FakeTailscale(unittest.TestCase):
    def setUp(self):
        if sys.platform.startswith("win"):
            self.skipTest("el ejecutable falso de Tailscale es un script bash (se prueba en Linux)")
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        exe = self.dir / "tailscale"
        exe.write_text(FAKE)
        exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
        env = mock.patch.dict(os.environ, {"MAILCRYPT_TAILSCALE": str(exe), "FAKE_TS_DIR": str(self.dir),
                                           "MAILCRYPT_PKEXEC": "/no/existe"})
        env.start()
        self.addCleanup(env.stop)
        self.set_state("running")

    def set_state(self, s):
        (self.dir / "state").write_text(s)


class StatusTests(FakeTailscale):
    def test_running(self):
        st = ts.status()
        self.assertTrue(st.running)
        self.assertEqual(st.ip4, "100.101.102.103")  # IPv4 primero aunque venga después
        self.assertEqual(st.dns_name, "pc.tail1234.ts.net")
        self.assertIn("100.101.102.103", st.summary)

    def test_needs_login_exposes_only_safe_url(self):
        self.set_state("needs_login")
        st = ts.status()
        self.assertEqual(st.state, "needs_login")
        self.assertFalse(st.running)
        self.assertEqual(st.auth_url, "https://login.tailscale.com/a/abc123")

    def test_stopped(self):
        self.set_state("stopped")
        self.assertEqual(ts.status().state, "stopped")

    def test_hostile_json_is_filtered(self):
        self.set_state("evil")
        st = ts.status()
        self.assertEqual(st.auth_url, "")  # dominio ajeno: no se ofrece
        self.assertEqual(st.ips, ("100.64.0.5",))  # 8.8.8.8 no es una IP de Tailscale

    def test_daemon_down_is_explained(self):
        self.set_state("broken")
        st = ts.status()
        self.assertFalse(st.running)
        self.assertIn("systemctl", st.error)

    def test_not_installed(self):
        with mock.patch.dict(os.environ, {"MAILCRYPT_TAILSCALE": "/no/existe"}), mock.patch.object(
            ts.shutil, "which", return_value=None
        ), mock.patch.object(ts, "find_tailscale", return_value=None):
            st = ts.status()
        self.assertFalse(st.installed)
        self.assertIn("tailscale.com/download", st.error)


class UpDownTests(FakeTailscale):
    def test_up_reports_only_safe_login_url_and_ends_running(self):
        self.set_state("needs_login")
        urls = []
        st = ts.up(on_auth_url=urls.append, timeout=20)
        self.assertEqual(urls, ["https://login.tailscale.com/a/abc123"])  # http://evil... se ignora
        self.assertTrue(st.running)

    def test_up_when_already_running_does_nothing(self):
        urls = []
        self.assertTrue(ts.up(on_auth_url=urls.append).running)
        self.assertEqual(urls, [])

    def test_permission_error_is_explained(self):
        self.set_state("stopped")
        (self.dir / "deny").write_text("1")
        with self.assertRaises(ts.TailscaleError) as cm:
            ts.up(timeout=10)
        self.assertIn("--operator", str(cm.exception))

    def _fake_pkexec(self, ok=True):
        pk = self.dir / "pkexec"
        pk.write_text('#!/bin/bash\n' + ('exec "$@"\n' if ok else 'exit 126\n'))
        pk.chmod(0o755)
        return mock.patch.dict(os.environ, {"MAILCRYPT_PKEXEC": str(pk)})

    def test_missing_permission_is_granted_graphically(self):
        self.set_state("stopped")
        (self.dir / "deny").write_text("1")
        with self._fake_pkexec():
            st = ts.up(timeout=10)
        self.assertTrue(st.running)
        self.assertIn("--operator=", (self.dir / "operator").read_text())

    def test_permission_dialog_refused_falls_back_to_instructions(self):
        self.set_state("stopped")
        (self.dir / "deny").write_text("1")
        with self._fake_pkexec(ok=False):
            with self.assertRaises(ts.TailscaleError) as cm:
                ts.up(timeout=10)
        self.assertIn("--operator", str(cm.exception))

    def test_down_grants_permission_too(self):
        (self.dir / "deny").write_text("1")
        with self._fake_pkexec():
            ts.down()
        self.assertEqual(ts.status().state, "stopped")

    def test_cancel_terminates_process(self):
        self.set_state("needs_login")
        cancel = threading.Event()
        threading.Timer(0.3, cancel.set).start()
        with mock.patch.dict(os.environ, {"FAKE_TS_DELAY": "30"}):
            with self.assertRaises(P2PCancelled):
                ts.up(cancel=cancel, timeout=20)
        self.assertEqual((self.dir / "state").read_text().strip(), "needs_login")

    def test_timeout(self):
        self.set_state("needs_login")
        with mock.patch.dict(os.environ, {"FAKE_TS_DELAY": "30"}):
            with self.assertRaises(ts.TailscaleError):
                ts.up(timeout=1)

    def test_down(self):
        ts.down()
        self.assertEqual(ts.status().state, "stopped")


class HelperTests(unittest.TestCase):
    def test_is_tailscale_ip(self):
        for ok in ("100.64.0.1", "100.101.102.103", "100.127.255.254", "fd7a:115c:a1e0::5"):
            self.assertTrue(ts.is_tailscale_ip(ok), ok)
        for bad in ("100.63.255.255", "100.128.0.1", "192.168.1.5", "8.8.8.8", "example.com", "fe80::1", ""):
            self.assertFalse(ts.is_tailscale_ip(bad), bad)

    def test_safe_auth_url(self):
        self.assertTrue(ts.safe_auth_url("https://login.tailscale.com/a/abc"))
        self.assertTrue(ts.safe_auth_url("https://tailscale.com/x"))
        for bad in ("http://login.tailscale.com/a", "https://tailscale.com.evil.com/a", "https://evil.com/?https://tailscale.com",
                    "https://user@login.tailscale.com/a", "javascript:alert(1)", "file:///etc/passwd", ""):
            self.assertFalse(ts.safe_auth_url(bad), bad)

    def test_can_bind(self):
        self.assertTrue(ts.can_bind("127.0.0.1"))
        self.assertFalse(ts.can_bind("100.64.0.1"))  # no es una IP de este equipo


class HostIntegrationTests(FakeTailscale):
    def test_require_running_checks_bind(self):
        with self.assertRaises(ts.TailscaleError) as cm:
            ts.require_running()  # la IP falsa 100.101.102.103 no existe en este equipo
        self.assertIn("no está disponible", str(cm.exception))
        self.set_state("stopped")
        with self.assertRaises(ts.TailscaleError) as cm:
            ts.require_running()
        self.assertIn("no está activo", str(cm.exception))

    def test_host_bound_to_the_vpn_ip_only_and_advertises_it(self):
        # 127.0.0.1 hace de «IP de Tailscale» (es la única que se puede enlazar en el entorno de pruebas)
        host = P2PHost(bind_address="127.0.0.1", advertise=["127.0.0.1"], ttl=60)
        self.addCleanup(host.close)
        self.assertEqual(host._sock.getsockname()[0], "127.0.0.1")
        from mailcrypt.p2p import Invitation

        result = {}
        t = threading.Thread(target=lambda: result.setdefault("c", host.wait_for_peer()), daemon=True)
        t.start()
        chan = connect(Invitation.decode(host.invitation_text))
        self.addCleanup(chan.close)
        t.join(10)
        self.addCleanup(result["c"].close)
        self.assertEqual(chan.sas, result["c"].sas)
        self.assertEqual(host.invitation.addresses, ("127.0.0.1",))


class CliTests(FakeTailscale):
    def run_cli(self, *argv):
        import contextlib
        import io

        from mailcrypt import cli

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_estado_running(self):
        code, out, _ = self.run_cli("tailscale", "estado")
        self.assertEqual(code, 0)
        self.assertIn("100.101.102.103", out)

    def test_estado_stopped_returns_error_code(self):
        self.set_state("stopped")
        code, out, _ = self.run_cli("tailscale")
        self.assertEqual(code, 1)
        self.assertIn("desactivado", out)

    def test_activar_prints_safe_login_link(self):
        self.set_state("needs_login")
        code, out, err = self.run_cli("tailscale", "activar")
        self.assertEqual(code, 0)
        self.assertIn("https://login.tailscale.com/a/abc123", err)
        self.assertNotIn("evil.example.com", err)

    def test_p2p_recibir_tailscale_requires_active(self):
        self.set_state("stopped")
        code, _, err = self.run_cli("p2p", "recibir", "--tailscale", "-d", str(self.dir))
        self.assertEqual(code, 1)
        self.assertIn("no está activo", err)

    def test_tor_and_tailscale_are_exclusive(self):
        code, _, err = self.run_cli("p2p", "recibir", "--tor", "--tailscale", "-d", str(self.dir))
        self.assertEqual(code, 1)
        self.assertIn("no los dos", err)


if __name__ == "__main__":
    unittest.main()
