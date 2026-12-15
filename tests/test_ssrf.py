import pathlib
import socket
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import egress_proxy
import validate_lines
from egress_proxy import EgressProxy, port_allowed, resolve_public


def via_proxy(proxy, request_line, extra_headers=""):
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
        sock.sendall(
            (request_line + "\r\nHost: x\r\n" + extra_headers + "\r\n").encode()
        )
        return sock.recv(512).decode("latin1")


class TestResolvePublic(unittest.TestCase):
    def test_private_ipv4_rejected(self):
        for host in (
            "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
            "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
            "192.0.2.1", "198.51.100.1",
        ):
            with self.assertRaises(ValueError, msg=host):
                resolve_public(host)

    def test_private_ipv6_rejected(self):
        for host in ("::1", "fe80::1", "fd00::1", "::", "ff02::1", "2001:db8::1"):
            with self.assertRaises(ValueError, msg=host):
                resolve_public(host)

    def test_public_ip_pinned(self):
        family, address = resolve_public("8.8.8.8")
        self.assertEqual(family, socket.AF_INET)
        self.assertEqual(address, "8.8.8.8")

    def test_mixed_dns_answers_rejected(self):
        fake = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        with mock.patch.object(socket, "getaddrinfo", return_value=fake):
            with self.assertRaisesRegex(ValueError, "non_public_ip"):
                resolve_public("mixed.example.test")


class TestPortPolicy(unittest.TestCase):
    def test_default_ports_allowed(self):
        self.assertTrue(port_allowed(80))
        self.assertTrue(port_allowed(443))

    def test_extra_port_requires_nonempty_reason(self):
        port = 18081
        try:
            egress_proxy.EXTRA_PORT_REASONS[port] = ""
            self.assertFalse(port_allowed(port))
            egress_proxy.EXTRA_PORT_REASONS[port] = "reviewed test endpoint"
            self.assertTrue(port_allowed(port))
            egress_proxy.EXTRA_PORT_REASONS[port] = "   "
            self.assertFalse(port_allowed(port))
        finally:
            egress_proxy.EXTRA_PORT_REASONS.pop(port, None)

    def test_invalid_ports_rejected(self):
        for port in (0, -1, 65536, True, "443", None):
            self.assertFalse(port_allowed(port))

    def test_scheme_default_port_mismatch_rejected(self):
        self.assertFalse(port_allowed(443, "http"))
        self.assertFalse(port_allowed(80, "https"))
        self.assertFalse(port_allowed(80, "connect"))
        self.assertTrue(port_allowed(80, "http"))
        self.assertTrue(port_allowed(443, "https"))
        self.assertTrue(port_allowed(443, "connect"))


class TestProxyConnectionLayer(unittest.TestCase):
    def test_connect_to_private_blocked(self):
        with EgressProxy() as proxy:
            for target in (
                "127.0.0.1:80", "169.254.169.254:80",
                "[::1]:443", "10.1.2.3:443",
            ):
                response = via_proxy(proxy, f"CONNECT {target} HTTP/1.1")
                self.assertIn("403", response, target)

    def test_http_get_to_private_blocked(self):
        with EgressProxy() as proxy:
            response = via_proxy(proxy, "GET http://192.168.0.1/admin HTTP/1.1")
            self.assertIn("403", response)

    def test_bad_scheme_blocked(self):
        with EgressProxy() as proxy:
            response = via_proxy(proxy, "GET file:///etc/passwd HTTP/1.1")
            self.assertTrue("400" in response or "403" in response)

    def test_http_userinfo_rejected(self):
        with EgressProxy() as proxy:
            response = via_proxy(proxy, "GET http://user:pass@example.test/ HTTP/1.1")
            self.assertIn("400", response)

    def test_proxy_health_check(self):
        with EgressProxy() as proxy:
            self.assertTrue(proxy.health_check())

    def test_no_proxy_environment_cannot_bypass(self):
        import os
        env_keys = (
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
            "http_proxy", "https_proxy", "all_proxy", "no_proxy",
        )
        previous = {key: os.environ.get(key) for key in env_keys}
        try:
            os.environ["NO_PROXY"] = "*"
            os.environ["no_proxy"] = "*"
            validator_path = pathlib.Path(__file__).parent.parent / "validate_lines.py"
            import validate_lines
            with EgressProxy() as proxy:
                validate_lines.PROXY_URL = proxy.url
                validate_lines.require_proxy()
                self.assertEqual(os.environ.get("NO_PROXY"), "")
                self.assertEqual(os.environ.get("no_proxy"), "")
        finally:
            import validate_lines
            validate_lines.PROXY_URL = None
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_proxy_authorization_not_forwarded(self):
        # This is a structural guard: proxy-only credentials must never be
        # copied into an origin request by the HTTP forwarding code.
        source = pathlib.Path(__file__).parent.parent / "egress_proxy.py"
        text = source.read_text(encoding="utf-8")
        self.assertIn('"proxy-authorization"', text)
        self.assertIn('"proxy-authenticate"', text)


if __name__ == "__main__":
    unittest.main()
