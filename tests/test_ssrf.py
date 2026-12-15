import pathlib, socket, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import egress_proxy
from egress_proxy import EgressProxy, resolve_public

def via_proxy(proxy, request_line):
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
        s.sendall((request_line + "\r\nHost: x\r\n\r\n").encode())
        return s.recv(200).decode("latin1")

class TestResolvePublic(unittest.TestCase):
    def test_private_ipv4_rejected(self):
        for host in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
                     "169.254.169.254", "100.64.0.1", "0.0.0.0"):
            with self.assertRaises(ValueError, msg=host):
                resolve_public(host)
    def test_private_ipv6_rejected(self):
        for host in ("::1", "fe80::1", "fd00::1", "::"):
            with self.assertRaises(ValueError, msg=host):
                resolve_public(host)
    def test_public_ip_pinned(self):
        fam, ip = resolve_public("8.8.8.8")
        self.assertEqual(ip, "8.8.8.8")

class TestProxyConnectionLayer(unittest.TestCase):
    def test_connect_to_private_blocked(self):
        with EgressProxy() as p:
            for target in ("127.0.0.1:80", "169.254.169.254:80", "[::1]:443", "10.1.2.3:443"):
                resp = via_proxy(p, f"CONNECT {target} HTTP/1.1")
                self.assertIn("403", resp, target)
    def test_http_get_to_private_blocked(self):
        with EgressProxy() as p:
            resp = via_proxy(p, "GET http://192.168.0.1/admin HTTP/1.1")
            self.assertIn("403", resp)
    def test_bad_scheme_blocked(self):
        with EgressProxy() as p:
            resp = via_proxy(p, "GET file:///etc/passwd HTTP/1.1")
            self.assertTrue("400" in resp or "403" in resp)

if __name__ == "__main__":
    unittest.main()
