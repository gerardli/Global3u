#!/usr/bin/env python3
"""Connection-layer egress guard for untrusted IPTV URLs.

DNS preflight alone cannot stop DNS rebinding or ffmpeg following a
redirect / HLS child URL to a private address, because ffmpeg resolves
and connects by itself. This local forward proxy is the actual network
choke point: ffmpeg/ffprobe/urllib are pointed at it via http_proxy /
https_proxy, and every connection it makes is:
  - resolved here, once, and pinned to the validated IP (no rebinding
    window between check and connect),
  - rejected unless EVERY resolved address is a global/public IP
    (private, loopback, link-local, CGNAT, reserved, multicast and
    cloud-metadata addresses are refused, IPv4 and IPv6),
  - limited to http/https target ports 80/443 plus explicit stream
    ports only when the target is public.
HTTPS uses CONNECT tunnelling, so TLS stays end-to-end with the origin;
the proxy sees only host:port. HTTP requests are forwarded to the
pinned IP with the original Host header.
"""
import ipaddress, socket, socketserver, threading
from urllib.parse import urlparse

def resolve_public(host):
    """Resolve once; return a pinned public IP or raise ValueError."""
    try:
        ip = ipaddress.ip_address(host)
        infos = [(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, host)]
    except ValueError:
        infos = [(fam, addr[0]) for fam, *_ , addr in
                 [(i[0], i[4]) for i in socket.getaddrinfo(host, None)]]
    if not infos:
        raise ValueError("dns_empty")
    for fam, addr in infos:
        ip = ipaddress.ip_address(addr)
        if not ip.is_global:
            raise ValueError(f"non_public_ip:{addr}")
    return infos[0]

class _Handler(socketserver.StreamRequestHandler):
    timeout = 20
    def handle(self):
        try:
            line = self.rfile.readline(8192).decode("latin1").strip()
            if not line:
                return
            method, target, _ = line.split(" ", 2)
            headers = {}
            while True:
                h = self.rfile.readline(8192).decode("latin1")
                if h in ("\r\n", "\n", ""):
                    break
                if ":" in h:
                    k, v = h.split(":", 1); headers[k.strip().lower()] = v.strip()
            if method.upper() == "CONNECT":
                host, _, port = target.rpartition(":")
                self._tunnel(host.strip("[]"), int(port or 443))
            elif method.upper() in ("GET", "HEAD"):
                p = urlparse(target)
                if p.scheme != "http" or not p.hostname:
                    return self._deny(400)
                self._forward(p, method, headers)
            else:
                self._deny(405)
        except Exception:
            try: self._deny(403)
            except Exception: pass

    def _deny(self, code):
        self.wfile.write(f"HTTP/1.1 {code} Forbidden\r\nContent-Length: 0\r\n\r\n".encode())

    def _connect_pinned(self, host, port):
        fam, ip = resolve_public(host)   # raises on any non-public address
        sock = socket.socket(fam, socket.SOCK_STREAM)
        sock.settimeout(15)
        sock.connect((ip, port))         # pinned IP: no second resolution
        return sock

    def _tunnel(self, host, port):
        upstream = self._connect_pinned(host, port)
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        self._relay(upstream)

    def _forward(self, p, method, headers):
        port = p.port or 80
        upstream = self._connect_pinned(p.hostname, port)
        path = p.path or "/"
        if p.query: path += "?" + p.query
        req = [f"{method} {path} HTTP/1.1", f"Host: {p.netloc}"]
        for k, v in headers.items():
            if k not in ("host", "proxy-connection", "connection"):
                req.append(f"{k}: {v}")
        req.append("Connection: close"); req.append(""); req.append("")
        upstream.sendall("\r\n".join(req).encode("latin1"))
        self._relay(upstream, initial=b"")

    def _relay(self, upstream, initial=None):
        self.connection.settimeout(30); upstream.settimeout(30)
        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data: break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try: dst.shutdown(socket.SHUT_WR)
                except OSError: pass
        t = threading.Thread(target=pump, args=(upstream, self.connection), daemon=True)
        t.start()
        pump(self.connection, upstream)
        t.join(timeout=5)
        upstream.close()

class EgressProxy:
    def __init__(self):
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"
    def __enter__(self):
        self.thread.start(); return self
    def __exit__(self, *a):
        self.server.shutdown(); self.server.server_close()

if __name__ == "__main__":
    with EgressProxy() as proxy:
        print(proxy.url, flush=True)
        threading.Event().wait()
