#!/usr/bin/env python3
"""Fail-closed local HTTP forward proxy for untrusted IPTV/HLS inputs.

The proxy is a connection choke point, not a complete OS-level egress firewall.
Every HTTP request and HTTPS CONNECT is resolved here; every DNS answer must be
public, and the selected IP is used directly for connect() to avoid a second
resolution. FFmpeg/FFprobe must be configured to use this proxy.
"""
from __future__ import annotations

import collections
import ipaddress
import socket
import socketserver
import threading
import time
from urllib.parse import urlparse

ALLOWED_PORTS = {80, 443}
# Additional ports are permitted only with a non-empty human-readable reason.
EXTRA_PORT_REASONS: dict[int, str] = {}
AUDIT = collections.Counter()


def port_allowed(port: int, scheme: str | None = None) -> bool:
    if type(port) is not int or not 1 <= port <= 65535:
        return False
    if scheme == "http" and port == 80:
        return True
    if scheme == "https" and port == 443:
        return True
    if scheme is None and port in ALLOWED_PORTS:
        return True
    if scheme == "connect" and port == 443:
        return True
    # Do not silently treat a mismatched default port as a normal HTTP(S) port.
    reason = EXTRA_PORT_REASONS.get(port)
    return isinstance(reason, str) and bool(reason.strip())


def resolve_public(host: str) -> tuple[int, str]:
    """Resolve once; reject the entire answer set if any address is non-global."""
    if not isinstance(host, str) or not host or len(host) > 253:
        raise ValueError("invalid_host")

    try:
        literal = ipaddress.ip_address(host)
        infos = [(socket.AF_INET6 if literal.version == 6 else socket.AF_INET,
                  str(literal))]
    except ValueError:
        try:
            raw = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError("dns_fail") from exc
        infos = []
        seen = set()
        for item in raw:
            family, sockaddr = item[0], item[4]
            address = sockaddr[0]
            key = (family, address)
            if key not in seen:
                infos.append(key)
                seen.add(key)

    if not infos:
        raise ValueError("dns_empty")

    for _family, address in infos:
        try:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError as exc:
            raise ValueError("invalid_dns_answer") from exc
        if (
            not ip.is_global or ip.is_private or ip.is_loopback
            or ip.is_link_local or ip.is_multicast or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError("non_public_ip")
    return infos[0]


class _Handler(socketserver.StreamRequestHandler):
    timeout = 20
    MAX_HEADER_BYTES = 32 * 1024
    MAX_HEADER_LINES = 100

    def handle(self):
        try:
            line = self.rfile.readline(8193)
            if len(line) > 8192 or not line.endswith(b"\n"):
                return self._deny(400)
            parts = line.decode("latin1").strip().split(" ", 2)
            if len(parts) != 3:
                return self._deny(400)
            method, target, _version = parts

            headers = {}
            total = 0
            for _ in range(self.MAX_HEADER_LINES):
                raw = self.rfile.readline(8193)
                total += len(raw)
                if total > self.MAX_HEADER_BYTES or len(raw) > 8192:
                    return self._deny(431)
                if raw in (b"\r\n", b"\n", b""):
                    break
                decoded = raw.decode("latin1")
                if ":" in decoded:
                    key, value = decoded.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            else:
                return self._deny(431)

            method = method.upper()
            if method == "CHECK":
                # DNS policy preflight only. Never connect or return addresses.
                resolve_public(target)
                self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            elif method == "CONNECT":
                host, sep, port_text = target.rpartition(":")
                if not sep:
                    return self._deny(400)
                host = host.strip()
                if host.startswith("[") and host.endswith("]"):
                    host = host[1:-1]
                try:
                    port = int(port_text)
                except ValueError:
                    return self._deny(400)
                self._tunnel(host, port)
            elif method in ("GET", "HEAD"):
                parsed = urlparse(target)
                if parsed.scheme != "http" or not parsed.hostname:
                    return self._deny(400)
                if parsed.username is not None or parsed.password is not None:
                    return self._deny(400)
                self._forward(parsed, method, headers)
            else:
                self._deny(405)
        except Exception as exc:
            try:
                reason = "proxy_error"
                if isinstance(exc, ValueError) and str(exc) in {
                    "non_public_ip", "invalid_host", "dns_empty", "dns_fail",
                    "invalid_dns_answer", "port_not_allowed",
                }:
                    reason = str(exc)
                elif isinstance(exc, TimeoutError):
                    reason = "network_timeout"
                elif isinstance(exc, OSError):
                    reason = "connection_failed"
                self._deny(403, reason)
            except Exception:
                pass

    def _deny(self, code: int, category="proxy_error"):
        reason = {
            400: "Bad Request",
            403: "Forbidden",
            405: "Method Not Allowed",
            431: "Request Header Fields Too Large",
        }.get(code, "Forbidden")
        try:
            self.wfile.write(
                f"HTTP/1.1 {code} {reason}\r\nX-Global3u-Error: {category}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()
            )
            self.wfile.flush()
        except OSError:
            pass

    def _connect_pinned(self, host: str, port: int, scheme: str | None = None):
        if not port_allowed(port, scheme):
            AUDIT["reject:port_not_allowed"] += 1
            raise ValueError("port_not_allowed")
        try:
            family, address = resolve_public(host)
        except ValueError as exc:
            AUDIT[f"reject:{str(exc)}"] += 1
            raise

        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(15)
        try:
            if family == socket.AF_INET6:
                sock.connect((address, port, 0, 0))
            else:
                sock.connect((address, port))
        except Exception:
            sock.close()
            AUDIT["reject:connect_failed"] += 1
            raise
        AUDIT["allow:connect"] += 1
        return sock

    def _tunnel(self, host: str, port: int):
        if not host:
            return self._deny(400)
        upstream = self._connect_pinned(host, port, "connect")
        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            self._relay(upstream)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _forward(self, parsed, method: str, headers: dict):
        try:
            port = parsed.port or 80
        except ValueError:
            return self._deny(400)
        upstream = self._connect_pinned(parsed.hostname, port, "http")

        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        # Strip proxy-only and hop-by-hop headers before forwarding.
        connection_tokens = {
            token.strip().lower()
            for token in headers.get("connection", "").split(",")
            if token.strip()
        }
        blocked = {
            "host", "connection", "proxy-connection", "proxy-authorization",
            "proxy-authenticate", "keep-alive", "te", "trailer", "upgrade",
        } | connection_tokens

        host_header = parsed.hostname
        if ":" in host_header and not host_header.startswith("["):
            host_header = f"[{host_header}]"
        if parsed.port:
            host_header = f"{host_header}:{parsed.port}"
        request_lines = [f"{method} {path} HTTP/1.1", f"Host: {host_header}"]
        for key, value in headers.items():
            if key not in blocked:
                request_lines.append(f"{key}: {value}")
        request_lines.extend(("Connection: close", "", ""))

        try:
            upstream.sendall("\r\n".join(request_lines).encode("latin1"))
            self._relay(upstream)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _relay(self, upstream):
        self.connection.settimeout(30)
        upstream.settimeout(30)

        def pump(source, destination):
            try:
                while True:
                    data = source.recv(65536)
                    if not data:
                        break
                    destination.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    destination.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        upstream_to_client = threading.Thread(
            target=pump, args=(upstream, self.connection), daemon=True
        )
        upstream_to_client.start()
        pump(self.connection, upstream)
        try:
            upstream.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        upstream_to_client.join(timeout=5)


class _ThreadingProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = False
    block_on_close = True


class EgressProxy:
    def __init__(self, listener=None):
        self.server = _ThreadingProxyServer(
            ("127.0.0.1", 0), _Handler, bind_and_activate=listener is None
        )
        if listener is not None:
            self.server.socket.close()
            self.server.socket = listener
            self.server.server_address = listener.getsockname()
        self.external_listener = listener is not None
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
            name="iptv-egress-proxy", daemon=True
        )

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def health_check(self, timeout=2.0):
        """A local-only probe; CONNECT to loopback must be rejected by policy."""
        deadline = time.monotonic() + timeout
        last_error = None
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5) as sock:
                    sock.sendall(
                        b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n"
                        b"Host: 127.0.0.1:443\r\n\r\n"
                    )
                    response = sock.recv(256)
                    if response.startswith(b"HTTP/1.1 403"):
                        return True
                    last_error = RuntimeError("proxy_health_policy_unexpected")
            except OSError as exc:
                last_error = exc
            time.sleep(0.02)
        raise RuntimeError("egress_proxy_health_check_failed") from last_error

    def __enter__(self):
        self.thread.start()
        try:
            if not self.external_listener:
                self.health_check()
        except Exception:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=2)
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


if __name__ == "__main__":
    with EgressProxy() as proxy:
        print(proxy.url, flush=True)
        threading.Event().wait()
