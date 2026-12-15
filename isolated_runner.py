"""Run the client with loopback only. The host proxy accepts on a borrowed FD."""
import os
import pathlib
import socket
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent


def run_isolated(args, *, test_client=None, timeout=900):
    """No host network route, no persistent namespace, no unisolated fallback."""
    from egress_proxy import EgressProxy

    if sys.platform != "linux" or os.getuid() == 0:
        raise RuntimeError("unprivileged_linux_runner_required")
    # Only system binaries run as root. All repository code runs after setpriv.
    bootstrap = (
        '/usr/sbin/ip link set lo up && exec /usr/bin/setpriv '
        '--bounding-set=-all --inh-caps=-all --ambient-caps=-all '
        '--no-new-privs --clear-groups --reuid "$1" --regid "$2" -- '
        '/usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 "$3" -I "$4" "${@:5}"'
    )
    command = [
        "/usr/bin/sudo", "-n", "/usr/bin/unshare", "--net", "--",
        "/bin/bash", "--noprofile", "--norc", "-ec", bootstrap, "netns",
        str(os.getuid()), str(os.getgid()), sys.executable, str(ROOT / "isolated_runner.py"),
        str(os.stat("/proc/self/ns/net").st_ino), str(test_client or ""), *args,
    ]
    parent, child = socket.socketpair()
    with parent, child, subprocess.Popen(command, stdin=child, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE) as process:
        child.close()
        parent.settimeout(20)
        errors = b""
        try:
            msg, fds, _, _ = socket.recv_fds(parent, 1, 1)
            if msg != b"L" or len(fds) != 1:
                raise RuntimeError("namespace_bootstrap_failed")
            with socket.socket(fileno=fds[0]) as listener, EgressProxy(listener) as proxy:
                parent.sendall(b"Y")
                output, errors = process.communicate(timeout=timeout)
        except BaseException:
            parent.close()
            process.kill()
            output, errors = process.communicate(timeout=10)
            raise
        finally:
            # Never forward arbitrary stderr, URLs or media metadata from the worker.
            for line in errors.decode(errors="replace").splitlines():
                if line.startswith(("AssertionError:", "RuntimeError:", "OSError:",
                                    "PermissionError:", "FileNotFoundError:", "sudo:")):
                    print("worker_error", line.split(":")[0])
        if process.returncode:
            raise RuntimeError("isolated_client_failed")
        return output


def _restrict_sockets():
    """Deny filesystem Unix sockets (host daemons) and asynchronous ring creation."""
    import ctypes as c

    class Compare(c.Structure):
        _fields_ = [("arg", c.c_uint), ("op", c.c_uint),
                    ("a", c.c_uint64), ("b", c.c_uint64)]

    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.restype = c.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [c.c_void_p, c.c_uint, c.c_int, c.c_uint,
                                           c.POINTER(Compare)]
    lib.seccomp_load.argtypes = lib.seccomp_release.argtypes = [c.c_void_p]
    ctx = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError("seccomp_init_failed")
    try:
        # SCMP_CMP_EQ, SCMP_ACT_ERRNO(EPERM). Also deny async socket creation.
        for name, arg in [(b"socket", Compare(0, 4, socket.AF_UNIX, 0)),
                          (b"io_uring_setup", None)]:
            nr = lib.seccomp_syscall_resolve_name(name)
            if nr < 0 or lib.seccomp_rule_add_array(ctx, 0x50001, nr, int(arg is not None),
                                                     c.pointer(arg) if arg else None):
                raise RuntimeError("seccomp_rule_failed")
        if lib.seccomp_load(ctx):
            raise RuntimeError("seccomp_load_failed")
    finally:
        lib.seccomp_release(ctx)


def _worker():
    parent_ns, test_client = sys.argv[1:3]
    del sys.argv[1:3]
    status = dict(line.split(":", 1) for line in pathlib.Path("/proc/self/status")
                  .read_text().splitlines() if ":" in line)
    if (os.getuid() == 0 or int(status["CapBnd"], 16) or int(status["CapEff"], 16)
            or int(status["NoNewPrivs"]) != 1
            or os.stat("/proc/self/ns/net").st_ino == int(parent_ns)
            or [name for _, name in socket.if_nameindex()] != ["lo"]):
        raise RuntimeError("unsafe_namespace")
    with socket.socket(fileno=0) as control, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(64)
        endpoint = listener.getsockname()
        socket.send_fds(control, [b"L"], [listener.fileno()])
        if control.recv(1) != b"Y":
            raise RuntimeError("proxy_unavailable")
    os.open(os.devnull, os.O_RDONLY)
    _restrict_sockets()
    with socket.create_connection(endpoint, timeout=3) as probe:
        probe.sendall(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
        if not probe.recv(256).startswith(b"HTTP/1.1 403"):
            raise RuntimeError("proxy_health_failed")
    proxy = "http://%s:%d" % endpoint
    if test_client:
        os.execv(sys.executable, [sys.executable, "-I", test_client, proxy, *sys.argv[1:]])
    sys.path.insert(0, str(ROOT))
    from validate_lines import _validate_isolated
    _validate_isolated(proxy)


if __name__ == "__main__":
    _worker()
