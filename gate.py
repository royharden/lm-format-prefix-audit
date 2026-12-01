"""Linux-only, process-local seccomp execution gate; no host policy changes."""
import argparse
import ctypes
import errno
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def deny_network():
    lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                   ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW; bad arch is killed.
    if not ctx:
        raise RuntimeError("seccomp_init failed")
    try:
        for name in (b"connect", b"bind", b"sendto", b"sendmsg", b"sendmmsg",
                     b"io_uring_setup"):
            number = lib.seccomp_syscall_resolve_name(name)
            if number < 0 or lib.seccomp_rule_add(ctx, 0x50000 | errno.EPERM,
                                                number, 0) != 0:
                raise RuntimeError(f"cannot deny {name!r}")
        # libseccomp sets no_new_privs; filter is inherited across fork/exec.
        if lib.seccomp_load(ctx) != 0:
            raise RuntimeError("seccomp_load failed")
    finally:
        lib.seccomp_release(ctx)


def probe():
    status = Path("/proc/self/status").read_text()
    assert "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status
    results = []
    for family, address in ((socket.AF_INET, ("127.0.0.1", 9)),
                            (socket.AF_INET6, ("::1", 9)),
                            (socket.AF_UNIX, "\0osi54-never-bound")):
        for operation in ("connect", "bind"):
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                try:
                    getattr(sock, operation)(address)
                except OSError as exc:
                    assert exc.errno == errno.EPERM, (operation, exc)
                    results.append([family.name, operation, "EPERM"])
                else:
                    raise RuntimeError(f"OS gate failed: {operation}")
    print(json.dumps({"policy": "libseccomp ERRNO(EPERM)",
                      "pid": os.getpid(), "denials": results}), flush=True)


def main():
    if sys.argv[1:] == ["--child-probe"]:
        probe()
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe-only", action="store_true")
    parser.add_argument("--upstream", type=Path, help="checkout of the documented LMFE pin")
    args = parser.parse_args()
    if not args.probe_only and args.upstream is None:
        parser.error("--upstream is required for contract checks")
    upstream = args.upstream.resolve() if args.upstream is not None else None

    # Whitelist a new environment: no credentials, proxies, user config or exporters.
    with tempfile.TemporaryDirectory(prefix="osi54-") as isolated:
        os.environ.clear()
        os.environ.update({"PATH": "/usr/bin:/bin", "HOME": isolated,
                           "XDG_CONFIG_HOME": isolated, "XDG_CACHE_HOME": isolated,
                           "TMPDIR": isolated, "PYTHONNOUSERSITE": "1",
                           "PYTHONDONTWRITEBYTECODE": "1", "LC_ALL": "C.UTF-8",
                           "OTEL_SDK_DISABLED": "true", "OTEL_TRACES_EXPORTER": "none",
                           "OTEL_METRICS_EXPORTER": "none", "OTEL_LOGS_EXPORTER": "none",
                           "HF_HUB_OFFLINE": "1", "HF_HUB_DISABLE_TELEMETRY": "1",
                           "DO_NOT_TRACK": "1"})
        deny_network()
        probe()
        subprocess.run([sys.executable, "-I", "-B", __file__, "--child-probe"], check=True)
        if not args.probe_only:
            checks = Path(__file__).with_name("run_checks.py")
            subprocess.run([sys.executable, "-I", "-B", checks, upstream], check=True)


if __name__ == "__main__":
    main()
