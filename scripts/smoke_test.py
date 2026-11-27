#!/usr/bin/env python3

"""End-to-end smoke test for multiplexd.

This is a multi-scenario suite that exercises the daemon the way real
deployments do, rather than a single happy-path run.  It builds live
server/client topologies and runs a battery of scenarios against each:

Load topology (plain bidirectional, single tunnel, API enabled)
  * forward_integrity   - bulk forward transfer, byte-exact verification
  * reverse_integrity   - bulk reverse transfer, byte-exact verification
  * concurrent_streams  - many simultaneous request/response streams
  * half_close          - FIN-based half-close preserved end to end
  * coexistence         - bulk transfers must not starve interactive pings (DRR)
  * random_fuzz         - randomized connect/send/recv/close/RST churn
  * observability       - GET/POST /stats, /metrics, /config, /healthy
  * hot_reload          - PUT /config drains and reloads with streams active
  * graceful_shutdown   - SIGTERM with connections still open exits 0

Parallel topology (identity routing, N mux tunnels)
  * parallel_tunnels    - concurrent streams spread across N sessions, both
                          directions, byte-exact verification

UDP topology (lossymux enabled on both ends, plain and identity-routed pairs)
  * udp_forward         - datagram echo client listen -> server connect target
  * udp_reverse         - datagram echo server listen -> client connect target
  * udp_burst           - a burst of datagrams: echoes arrive intact (best
                          effort, so some may be dropped)
  * udp_stats           - /stats "Datagrams" counts the relayed traffic
  * udp_identity        - datagram echo over identity.listen routing
  * udp_multiflow       - distinct source sockets receive only their own replies
  * udp_tcp_coexistence - TCP and UDP exchange data on the same listener ports

Multi-peer topology (one hub, two spokes, distinct backend markers)
  * identity_multi_peer - concurrent TCP routes select the correct named peer
  * udp_multi_peer      - UDP routes select the correct peer and source socket

Unilateral lossymux topologies (server-only and client-only offers)
  * udp_negotiation     - UDP is dropped while TCP continues in both directions

Resumption topology (single tunnel through a kill-able TCP relay)
  * session_resumption  - transport is RST mid-transfer; the client reconnects
                          and replays unacked frames; the byte stream survives
                          intact and the Reconnects counter advances

Each scenario passes or fails independently; the suite prints a summary table
and exits non-zero if any scenario failed.

Usage::

    python3 scripts/smoke_test.py [options]

    --build-dir DIR   CMake build directory (default: build)
    --log-dir   DIR   Log and work directory (default: a new
                      build/smoke_<timestamp>)
    --seed      INT   Random seed for reproducibility
    --duration  FLOAT Time budget (s) for time-based scenarios (default: 8)
    --quick           Smaller sizes/counts for a fast run
    --only      LIST  Comma-separated scenario names to run (default: all)
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import random
import re
import select
import shlex
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BUILD_DIR = ROOT / "build"

# The management API is loopback-only; never route its requests through an
# ambient http_proxy/https_proxy (which would 403 or fail to reach 127.0.0.1).
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# SO_LINGER value that triggers an RST on close instead of a graceful FIN.
_LINGER_RST = struct.pack("ii", 1, 0)

_CHUNK = 65536

_ACTIONS = ["connect", "send_small", "send_large",
            "recv", "close_graceful", "close_abrupt"]
_WEIGHTS = [4,          3,            2,            5,     2,               1]

# Built-in self-signed RSA-4096 certificate (CN/subjectAltName=DNS:test.example)
# and its key, used when the build under test lacks the OpenSSL-only --gencerts
# tool.  Kept identical to src/tlsutil_test.c's test_cert_pem/test_key_pem so
# the same backend-agnostic pair authenticates both peers via mutual pinning.
BUILTIN_CERT_PEM = """\
-----BEGIN CERTIFICATE-----
MIIFKjCCAxKgAwIBAgIUM70vOlOUSVk9dQ7tbW/ih/8sKCwwDQYJKoZIhvcNAQEL
BQAwFzEVMBMGA1UEAwwMdGVzdC5leGFtcGxlMCAXDTI2MDYwOTAyNDQ0NVoYDzIx
MjYwNTE2MDI0NDQ1WjAXMRUwEwYDVQQDDAx0ZXN0LmV4YW1wbGUwggIiMA0GCSqG
SIb3DQEBAQUAA4ICDwAwggIKAoICAQC+SzjGbGTgjqsKQCEGYS3hFnO1hBoy1VQ8
zypDdzFLyluGRZMym7Qb5W4dXZiSVTDFw8B+/GkB6uceOaVYLXIe3f96+TucfBJw
Wh1TFc6toUP315rjauntWqTSOQQe3apuP3z9WyU+tXkaxOOVaayRJx79cPxqqLFr
rDIUi2JBLOqN1dxwh6XYE6ny3wE27SOXB1J8gDVyl4gW9tNYRrZWVoTe21m2apl6
/9T+Mn5GCZgjCiF21e/4Nq9oWXHS7K6P561XlfdWnPGmRNzcAnguhIIe3z8qbwDH
1M0BtLiS84DIqJ0cZ3Jkl7UIKKCJrHS7oCLIMdbe9qVpmL6QLpMolNS0cznJgVo2
eAGjQDt+b1nC9R/dT2kukvyltPEz4Ybd9CDzoP3MyDSV08tZNLeNoN3ezRXsEYE2
/RVRGX0rJ35iqxKtj6hEip6HhQvBEQX1SiUHLAw0baozaQwoGNzDO/QXffAADp/W
F2vG2VB6we1YXvFnwBKvPNplvTRHBPTXpVX2MQMXwKus2IBTNFZp+mW8mCliYWop
zfVSamrV1aNXWn52Nx5iNVQ6JQzjziAWXEn58hWorkUi0omuKHTR326KPLkG7IpW
agolWR89JHPaSM+ffRzgobbKHwNwhABRT3Ye9BqfxX6Rn0bwaeCR6t0or8ru7Dxs
dq/TW93U5wIDAQABo2wwajAdBgNVHQ4EFgQU3hgHVZAn/Lh/xbRhabVaEGQbxc8w
HwYDVR0jBBgwFoAU3hgHVZAn/Lh/xbRhabVaEGQbxc8wDwYDVR0TAQH/BAUwAwEB
/zAXBgNVHREEEDAOggx0ZXN0LmV4YW1wbGUwDQYJKoZIhvcNAQELBQADggIBAIWF
in4MUtRj4R6GYGtjjnWt1m9aN4I/w22kdD183G07uTJZ+i545DdFNglt8ZIO1f2F
eQ67wQfxIeFeZrr4x6wA7B+RVwX/mRuj3aby5QXhNDVkjAp2su9GRPyIe3jXPDv/
/quE4Oufa0kE8HuvqPIOSO6UYWkNAP81LDoyDhyoadB5+mIuxpM3+NyKh6AK2g8n
Ran7GYKtMUrL7ryRoJyPcpFk/QyrWAMCbmO3p2Rxx5sj3RtL+6HNYTqNij5qsB+S
zmdmX8XyAW5Bgog3hrnrTn1j1AaxNgEczsjdDmaGQiYKscyLwMe38DI8NP/rPP4X
rMH8B/TLl+uRwY1THRtkyHI6y4ZnGzmdEBf001J/KUfBFnLxHZBrJwMYbgqLWjba
nVXS5GXAtt7Mmz2tKQo7gCHUjgByWcnun3qMGcEoCkkTaqi0pxf2844BYyy73VRT
XdPJnfOOHDhuwkkeOfVJbPnfYFAAd8qMpmzBQvz4Clz2q4plB7odyWPSGwvLbFYs
sdwuTXnyLqCrB3K0uMBlKr7xeWiVHUfe5oGCwgp7TjV/2AmKUxNzdg41d3Fn7TPK
CncDeSmMy1elKbutfBvWvl8d7C0A9viO49Vy0CVR41uQnF09bzdFTYoaOrX8c+w4
VtiUoGP5D91X1vhTixpq4BqoHRkKVQpZ0Z/9386J
-----END CERTIFICATE-----
"""

BUILTIN_KEY_PEM = """\
-----BEGIN PRIVATE KEY-----
MIIJQwIBADANBgkqhkiG9w0BAQEFAASCCS0wggkpAgEAAoICAQC+SzjGbGTgjqsK
QCEGYS3hFnO1hBoy1VQ8zypDdzFLyluGRZMym7Qb5W4dXZiSVTDFw8B+/GkB6uce
OaVYLXIe3f96+TucfBJwWh1TFc6toUP315rjauntWqTSOQQe3apuP3z9WyU+tXka
xOOVaayRJx79cPxqqLFrrDIUi2JBLOqN1dxwh6XYE6ny3wE27SOXB1J8gDVyl4gW
9tNYRrZWVoTe21m2apl6/9T+Mn5GCZgjCiF21e/4Nq9oWXHS7K6P561XlfdWnPGm
RNzcAnguhIIe3z8qbwDH1M0BtLiS84DIqJ0cZ3Jkl7UIKKCJrHS7oCLIMdbe9qVp
mL6QLpMolNS0cznJgVo2eAGjQDt+b1nC9R/dT2kukvyltPEz4Ybd9CDzoP3MyDSV
08tZNLeNoN3ezRXsEYE2/RVRGX0rJ35iqxKtj6hEip6HhQvBEQX1SiUHLAw0baoz
aQwoGNzDO/QXffAADp/WF2vG2VB6we1YXvFnwBKvPNplvTRHBPTXpVX2MQMXwKus
2IBTNFZp+mW8mCliYWopzfVSamrV1aNXWn52Nx5iNVQ6JQzjziAWXEn58hWorkUi
0omuKHTR326KPLkG7IpWagolWR89JHPaSM+ffRzgobbKHwNwhABRT3Ye9BqfxX6R
n0bwaeCR6t0or8ru7Dxsdq/TW93U5wIDAQABAoICAAorHteLh0BwnzcnAhzDKJ50
gq5aZsP8nkm5kDqWre2s3IMqSJlVtKQg+GddTv/SyY5nzWt7tWjC0qLM1ccGdqir
mDFMDCFqh9m1FwgPjEG+8lDWFpK8bc+fHluVbGDx21+UyOsI6c6WB+ikSLz9Lpl7
C67jULmqVgC47NwoLpHpAoedu+/Pb89CDbzKqdfziAlT/NZmS3TaIA2KFvUKokeu
y97UvdB/lb/617jVneXEMXr92ZfuCqqq0Wi0Dt8Egrdx29NoUhUwwcDuwRaIkz95
GTLpHwj3cYU8G9BRheNkW6ddSzfvVy+E48mR0jJJItu7zOABucekSmaAIP63Xmmf
ISujhU7P1LVLClj/T9c1AJ5EPCdZIbnooe3I1nEppGsKQZ6HP7YOPiWolDjJm2Z2
nDQ/y/Ez3z44rywiY3slmypMDmbg96OBStHvfeBedDm18yRZu973QIJJ3kjrMBh9
MitVVc/8q6WuTIgPnSfMLVYkSQv5AMrOntXcYMzxyiWHui3+lbT0JrL9knJVrNoi
iT1NfSsbWaTxpOZgH0n07na9IDDvsENDy1uoE3wHVBGdHOKb+0bdauIHg4L2Vuaq
9fEXHYnIfmXoPs2pAu+ijP2ZwAwBZpCQrs9wd5p5RAuCPnuQCnKhGZ2087/XZqGR
e1sYrreurkSaZci1DbMxAoIBAQDjNLoiq/ckjuC4eBLr5ubgliKmQxGdXdwJJG/j
udJfRWYY7yaRSSUWomin0jj35Ilmt5idzawSouDZVZz5LP7zPUvt78DtQSVFLazV
vYyaKbPhRcVnt/y1nwbMIOCWPrNEE6smvQyjrANS9mAfPFUteDG7jH9qRxEOB6HT
B3u0JinhbhP0sHyuju1bqzNLCS+Hqyv1re9eYATRMzsy+0vCnIZglojm9/Nfbu6F
VNOaOmmpYn5+gfp3xepfa3CqRO/SdVWAwbgpYi000lWLQK1KarDad/UERwWjE96/
cFStLkwK2IAGJ4K7hXFIcw5oWBanybyVg0SZp6d2X3ZHp6/lAoIBAQDWaPMZqLLY
hDLTAi2FihBnva9zYd7BBkaGDiDas/HzTPfhSW2skCfFJbOf65NPq67YJTAbrVlN
WLNsBFvaKgxAqJtmrgpcCrAW7L5x6hEPKNp4dBGaNOEVzDHZQjZMAobh5fCwl0uK
2et6wda1BNat9ckYtSdYOZNoKSK2FCKzj2xGoboez8ndpq3sbQkYSsG62igMAXkd
TRVlTdvIo5Tgjl6tFPPmppUi5hEJx0K6sD3v+vKK+kCoHU40blL+2t2sulXYSIfH
YiyGBBAljA6AE2KKuz9YoRQ2+Erla2tPQMkC+LgJujEaCZaTP7jWzrvgB4mh+BrL
yU73qOGfgyzbAoIBAESC98XQuRuLAfReMMZ1wBTk8NnVy4/6Z4lSNXMj623TDXBj
XOvedJKYspo4Z/lILq6MmjareEG+X7LpgAYbLV3HlAfRjgl85XIwzbc+CxHJlXZO
hbI65rcVlwUivNZRXdkfXTK3OwJ3siDoLh/9H2ownj6BpUI0382tO3zY+tJd168k
dFwKg+5XJvfHbhYoVO7CDOVuZ4m7xngWzLkY0cWDUXn6qpmLFxYl60LFS3FsP8RV
8PLQ2ugXBA915GlTlEWQIBJNV+0Sr7MH4ce13wtblKysE3QQvoBoU3jCtKXsGf4D
PsecTm2hVYGVQDjypxI9YOJszNjQl0y4iIAe7okCggEBALhVkmtE9j3fqjJvdOOS
R3hpRCZWxkP9OTSXgPeGLUWXrqUpk/kAFrEQMNYUmpmsaK27ixjAeD5fPCJpvO5b
qB0O2Ev25UEsjyemcjVNn00BOpLEdz20qK8s1s6KdlPy+DPOlJe9+1xs7l6juAv5
FPiKj1GGrUTUez7Z3tXbidoGPHidIn7K9ipx2qWhOGiCHPygAj4QJihi1To7LfHZ
cW19+TelA+wQ27cdRRi7D0uhqh5gCZYigOQIDexVzVT+pgaSTKud794jMVQmuhsN
xommINpVEakJE3APF5UWPTPt5uN/Ifp68SwJgkMmTaugITYCRPnTbHY3pISX1SJm
jHECggEBAI7oDbmegf1H4KFbAn2ZCRJuMQg2SgtXb4gKbvrnvd/SAQoFkIth0VZ2
9IccGPbgaEYxLXGDhY4oiibtRX5cCwB0uOYbb495SUuJRyA0bMJVHqtcRo3zX5df
PNM+lny+hwzm3VziNfgGqNjAbOK5ukXrtaDMP1J2KyIbfC8A0eP+lUYnd/oJTRQN
rJvfapSR/TGwsz0A4BtKCRJ5zlMvNm87soACzZBV9Es0ROf3683v/e1kMhffcvbS
MKCbHGB5/oKk/I0aaRsNvyU0+TPSXEBu3HzAmmCns1p7MJYfghjg2H3f9nhE5smE
NL+YLwobqSZhkl4iZWt2wGODitzp/aQ=
-----END PRIVATE KEY-----
"""


# ---------------------------------------------------------------------------
# Utilities (style consistent with scripts/bench.py)
# ---------------------------------------------------------------------------

def ensure_certificates(runtime_dir: Path) -> None:
    """Keep a complete caller-supplied fixture, or install the built-in pair."""
    assets = {
        runtime_dir / f"{role}-{kind}.pem": pem
        for role in ("server", "client")
        for kind, pem in (("cert", BUILTIN_CERT_PEM), ("key", BUILTIN_KEY_PEM))
    }
    existing = {path for path in assets if path.is_file()}
    if len(existing) == len(assets):
        return

    # Publish missing files last so an interrupted repair is retried even
    # when the old directory held a mixture of custom and built-in assets.
    with tempfile.TemporaryDirectory(dir=runtime_dir) as staging:
        for path in sorted(assets, key=lambda path: path not in existing):
            staged = Path(staging) / path.name
            staged.write_text(assets[path], encoding="utf-8")
            staged.replace(path)


def log(message: str) -> None:
    print(message, file=sys.stderr)


def quote_command(command: Sequence[str]) -> str:
    return " ".join(shlex.quote(part) for part in command)


def ensure_project_root(root: Path) -> None:
    if not (root / "CMakeLists.txt").exists():
        raise SystemExit(
            "working directory does not look like the project root: %s" % root
        )


def resolve_path(base: Path, value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = base / path
    return path.resolve()


def parse_cmake_cache(cache_path: Path) -> Dict[str, str]:
    cache: Dict[str, str] = {}
    if not cache_path.exists():
        return cache
    with cache_path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            key_type, sep, value = line.partition("=")
            if not sep:
                continue
            key, _, _type = key_type.partition(":")
            if key:
                cache[key] = value
    return cache


def build_has_tls(build_dir: Path) -> Optional[bool]:
    """Return whether the build in *build_dir* has TLS compiled in.

    Read from ``#define WITH_TLS 0|1`` in the generated src/config.h, which
    records the *effective* backend even when USE_TLS_LIBRARY was left at its
    "auto" default — CMake resolves "auto" into a local and never writes the
    result back to CMakeCache.txt, so the cache is not a reliable source.
    Returns None when it cannot be determined (config.h absent or malformed).
    """
    config_h = build_dir / "src" / "config.h"
    try:
        text = config_h.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for raw in text.splitlines():
        fields = raw.split()
        if (len(fields) >= 3 and fields[0] == "#define"
                and fields[1] == "WITH_TLS"):
            return fields[2] != "0"
    return None


def write_config(path: Path, payload: Dict[str, object]) -> None:
    path.write_text(json.dumps(payload, indent=4) + "\n", encoding="utf-8")


def free_ports(count: int, *, udp: Sequence[int] = ()) -> List[int]:
    """Return distinct localhost TCP ports, checking UDP for the given indices.

    Hold all reservations together until the full set has been collected.
    """
    socks: List[socket.socket] = []
    ports: List[int] = []
    try:
        for index in range(count):
            for _ in range(100):
                candidate = [socket.socket(socket.AF_INET, socket.SOCK_STREAM)]
                try:
                    s = candidate[0]
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("127.0.0.1", 0))
                    port = s.getsockname()[1]
                    if index in udp:
                        d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        candidate.append(d)
                        d.bind(("127.0.0.1", port))
                except OSError as exc:
                    for s in candidate:
                        s.close()
                    if exc.errno != errno.EADDRINUSE:
                        raise
                else:
                    socks.extend(candidate)
                    ports.append(port)
                    break
            else:
                raise OSError(errno.EADDRINUSE, "could not reserve a free port")
    finally:
        for s in socks:
            s.close()
    return ports


def remaining_time(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("socket operation deadline expired")
    return remaining


def connect(port: int, *, timeout: float = 5.0,
            attempts: int = 20, deadline: Optional[float] = None) -> socket.socket:
    """Open a blocking localhost TCP connection, retrying within *deadline*."""
    last: Optional[OSError] = None
    for attempt in range(attempts):
        operation_timeout = timeout
        if deadline is not None:
            operation_timeout = min(timeout, remaining_time(deadline))
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(operation_timeout)
        try:
            s.connect(("127.0.0.1", port))
            if deadline is not None:
                remaining_time(deadline)
            return s
        except OSError as exc:
            last = exc
            s.close()
            if attempt + 1 < attempts:
                delay = 0.1
                if deadline is not None:
                    delay = min(delay, remaining_time(deadline))
                time.sleep(delay)
    raise ConnectionError(
        "could not connect to 127.0.0.1:%d: %s" % (port, last))


def recv_exact(sock: socket.socket, n: int, *, deadline: float) -> bytes:
    """Read exactly *n* bytes before *deadline*, preserving the socket timeout."""
    buf = bytearray()
    original_timeout = sock.gettimeout()
    try:
        while len(buf) < n:
            timeout = remaining_time(deadline)
            if original_timeout is not None:
                timeout = min(timeout, original_timeout)
            sock.settimeout(timeout)
            try:
                chunk = sock.recv(min(_CHUNK, n - len(buf)))
            except socket.timeout:
                continue
            remaining_time(deadline)
            if not chunk:
                raise ConnectionError("EOF after %d/%d bytes" % (len(buf), n))
            buf += chunk
        return bytes(buf)
    finally:
        sock.settimeout(original_timeout)


# ---------------------------------------------------------------------------
# In-process TCP echo server (the forwarding target)
# ---------------------------------------------------------------------------

class EchoServer:
    """Thread-backed TCP echo server used as the forwarding target.

    Echoes every received byte back to the sender.  Handler sockets block
    indefinitely on recv so a quiet stream (e.g. during a simulated transport
    outage) is never torn down by a target-side timeout; connections end only
    on EOF or peer close.
    """

    def __init__(self, port: int, name: str = "echo", *,
                 prefix: bytes = b"") -> None:
        self._port = port
        self._name = name
        self._prefix = prefix
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        return self._port

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", self._port))
        self._sock.listen(256)
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(
            target=self._serve, daemon=True, name=self._name
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue  # idle tick; keep accepting
            except OSError:
                break  # listener closed by stop()
            threading.Thread(
                target=EchoServer._handle, args=(conn, self._prefix), daemon=True
            ).start()

    @staticmethod
    def _handle(conn: socket.socket, prefix: bytes = b"") -> None:
        conn.settimeout(None)
        try:
            if prefix:
                conn.sendall(prefix)
            while True:
                chunk = conn.recv(_CHUNK)
                if not chunk:
                    break
                conn.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class UdpEchoServer:
    """Thread-backed UDP echo server: the lossymux forwarding target.

    Binds the same port number as the TCP echo server it accompanies, since a
    lossymux peer relays each flow to its ``connect`` address over UDP.
    """

    def __init__(self, port: int, name: str = "udp-echo", *,
                 prefix: bytes = b"") -> None:
        self._port = port
        self._name = name
        self._prefix = prefix
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", self._port))
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(
            target=self._serve, daemon=True, name=self._name
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(65536)
                self._sock.sendto(self._prefix + data, addr)
            except socket.timeout:
                continue
            except OSError:
                break


def udp_echo(port: int, payload: bytes, *, timeout: float = 10.0) -> bool:
    """Send *payload* to a localhost UDP *port* until its echo comes back.

    Datagrams are best effort (and dropped until the session is ready), so the
    request is resent every 200 ms within *timeout*.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    deadline = time.monotonic() + timeout
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            s.settimeout(min(0.2, remaining))
            s.sendto(payload, ("127.0.0.1", port))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            s.settimeout(min(0.2, remaining))
            try:
                data, _addr = s.recvfrom(65536)
            except socket.timeout:
                continue
            if data == payload:
                return time.monotonic() < deadline
    finally:
        s.close()


# ---------------------------------------------------------------------------
# TCP relay with interruptible connections for session-resumption testing
# ---------------------------------------------------------------------------

@dataclass
class _RelayPair:
    front: socket.socket
    back: socket.socket
    cancel_read: socket.socket
    cancel_write: socket.socket
    canceled: threading.Event = field(default_factory=threading.Event)
    pumps: Tuple[threading.Thread, ...] = ()


class MuxRelay:
    """TCP relay: listens on *front_port*, forwards to *back_port*.

    :meth:`drop_all` forcibly RSTs every live connection pair but keeps the
    listener up, simulating a transient transport failure that the client must
    recover from via session resumption.  The relay never originates data, so
    dropping it leaves the application byte stream entirely to the daemon's
    unacked-frame replay.
    """

    def __init__(self, front_port: int, back_port: int) -> None:
        self._front = front_port
        self._back = back_port
        self._listen: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._pairs: List[_RelayPair] = []
        self.drops = 0

    @property
    def front_port(self) -> int:
        return self._front

    def start(self) -> None:
        self._listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen.bind(("127.0.0.1", self._front))
        self._listen.listen(64)
        self._listen.settimeout(0.5)
        self._thread = threading.Thread(
            target=self._serve, daemon=True, name="mux-relay")
        self._thread.start()

    def _serve(self) -> None:
        assert self._listen is not None
        while not self._stop.is_set():
            try:
                front, _addr = self._listen.accept()
            except socket.timeout:
                continue  # idle tick; keep accepting so reconnects land
            except OSError:
                break  # listener closed by stop()
            try:
                back = socket.create_connection(
                    ("127.0.0.1", self._back), timeout=5.0)
            except OSError:
                try:
                    front.close()
                except OSError:
                    pass
                continue
            if self._stop.is_set():
                front.close()
                back.close()
                break
            front.setblocking(False)
            back.setblocking(False)
            cancel_read, cancel_write = socket.socketpair()
            pair = _RelayPair(front, back, cancel_read, cancel_write)
            with self._lock:
                pair.pumps = (self._pump(pair, front, back),
                              self._pump(pair, back, front))
                self._pairs.append(pair)

    def _pump(self, pair: _RelayPair, src: socket.socket,
              dst: socket.socket) -> threading.Thread:
        def run() -> None:
            try:
                while not pair.canceled.is_set():
                    readable, _, _ = select.select(
                        [src, pair.cancel_read], [], [])
                    if pair.cancel_read in readable:
                        return
                    try:
                        data = src.recv(_CHUNK)
                    except BlockingIOError:
                        continue
                    if not data:
                        return
                    pending = memoryview(data)
                    while pending and not pair.canceled.is_set():
                        readable, _, _ = select.select(
                            [pair.cancel_read], [dst], [])
                        if readable:
                            return
                        try:
                            sent = dst.send(pending)
                        except BlockingIOError:
                            continue
                        if sent == 0:
                            return
                        pending = pending[sent:]
            except OSError:
                pass
            finally:
                if not pair.canceled.is_set():
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
        thread = threading.Thread(target=run, daemon=True, name="relay-pump")
        thread.start()
        return thread

    def drop_all(self) -> int:
        """RST every live pair after its pumps stop; keep listening."""
        with self._lock:
            pairs = self._pairs
            self._pairs = []
        for pair in pairs:
            pair.canceled.set()
            # Leave the byte unread so both pumps wake, including a pump
            # waiting for a backpressured destination to become writable.
            pair.cancel_write.sendall(b"!")
        for pair in pairs:
            for thread in pair.pumps:
                thread.join(timeout=3.0)
                if thread.is_alive():
                    raise RuntimeError("relay pump did not stop")
            for sock in (pair.front, pair.back):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                    _LINGER_RST)
                finally:
                    sock.close()
            pair.cancel_read.close()
            pair.cancel_write.close()
        if pairs:
            self.drops += 1
        return len(pairs)

    def stop(self) -> None:
        self._stop.set()
        # The listener's bounded accept and connect calls finish before the
        # final drop, so no newly accepted pair can outlive stop().
        if self._thread is not None:
            self._thread.join(timeout=6.0)
            if self._thread.is_alive():
                raise RuntimeError("relay listener did not stop")
        if self._listen is not None:
            self._listen.close()
        self.drop_all()


# ---------------------------------------------------------------------------
# HTTP management API helpers
# ---------------------------------------------------------------------------

def api_request(
    api_port: int,
    path: str,
    *,
    method: str = "GET",
    body: Optional[bytes] = None,
    timeout: float = 5.0,
) -> Tuple[int, str]:
    url = "http://127.0.0.1:%d%s" % (api_port, path)
    req = urllib.request.Request(url, data=body, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def parse_stats(text: str) -> Dict[str, str]:
    """Parse the plain-text /stats body into a label -> value mapping."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        label, sep, value = line.partition(":")
        if sep:
            out[label.strip()] = value.strip()
    return out


def stat_reconnects(api_port: int) -> int:
    _status, text = api_request(api_port, "/stats")
    return int(parse_stats(text).get("Reconnects", "0"))


def stream_open_counts(api_port: int, identity: str) -> Dict[str, int]:
    """Read active-open counters keyed by tunnel for the named peer."""
    status, text = api_request(api_port, "/metrics")
    if status != 200:
        raise ValueError("/metrics status %d" % status)
    pattern = re.compile(
        r'multiplexd_session_stream_open_total\{identity="%s",'
        r'tunnel="([0-9]+)"\} ([0-9]+)' % re.escape(identity))
    counts: Dict[str, int] = {}
    for line in text.splitlines():
        match = pattern.fullmatch(line)
        if match is not None:
            tunnel, count = match.groups()
            if tunnel in counts:
                raise ValueError("duplicate stream-open counter for tunnel %s" % tunnel)
            counts[tunnel] = int(count)
    return counts


def wait_sessions(api_port: int, want: int, *,
                  timeout: float = 20.0) -> Tuple[bool, str]:
    """Poll /stats until at least *want* mux sessions are up, or time out.

    /healthy turns 200 once each listener has one tunnel, but every tunnel
    dials on its own jittered backoff, so a tunnel whose first dial was
    refused can trail the others by a whole backoff step.  Returns whether
    the count was reached and the last "Sessions" field seen.
    """
    deadline = time.monotonic() + timeout
    sessions_field = ""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False, sessions_field
        try:
            _status, text = api_request(
                api_port, "/stats", timeout=min(5.0, remaining))
            sessions_field = parse_stats(text).get("Sessions", "")
            if (int(sessions_field.split("/")[0]) >= want
                    and time.monotonic() < deadline):
                return True, sessions_field
        except (OSError, ValueError):
            pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False, sessions_field
        time.sleep(min(0.1, remaining))


def wait_forward_ready(port: int, rng: random.Random,
                       timeout: float = 20.0) -> bool:
    """Poll a forward listener with a tiny echo round-trip until it succeeds.

    After a reload the session drains and reconnects; new app connections are
    briefly accepted but reset until the fresh session is established.  This
    rides out that window instead of racing it.
    """
    probe = make_payload(rng, 64)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            s = connect(port, timeout=5.0, deadline=deadline)
            try:
                s.settimeout(min(5.0, remaining_time(deadline)))
                s.sendall(probe)
                got = recv_exact(s, 64, deadline=deadline)
                if got == probe:
                    return True
            finally:
                s.close()
        except OSError:
            pass
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.3, remaining))
    return False


# ---------------------------------------------------------------------------
# Process lifecycle helpers
# ---------------------------------------------------------------------------

def terminate_process(
    proc: "subprocess.Popen[bytes]",
    name: str,
    *,
    sigterm_timeout: float = 10.0,
    sigkill_timeout: float = 3.0,
    premature_exits: Optional[List[str]] = None,
) -> Optional[int]:
    """Send SIGTERM and wait.  Escalate to SIGKILL on timeout.

    Returns the exit code (``-SIGKILL`` if a kill was necessary), or ``None``
    when even SIGKILL did not reap the process -- e.g. it is wedged in an
    uninterruptible kernel wait.  A ``None`` return means the process is still
    alive: the caller must keep its handle so the live PID is not forgotten,
    not treat it as successfully stopped. If supplied, *premature_exits* records
    processes that exited before this helper requested their shutdown.
    """
    rc = proc.poll()
    if rc is not None:
        log("  %s already exited (code %d)" % (name, rc))
        if premature_exits is not None:
            premature_exits.append("%s (code %d)" % (name, rc))
        return rc
    log("stopping %s [pid:%d]" % (name, proc.pid))
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=sigterm_timeout)
    except subprocess.TimeoutExpired:
        log("  %s did not exit within %.1f s — sending SIGKILL" %
            (name, sigterm_timeout))
        proc.kill()
        try:
            proc.wait(timeout=sigkill_timeout)
        except subprocess.TimeoutExpired:
            pass
    rc = proc.poll()
    if rc is None:
        # The process outlived SIGKILL: do not fabricate an exit status or
        # claim it was reaped.  Report the still-live PID and let the caller
        # keep its handle for retry/reporting.
        log("  %s [pid:%d] STILL ALIVE after SIGKILL" % (name, proc.pid))
        return None
    log("  %s exited with code %d" % (name, rc))
    return rc


def binary_supports_gencerts(binary: Path) -> bool:
    """True if the build provides the OpenSSL-only ``--gencerts`` tool.

    The usage text lists ``--gencerts`` only when compiled ``WITH_OPENSSL``; the
    mbedTLS and no-TLS builds omit it, so probing ``--help`` reliably tells us
    whether to generate certs or fall back to the built-in pair.
    """
    try:
        result = subprocess.run(
            [str(binary), "--help"], stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=10.0)
    except (OSError, subprocess.SubprocessError):
        return False
    return b"--gencerts" in result.stdout


def wait_healthy(
    api_port: int,
    label: str,
    *,
    proc: "subprocess.Popen[bytes]",
    timeout: float = 20.0,
) -> bool:
    """Poll /healthy until 200 OK, process death, or timeout."""
    url = "http://127.0.0.1:%d/healthy" % api_port
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            log("[FAIL] %s exited prematurely (code %s)" %
                (label, proc.returncode))
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            with _OPENER.open(url, timeout=min(1.0, remaining)) as resp:
                if resp.status == 200 and time.monotonic() < deadline:
                    log("  %s healthy (api_port=%d)" % (label, api_port))
                    return True
        except Exception:
            pass
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.2, remaining))
    log("[FAIL] %s did not become healthy within %.1f s" % (label, timeout))
    return False


# ---------------------------------------------------------------------------
# Config builders
# ---------------------------------------------------------------------------

def _tls(role: str, peer: str) -> Dict[str, object]:
    return {
        "cert": "@%s-cert.pem" % role,
        "key": "@%s-key.pem" % role,
        "authcerts": ["@%s-cert.pem" % peer],
    }


def _mux(window: Optional[int]) -> Dict[str, object]:
    mux: Dict[str, object] = {
        "keepalive": 30,
        "max_streams": 1000,
    }
    if window is not None:
        mux["stream_window"] = window
        mux["session_window"] = window
    return mux


def build_plain_server(
    *, mux_port: int, echo_port: int, reverse_listen: int, api_port: int,
    window: Optional[int], loglevel: int,
) -> Dict[str, object]:
    return {
        "mux_listen": "127.0.0.1:%d" % mux_port,
        "connect": "127.0.0.1:%d" % echo_port,
        "listen": "127.0.0.1:%d" % reverse_listen,
        "api_listen": "127.0.0.1:%d" % api_port,
        "tls": _tls("server", "client"),
        "mux": _mux(window),
        "loglevel": loglevel,
    }


def build_plain_client(
    *, mux_port: int, echo_port: int, forward_listen: int, api_port: int,
    window: Optional[int], loglevel: int,
) -> Dict[str, object]:
    return {
        "mux_connect": "127.0.0.1:%d" % mux_port,
        "connect": "127.0.0.1:%d" % echo_port,
        "listen": "127.0.0.1:%d" % forward_listen,
        "api_listen": "127.0.0.1:%d" % api_port,
        "tls": _tls("client", "server"),
        "mux": _mux(window),
        "loglevel": loglevel,
    }


def _psk(peer: str, key_file: str) -> Dict[str, object]:
    return {"psk": {peer: "@%s" % key_file}}


def build_psk_server(
    *, mux_port: int, echo_port: int, reverse_listen: int, api_port: int,
    key_file: str, loglevel: int,
) -> Dict[str, object]:
    return {
        "mux_listen": "127.0.0.1:%d" % mux_port,
        "connect": "127.0.0.1:%d" % echo_port,
        "api_listen": "127.0.0.1:%d" % api_port,
        "identity": {
            "claim": "psk-hub",
            "listen": {"psk-spoke": "127.0.0.1:%d" % reverse_listen},
        },
        "tls": _psk("psk-spoke", key_file),
        "mux": _mux(None),
        "loglevel": loglevel,
    }


def build_psk_client(
    *, mux_port: int, echo_port: int, forward_listen: int, api_port: int,
    key_file: str, claim: str, loglevel: int,
) -> Dict[str, object]:
    return {
        "connect": "127.0.0.1:%d" % echo_port,
        "api_listen": "127.0.0.1:%d" % api_port,
        "identity": {
            "claim": claim,
            "mux_connect": ["127.0.0.1:%d" % mux_port],
            "listen": {"psk-hub": "127.0.0.1:%d" % forward_listen},
        },
        "tls": _psk("psk-hub", key_file),
        "mux": _mux(None),
        "loglevel": loglevel,
    }


def build_identity_server(
    *, mux_port: int, echo_port: int, reverse_listen: int, api_port: int,
    window: Optional[int], loglevel: int, verify: bool = False,
) -> Dict[str, object]:
    identity: Dict[str, object] = {
        "claim": "server",
        "listen": {"client": "127.0.0.1:%d" % reverse_listen},
    }
    if verify:
        identity["verify"] = True
    return {
        "mux_listen": "127.0.0.1:%d" % mux_port,
        "connect": "127.0.0.1:%d" % echo_port,
        "api_listen": "127.0.0.1:%d" % api_port,
        "identity": identity,
        "tls": _tls("server", "client"),
        "mux": _mux(window),
        "loglevel": loglevel,
    }


def build_identity_client(
    *, mux_port: int, echo_port: int, forward_listen: int, api_port: int,
    tunnels: int, window: Optional[int], loglevel: int,
    verify: bool = False, claim: str = "client",
) -> Dict[str, object]:
    identity: Dict[str, object] = {
        "claim": claim,
        "mux_connect": ["127.0.0.1:%d" % mux_port] * tunnels,
        "listen": {"server": "127.0.0.1:%d" % forward_listen},
    }
    if verify:
        identity["verify"] = True
    return {
        "connect": "127.0.0.1:%d" % echo_port,
        "api_listen": "127.0.0.1:%d" % api_port,
        "identity": identity,
        "tls": _tls("client", "server"),
        "mux": _mux(window),
        "loglevel": loglevel,
    }


# ---------------------------------------------------------------------------
# Daemon pair lifecycle
# ---------------------------------------------------------------------------

class Daemons:
    """A server and its clients, with their log handles and API ports."""

    def __init__(
        self, binary: Path, log_dir: Path, *,
        server_cfg: Dict[str, object], client_cfg: Dict[str, object],
        server_api: int, client_api: int, tag: str,
        extra_clients: Sequence[Tuple[Dict[str, object], int]] = (),
    ) -> None:
        self.binary = binary
        self.log_dir = log_dir
        self.server_api = server_api
        self.client_api = client_api
        self.tag = tag
        self._server_cfg = server_cfg
        self._client_cfg = client_cfg
        self._extra_clients = extra_clients
        self._extra_procs: List[Tuple["subprocess.Popen[bytes]", int, str]] = []
        self.server: Optional["subprocess.Popen[bytes]"] = None
        self.client: Optional["subprocess.Popen[bytes]"] = None
        self._fhs: List[object] = []
        self.premature_exits: List[str] = []

    def _spawn(self, cfg: Dict[str, object], role: str) -> "subprocess.Popen[bytes]":
        cfg_path = self.log_dir / ("%s-%s.json" % (self.tag, role))
        write_config(cfg_path, cfg)
        fh = (self.log_dir / ("%s-%s.log" % (self.tag, role))).open("wb")
        self._fhs.append(fh)
        cmd = [str(self.binary), "-c", str(cfg_path)]
        log("+ %s" % quote_command(cmd))
        return subprocess.Popen(
            cmd, cwd=str(self.log_dir), stdout=fh, stderr=subprocess.STDOUT)

    def spawn(self) -> None:
        """Start all processes without waiting for any to become healthy.

        For scenarios where one peer is expected to stay offline, so start()'s
        health gate would report the intended outcome as a failure.
        """
        self.server = self._spawn(self._server_cfg, "server")
        self.client = self._spawn(self._client_cfg, "client")
        for i, (cfg, api_port) in enumerate(self._extra_clients):
            role = "client-%d" % (i + 2)
            self._extra_procs.append((self._spawn(cfg, role), api_port, role))

    def start(self) -> bool:
        """Start all processes and wait until each reports healthy.

        Healthy means every forwarding listener has one tunnel; a scenario
        that needs more sessions than that waits for them itself.
        """
        self.spawn()
        if not wait_healthy(self.server_api, "%s server" % self.tag,
                            proc=self.server):
            return False
        if not wait_healthy(self.client_api, "%s client" % self.tag,
                            proc=self.client):
            return False
        return all(wait_healthy(api, "%s %s" % (self.tag, role), proc=proc)
                   for proc, api, role in self._extra_procs)

    def shutdown(self) -> Tuple[Optional[int], Optional[int]]:
        """Stop clients then server; return (client_rc, server_rc).

        client_rc includes failures from any additional clients. Processes that
        exited before shutdown are recorded in premature_exits, even at code 0.

        A daemon that could not be reaped keeps its handle -- so the live PID
        is not forgotten -- and yields a ``None`` rc, which the caller's
        ``rc != 0`` check reports as a failure rather than a clean exit.
        """
        client_rc: Optional[int] = 0
        server_rc: Optional[int] = 0
        if self.client is not None:
            client_rc = terminate_process(
                self.client, "%s client" % self.tag,
                premature_exits=self.premature_exits)
            if client_rc is not None:
                self.client = None
        remaining = []
        for proc, api, role in self._extra_procs:
            rc = terminate_process(
                proc, "%s %s" % (self.tag, role),
                premature_exits=self.premature_exits)
            if rc != 0:
                client_rc = rc if client_rc == 0 else client_rc
            if rc is None:
                remaining.append((proc, api, role))
        self._extra_procs = remaining
        if self.server is not None:
            server_rc = terminate_process(
                self.server, "%s server" % self.tag,
                premature_exits=self.premature_exits)
            if server_rc is not None:
                self.server = None
        for fh in self._fhs:
            try:
                fh.close()  # type: ignore[attr-defined]
            except OSError:
                pass
        self._fhs = []
        return client_rc, server_rc


# ---------------------------------------------------------------------------
# Scenario result + runner
# ---------------------------------------------------------------------------

# Scenarios known to fail because of an in-progress daemon bug, not a test
# defect.  They still run and report their real result, but an expected failure
# (XFAIL) does not fail the suite; an unexpected pass (XPASS) is flagged so the
# entry can be removed once the daemon is fixed.  Empty when the daemon is
# healthy; populate it (with a why + a removal condition) to quarantine a known
# regression without masking the rest of the suite.
KNOWN_FAILING: set = set()

# Every scenario name, grouped by the topology (or daemon pair) that runs it.
# Registered before anything starts, so --only is checked up front and a
# topology whose scenarios --only leaves out is never started at all.
STANDALONE_SCENARIOS = ("dump_config", "loglevel_range")
LOAD_SCENARIOS = (
    "forward_integrity", "reverse_integrity", "concurrent_streams",
    "half_close", "coexistence", "observability", "hot_reload", "random_fuzz",
    "graceful_shutdown",
)
PARALLEL_SCENARIOS = ("parallel_tunnels", "parallel_shutdown")
PSK_MATCH_SCENARIOS = ("psk_match",)
PSK_MISMATCH_SCENARIOS = ("psk_mismatch",)
IDENTITY_VERIFY_MATCH_SCENARIOS = ("identity_verify_match",)
IDENTITY_VERIFY_MISMATCH_SCENARIOS = ("identity_verify_mismatch",)
MULTI_PEER_SCENARIOS = ("identity_multi_peer", "udp_multi_peer")
UDP_NEGOTIATION_SCENARIOS = ("udp_negotiation",)
UDP_SCENARIOS = (
    "udp_forward", "udp_reverse", "udp_burst", "udp_stats", "udp_identity",
    "udp_shutdown", "udp_multiflow", "udp_tcp_coexistence",
)
RESUMPTION_SCENARIOS = ("session_resumption", "resumption_shutdown")
ALL_SCENARIOS = (
    STANDALONE_SCENARIOS + LOAD_SCENARIOS + PARALLEL_SCENARIOS
    + PSK_MATCH_SCENARIOS + PSK_MISMATCH_SCENARIOS
    + IDENTITY_VERIFY_MATCH_SCENARIOS + IDENTITY_VERIFY_MISMATCH_SCENARIOS
    + MULTI_PEER_SCENARIOS + UDP_NEGOTIATION_SCENARIOS
    + UDP_SCENARIOS + RESUMPTION_SCENARIOS
)


@dataclass
class ScenarioResult:
    name: str
    passed: bool
    detail: str = ""
    seconds: float = 0.0
    status: str = "PASS"  # PASS | FAIL | XFAIL | XPASS | SKIP

    @property
    def gating_failure(self) -> bool:
        """True only for failures that should make the suite exit non-zero."""
        return self.status == "FAIL"


@dataclass
class Suite:
    only: Optional[set] = None
    results: List[ScenarioResult] = field(default_factory=list)
    # Every scenario name the suite can run, known before any topology starts
    # -- including one whose topology then fails to start.
    known: set = field(default_factory=lambda: set(ALL_SCENARIOS))

    def selected(self, names: Sequence[str]) -> List[str]:
        """Return the scenarios in *names* that --only selects."""
        return [n for n in names if self.only is None or n in self.only]

    def start_failed(self, name: str, names: Sequence[str],
                     detail: str) -> None:
        """Record *name* failing to start the daemons *names* run on.

        Only a failure that blocks a selected scenario is recorded, and the
        detail lists those scenarios so the selected names stay visible.
        """
        blocked = self.selected(names)
        if not blocked:
            return
        detail = "%s; not run: %s" % (detail, ", ".join(blocked))
        self.results.append(ScenarioResult(name, False, detail, 0.0, "FAIL"))
        log("  [FAIL] %s %s" % (name, detail))

    def teardown(self, daemons: Daemons) -> None:
        """Always gate the run on daemon exits, including with --only."""
        try:
            client_rc, server_rc = daemons.shutdown()
            if client_rc == 0 and server_rc == 0 and not daemons.premature_exits:
                return
            detail = "client rc=%s server rc=%s (expected 0)" % (
                client_rc, server_rc)
            if daemons.premature_exits:
                detail += "; exited before shutdown: " + ", ".join(daemons.premature_exits)
        except Exception as exc:  # noqa: BLE001
            detail = "exception during teardown: %r" % exc
        name = "%s_teardown" % daemons.tag
        self.results.append(ScenarioResult(name, False, detail, 0.0, "FAIL"))
        log("  [FAIL] %s %s" % (name, detail))

    def skip(self, names: Sequence[str], detail: str) -> None:
        """Record the selected scenarios in *names* as not runnable here."""
        for name in self.selected(names):
            self.results.append(
                ScenarioResult(name, True, detail, 0.0, "SKIP"))

    def run(self, name: str, fn: Callable[[], Tuple[bool, str]]) -> ScenarioResult:
        assert name in self.known, "unregistered scenario %r" % name
        if self.only is not None and name not in self.only:
            return ScenarioResult(name, True, "skipped", 0.0, "SKIP")
        log("")
        log("--- scenario: %s ---" % name)
        start = time.monotonic()
        try:
            passed, detail = fn()
        except Exception as exc:  # noqa: BLE001 - report any failure as a result
            passed, detail = False, "exception: %r" % exc
        elapsed = time.monotonic() - start
        if name in KNOWN_FAILING:
            status = "XPASS" if passed else "XFAIL"
        else:
            status = "PASS" if passed else "FAIL"
        result = ScenarioResult(name, passed, detail, elapsed, status)
        self.results.append(result)
        log("  [%s] %s (%.2f s) %s" % (status, name, elapsed, detail))
        return result


# ---------------------------------------------------------------------------
# Payload + transfer helpers
# ---------------------------------------------------------------------------

def make_payload(rng: random.Random, n: int) -> bytes:
    return rng.randbytes(n)


def bulk_exchange(
    port: int, payload: bytes, *,
    timeout: float, pace_seconds: float = 0.0,
) -> Tuple[bool, str]:
    """Send *payload* over a stream and verify the echo is byte-identical.

    A receiver thread drains the echo concurrently with the (optionally paced)
    sender so full-duplex transfers larger than the socket buffers cannot
    deadlock.
    """
    sock = connect(port, timeout=timeout)
    sock.settimeout(timeout)
    received = b""
    errors: List[str] = []
    deadline = time.monotonic() + timeout

    def receiver() -> None:
        nonlocal received
        try:
            received = recv_exact(sock, len(payload), deadline=deadline)
        except Exception as exc:  # noqa: BLE001
            errors.append("receiver: %r" % exc)

    rx = threading.Thread(target=receiver, daemon=True, name="bulk-rx")
    rx.start()
    try:
        view = memoryview(payload)
        for off in range(0, len(payload), _CHUNK):
            sock.sendall(view[off:off + _CHUNK])
            if pace_seconds:
                time.sleep(pace_seconds)
    except Exception as exc:  # noqa: BLE001
        errors.append("sender: %r" % exc)
    rx.join(timeout=timeout)
    try:
        sock.close()
    except OSError:
        pass

    if rx.is_alive():
        return False, "transfer did not complete within %.1f s" % timeout
    if errors:
        return False, "; ".join(errors)
    if len(received) != len(payload):
        return False, "length mismatch: got %d want %d" % (
            len(received), len(payload))
    if received != payload:
        return False, "payload mismatch (%d bytes)" % len(payload)
    return True, "%d bytes verified" % len(payload)


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------

def scen_integrity(port: int, rng: random.Random, size: int,
                   label: str) -> Tuple[bool, str]:
    payload = make_payload(rng, size)
    timeout = max(30.0, size / (1 << 20) * 8.0)
    ok, detail = bulk_exchange(port, payload, timeout=timeout)
    return ok, "%s %s" % (label, detail)


def scen_concurrent_streams(port: int, rng: random.Random, count: int,
                            msg_size: int) -> Tuple[bool, str]:
    """Open *count* simultaneous streams, each a request/response echo."""
    payloads = [make_payload(rng, msg_size) for _ in range(count)]
    results: List[Optional[str]] = [None] * count
    barrier = threading.Barrier(count, timeout=30.0)

    def worker(i: int) -> None:
        try:
            sock = connect(port, timeout=15.0)
            sock.settimeout(20.0)
        except Exception as exc:  # noqa: BLE001
            results[i] = "connect: %r" % exc
            return
        try:
            try:
                barrier.wait()  # maximize concurrency overlap
            except threading.BrokenBarrierError:
                pass
            deadline = time.monotonic() + 20.0
            sock.sendall(payloads[i])
            got = recv_exact(sock, msg_size, deadline=deadline)
            if got != payloads[i]:
                results[i] = "stream %d payload mismatch" % i
        except Exception as exc:  # noqa: BLE001
            results[i] = "stream %d: %r" % (i, exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass

    threads = [threading.Thread(target=worker, args=(i,), daemon=True)
               for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=40.0)

    failures = [r for r in results if r is not None]
    alive = sum(1 for t in threads if t.is_alive())
    if alive:
        return False, "%d/%d streams did not finish" % (alive, count)
    if failures:
        return False, "%d/%d failed: %s" % (
            len(failures), count, failures[0])
    return True, "%d concurrent streams verified" % count


def scen_half_close(port: int, rng: random.Random,
                    size: int) -> Tuple[bool, str]:
    """Verify FIN-based half-close: shutdown(WR), drain echo, then read EOF."""
    payload = make_payload(rng, size)
    sock = connect(port, timeout=10.0)
    sock.settimeout(20.0)
    deadline = time.monotonic() + 20.0
    try:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)  # half-close the write direction
        got = recv_exact(sock, size, deadline=deadline)
        # After the echo of all bytes, the target sees EOF and closes; the FIN
        # must propagate back so our next read returns EOF, not data.
        tail = sock.recv(1)
    finally:
        try:
            sock.close()
        except OSError:
            pass
    if got != payload:
        return False, "echo mismatch after half-close"
    if tail != b"":
        return False, "expected EOF after echo, got %d byte(s)" % len(tail)
    return True, "half-close preserved end to end (%d bytes)" % size


def scen_coexistence(port: int, rng: random.Random, *,
                     bulk_count: int, bulk_size: int,
                     pings: int) -> Tuple[bool, str]:
    """Bulk transfers must not starve small interactive request/responses.

    Saturating bulk streams run in the background while we time round-trips of
    tiny messages on separate streams; the DRR scheduler should keep the
    interactive streams responsive rather than letting bulk monopolize the
    link.
    """
    if bulk_count <= 0 or bulk_size <= 0:
        return False, "bulk load must contain nonempty transfers"
    if pings <= 0:
        return False, "no ping samples requested"
    sample_count = max(2, pings)
    stop = threading.Event()
    progress = threading.Condition()
    bulk_errors: List[str] = []
    bulk_completed = [0] * bulk_count
    bulk_payloads = [make_payload(rng, bulk_size) for _ in range(bulk_count)]
    bulk_timeout = max(30.0, bulk_size / (1 << 20) * 8)

    def bulk(i: int) -> None:
        # Loop the transfer so bulk pressure persists for the ping phase.
        try:
            while not stop.is_set():
                ok, detail = bulk_exchange(
                    port, bulk_payloads[i], timeout=bulk_timeout)
                with progress:
                    if not ok:
                        bulk_errors.append("bulk %d: %s" % (i, detail))
                    else:
                        bulk_completed[i] += 1
                    progress.notify_all()
                if not ok:
                    return
        except Exception as exc:  # noqa: BLE001
            with progress:
                bulk_errors.append("bulk %d: %r" % (i, exc))
                progress.notify_all()

    def wait_progress(before: List[int]) -> bool:
        with progress:
            return progress.wait_for(
                lambda: bool(bulk_errors) or all(
                    done > previous for done, previous
                    in zip(bulk_completed, before)), timeout=bulk_timeout
            ) and not bulk_errors

    ping = make_payload(rng, 64)
    workers = [threading.Thread(target=bulk, args=(i,), daemon=True)
               for i in range(bulk_count)]
    for t in workers:
        t.start()

    rtts: List[float] = []
    ping_errors: List[str] = []
    load_error = ""
    try:
        if not wait_progress([0] * bulk_count):
            load_error = "not every bulk worker completed a verified transfer"
        else:
            # Samples on both sides of fresh verified bulk progress prove the
            # load ran during measurement, rather than only after teardown.
            # Even a one-ping request needs two samples to bracket that work.
            before = [0] * bulk_count
            for i in range(sample_count):
                if i == 1 and not wait_progress(before):
                    load_error = "bulk made no verified progress during pings"
                    break
                try:
                    with connect(port, timeout=10.0) as s:
                        s.settimeout(10.0)
                        t0 = time.monotonic()
                        s.sendall(ping)
                        echo = recv_exact(
                            s, len(ping), deadline=time.monotonic() + 10.0)
                        rtts.append(time.monotonic() - t0)
                        if echo != ping:
                            ping_errors.append("ping payload mismatch")
                except Exception as exc:  # noqa: BLE001
                    ping_errors.append("%r" % exc)
                if i == 0:
                    with progress:
                        before = list(bulk_completed)
                time.sleep(0.02)
    finally:
        stop.set()
        for t in workers:
            t.join(timeout=60.0)

    if ping_errors:
        return False, "%d/%d pings failed: %s" % (
            len(ping_errors), sample_count, ping_errors[0])
    if bulk_errors:
        return False, bulk_errors[0]
    if any(t.is_alive() for t in workers):
        return False, "bulk workers did not finish"
    if load_error:
        return False, load_error
    rtts.sort()
    p50 = rtts[len(rtts) // 2]
    p90 = rtts[min(len(rtts) - 1, int(len(rtts) * 0.9))]
    worst = rtts[-1]
    # Generous bound: this is a no-starvation/no-deadlock check, not a tight
    # latency SLA (loopback under sanitizers is slow and bursty).
    if worst > 5.0:
        return False, "interactive ping starved: max=%.3fs p90=%.3fs" % (
            worst, p90)
    return True, ("%d pings under bulk load (%d transfers verified): "
                  "p50=%.1fms p90=%.1fms max=%.1fms") % (
        len(rtts), sum(bulk_completed), p50 * 1e3, p90 * 1e3, worst * 1e3)


def scen_random_fuzz(
    port: int, *, duration: float, rng: random.Random, log_path: Path,
) -> Tuple[bool, str, List[socket.socket]]:
    """Randomized connect/send/recv/close/RST churn for *duration* seconds.

    Returns ``(passed, detail, open_conns)``; the surviving sockets are handed
    back so the caller can use them for the graceful-shutdown check.
    """
    conns: List[socket.socket] = []
    n_connects = n_sent = n_recv = 0
    start = time.monotonic()

    def _close(s: socket.socket, *, rst: bool) -> None:
        conns.remove(s)
        try:
            if rst:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _LINGER_RST)
            s.close()
        except OSError:
            pass

    with log_path.open("w", encoding="utf-8") as logf:
        deadline = start + duration
        while time.monotonic() < deadline:
            action = "connect" if not conns else rng.choices(
                _ACTIONS, weights=_WEIGHTS, k=1)[0]
            if action == "connect":
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    s.settimeout(2.0)
                    s.connect(("127.0.0.1", port))
                    s.setblocking(False)
                    conns.append(s)
                    n_connects += 1
                except OSError:
                    try:
                        s.close()
                    except OSError:
                        pass
            elif action in ("send_small", "send_large"):
                s = rng.choice(conns)
                lo, hi = (1, 256) if action == "send_small" else (1024, 8192)
                try:
                    n_sent += s.send(rng.randbytes(rng.randint(lo, hi)))
                except BlockingIOError:
                    pass
                except OSError:
                    _close(s, rst=False)
            elif action == "recv":
                s = rng.choice(conns)
                try:
                    chunk = s.recv(4096)
                    if chunk:
                        n_recv += len(chunk)
                    else:
                        _close(s, rst=False)
                except BlockingIOError:
                    pass
                except OSError:
                    _close(s, rst=False)
            elif action == "close_graceful":
                _close(rng.choice(conns), rst=False)
            elif action == "close_abrupt":
                _close(rng.choice(conns), rst=True)
            time.sleep(rng.uniform(0.002, 0.010))
        logf.write("connects=%d sent=%d recv=%d open=%d\n" %
                   (n_connects, n_sent, n_recv, len(conns)))

    if n_connects < 1:
        return False, "no connections established", conns
    if n_sent == 0:
        return False, "no bytes sent", conns
    return True, "connects=%d sent=%d recv=%d open=%d" % (
        n_connects, n_sent, n_recv, len(conns)), conns


def scen_observability(server_api: int, client_api: int) -> Tuple[bool, str]:
    checks: List[str] = []

    def fail(msg: str) -> Tuple[bool, str]:
        return False, msg

    for label, api in (("server", server_api), ("client", client_api)):
        status, _ = api_request(api, "/healthy")
        if status != 200:
            return fail("%s /healthy returned %d" % (label, status))

        status, text = api_request(api, "/stats")
        if status != 200 or "Sessions" not in text:
            return fail("%s GET /stats malformed (status %d)" % (label, status))
        stats = parse_stats(text)
        for key in ("Sessions", "Streams", "Stream Opens", "Reconnects"):
            if key not in stats:
                return fail("%s /stats missing %r" % (label, key))

        status, text = api_request(api, "/stats", method="POST")
        if status != 200:
            return fail("%s POST /stats returned %d" % (label, status))

        status, text = api_request(api, "/metrics")
        if status != 200 or "multiplexd_" not in text:
            return fail("%s /metrics malformed (status %d)" % (label, status))
        for metric in ("multiplexd_uptime_seconds", "multiplexd_streams"):
            if metric not in text:
                return fail("%s /metrics missing %s" % (label, metric))

        status, text = api_request(api, "/config")
        if status != 200:
            return fail("%s GET /config returned %d" % (label, status))
        try:
            cfg = json.loads(text)
        except json.JSONDecodeError as exc:
            return fail("%s /config not valid JSON: %s" % (label, exc))
        if "mux" not in cfg:
            return fail("%s /config missing mux block" % label)
        checks.append("%s ok" % label)

    return True, "; ".join(checks)


def scen_hot_reload(client_proc: "subprocess.Popen[bytes]", client_api: int,
                    forward_port: int, rng: random.Random,
                    base_cfg: Dict[str, object]) -> Tuple[bool, str]:
    """Reload via PUT /config with a stream in flight; verify drain + apply.

    Checks the reload guarantees that a hot reload must honor:
      * PUT /config parses and applies the new config (returns 204);
      * an already-established stream completes byte-exact despite the
        reload-triggered session drain;
      * the change is observable via GET /config;
      * the daemon stays up and serves brand-new connections after the
        post-drain reconnect.

    GET /config redacts TLS key material (returns empty cert/key strings), so a
    GET-then-PUT round trip cannot reload a TLS config; we PUT a config we build
    ourselves, keeping the ``@path`` certificate references the daemon resolves
    from its working directory.
    """
    status, text = api_request(client_api, "/config")
    if status != 200:
        return False, "GET /config returned %d" % status
    old_level = int(json.loads(text).get("loglevel", 4))
    new_level = 5 if old_level != 5 else 6

    # A verified echoed prefix proves the mux stream is established. Keep
    # that same socket open across PUT and verify the remaining chunks on it.
    payload = make_payload(rng, 256 * 1024)
    sock = connect(forward_port, timeout=10.0)
    sock.settimeout(30.0)
    deadline = time.monotonic() + 40.0
    try:
        prefix = payload[:_CHUNK]
        sock.sendall(prefix)
        if recv_exact(sock, len(prefix), deadline=deadline) != prefix:
            return False, "active stream prefix corrupted before reload"

        new_cfg = dict(base_cfg)
        new_cfg["loglevel"] = new_level
        status, _ = api_request(
            client_api, "/config", method="PUT",
            body=json.dumps(new_cfg).encode("utf-8"))
        if status not in (200, 204):
            return False, "PUT /config returned %d" % status

        for off in range(len(prefix), len(payload), _CHUNK):
            chunk = payload[off:off + _CHUNK]
            sock.sendall(chunk)
            if recv_exact(sock, len(chunk), deadline=deadline) != chunk:
                return False, "active stream corrupted across reload"
    except OSError as exc:
        return False, "active stream failed across reload: %r" % exc
    finally:
        sock.close()

    # The reloaded config must be observable.
    status, text = api_request(client_api, "/config")
    if status != 200 or int(json.loads(text).get("loglevel", -1)) != new_level:
        return False, "reloaded loglevel not reflected in /config"

    # The daemon must survive the reload.
    if client_proc.poll() is not None:
        return False, "client exited (code %s) after reload" % (
            client_proc.returncode)

    # A brand-new connection must work once the session has reconnected.
    if not wait_forward_ready(forward_port, rng, timeout=20.0):
        return False, "forward path did not recover after reload"
    ok, detail = bulk_exchange(forward_port, make_payload(rng, 256 * 1024),
                               timeout=30.0)
    if not ok:
        return False, "post-reload transfer failed: %s" % detail
    return True, ("reload loglevel %d->%d applied; active stream survived "
                  "drain; new connections served" % (old_level, new_level))


def scen_resumption(
    forward_port: int, client_api: int, relay: MuxRelay, rng: random.Random,
    *, size: int, target_seconds: float, drops: int,
) -> Tuple[bool, str]:
    """Drop the mux transport mid-transfer; the byte stream must survive."""
    if drops < 1 or size < drops + 2:
        return False, "resumption needs a verified prefix and data after each drop"
    before = stat_reconnects(client_api)
    payload = make_payload(rng, size)
    num_chunks = max(drops + 2, (len(payload) + _CHUNK - 1) // _CHUNK)
    pace = target_seconds / num_chunks
    timeout = target_seconds + 30.0
    deadline = time.monotonic() + timeout
    # Space faults through the payload rather than racing a transfer thread.
    # Every drop follows a verified prefix, with a newly sent chunk awaiting
    # its echo and at least one further chunk still unsent on this same stream.
    drop_chunks = {
        (i + 1) * (num_chunks - 1) // (drops + 1) for i in range(drops)
    }
    sock = connect(forward_port, timeout=timeout)
    sock.settimeout(timeout)
    completed_drops = 0
    try:
        for i in range(num_chunks):
            start = i * len(payload) // num_chunks
            end = (i + 1) * len(payload) // num_chunks
            chunk = payload[start:end]
            sock.sendall(chunk)
            if i in drop_chunks:
                dropped = relay.drop_all()
                completed_drops += 1
                log("  relay drop #%d: RST %d connection pair(s)" % (
                    completed_drops, dropped))
                if dropped == 0:
                    return False, "no active mux transport to drop"
            if recv_exact(sock, len(chunk), deadline=deadline) != chunk:
                return False, "integrity broken across resumption: payload mismatch"
            if pace:
                time.sleep(pace)
    except OSError as exc:
        return False, "integrity broken across resumption: %r" % exc
    finally:
        sock.close()

    after = stat_reconnects(client_api)
    if after <= before:
        return False, "Reconnects did not advance (%d -> %d) after %d drop(s)" % (
            before, after, relay.drops)
    return True, "%d bytes verified; Reconnects %d->%d across %d drop(s)" % (
        len(payload), before, after, relay.drops)


# ---------------------------------------------------------------------------
# Topology runners
# ---------------------------------------------------------------------------

@dataclass
class Sizes:
    bulk: int
    streams: int
    stream_msg: int
    coexist_bulk: int
    coexist_count: int
    pings: int
    tunnels: int
    fuzz_duration: float
    resume_size: int
    resume_seconds: float
    drops: int


def run_load_topology(binary: Path, log_dir: Path, suite: Suite,
                      rng: random.Random, sizes: Sizes, *,
                      window: Optional[int], loglevel: int) -> None:
    if not suite.selected(LOAD_SCENARIOS):
        return
    (echo_f, echo_r, mux, srv_api, cli_api, fwd_listen,
     rev_listen) = free_ports(7)
    log("load topology ports: echoF=%d echoR=%d mux=%d srv_api=%d cli_api=%d "
        "fwd=%d rev=%d" % (echo_f, echo_r, mux, srv_api, cli_api,
                           fwd_listen, rev_listen))
    ef, er = EchoServer(echo_f, "echo-fwd"), EchoServer(echo_r, "echo-rev")
    ef.start()
    er.start()
    client_cfg = build_plain_client(
        mux_port=mux, echo_port=echo_r, forward_listen=fwd_listen,
        api_port=cli_api, window=window, loglevel=loglevel)
    daemons = Daemons(
        binary, log_dir,
        server_cfg=build_plain_server(
            mux_port=mux, echo_port=echo_f, reverse_listen=rev_listen,
            api_port=srv_api, window=window, loglevel=loglevel),
        client_cfg=client_cfg,
        server_api=srv_api, client_api=cli_api, tag="load")
    open_conns: List[socket.socket] = []
    try:
        if not daemons.start():
            suite.start_failed("load_topology_start", LOAD_SCENARIOS,
                               "daemons did not become healthy")
            return

        suite.run("forward_integrity", lambda: scen_integrity(
            fwd_listen, rng, sizes.bulk, "forward"))
        suite.run("reverse_integrity", lambda: scen_integrity(
            rev_listen, rng, sizes.bulk, "reverse"))
        suite.run("concurrent_streams", lambda: scen_concurrent_streams(
            fwd_listen, rng, sizes.streams, sizes.stream_msg))
        suite.run("half_close", lambda: scen_half_close(
            fwd_listen, rng, sizes.stream_msg))
        suite.run("coexistence", lambda: scen_coexistence(
            fwd_listen, rng, bulk_count=sizes.coexist_count,
            bulk_size=sizes.coexist_bulk, pings=sizes.pings))
        suite.run("observability", lambda: scen_observability(srv_api, cli_api))

        # hot_reload drains the session, which waits for all active streams to
        # finish, so run it while no other scenario is holding streams open
        # (before random_fuzz, whose leftover connections would block the
        # drain indefinitely).
        suite.run("hot_reload", lambda: scen_hot_reload(
            daemons.client, cli_api, fwd_listen, rng, client_cfg))

        # Random fuzz last so its leftover connections feed the shutdown test.
        def fuzz() -> Tuple[bool, str]:
            ok, detail, conns = scen_random_fuzz(
                fwd_listen, duration=sizes.fuzz_duration, rng=rng,
                log_path=log_dir / "fuzz.log")
            open_conns.extend(conns)
            return ok, detail

        suite.run("random_fuzz", fuzz)

        def shutdown() -> Tuple[bool, str]:
            # Fresh streams have no unread fuzz traffic: an exact echoed
            # prefix proves each reached the forwarding target before SIGTERM.
            for i in range(3):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                open_conns.append(s)
                s.settimeout(2.0)
                s.connect(("127.0.0.1", fwd_listen))
                prefix = make_payload(rng, 64)
                s.sendall(prefix)
                if recv_exact(s, len(prefix),
                              deadline=time.monotonic() + 5.0) != prefix:
                    return False, (
                        "connection %d echo mismatch before shutdown" % i)
            client_rc, server_rc = daemons.shutdown()
            if client_rc != 0 or server_rc != 0:
                return False, "client rc=%s server rc=%s (expected 0)" % (
                    client_rc, server_rc)
            return True, "clean exit with 3 verified active connection(s)"

        suite.run("graceful_shutdown", shutdown)
    finally:
        for s in open_conns:
            try:
                s.close()
            except OSError:
                pass
        suite.teardown(daemons)
        ef.stop()
        er.stop()


def run_psk_topology(binary: Path, log_dir: Path, suite: Suite,
                     rng: random.Random, sizes: Sizes, *,
                     loglevel: int) -> None:
    """External-PSK mode: no certificate is sent in either direction.

    Unlike the certificate scenarios this runs on every TLS backend, because
    --genpsk needs only randomness and the label derivation.
    """
    if not suite.selected(PSK_MATCH_SCENARIOS + PSK_MISMATCH_SCENARIOS):
        return
    key_file = "smoke~psk.psk"
    if not (log_dir / key_file).exists():
        cmd = [str(binary), "--genpsk", "smoke~psk"]
        log("+ %s" % quote_command(cmd))
        # --genpsk logs its diagnostics to stdout, not stderr.
        r = subprocess.run(cmd, cwd=str(log_dir), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=30.0)
        if r.returncode != 0:
            output = r.stdout.decode(errors="replace")
            suite.start_failed(
                "psk_genkey", PSK_MATCH_SCENARIOS + PSK_MISMATCH_SCENARIOS,
                " | ".join(output.splitlines())[:200])
            return

    # --- honest pair -------------------------------------------------------
    if suite.selected(PSK_MATCH_SCENARIOS):
        (echo_f, echo_r, mux, srv_api, cli_api, fwd, rev) = free_ports(7)
        ef = EchoServer(echo_f, "k-echo-fwd")
        er = EchoServer(echo_r, "k-echo-rev")
        ef.start()
        er.start()
        daemons = Daemons(
            binary, log_dir,
            server_cfg=build_psk_server(
                mux_port=mux, echo_port=echo_f, reverse_listen=rev,
                api_port=srv_api, key_file=key_file, loglevel=loglevel),
            client_cfg=build_psk_client(
                mux_port=mux, echo_port=echo_r, forward_listen=fwd,
                api_port=cli_api, key_file=key_file, claim="psk-spoke",
                loglevel=loglevel),
            server_api=srv_api, client_api=cli_api, tag="psk-ok")
        try:
            if not daemons.start():
                suite.start_failed("psk_match", PSK_MATCH_SCENARIOS,
                                   "daemons not healthy")
            else:
                suite.run("psk_match", lambda: scen_integrity(
                    fwd, rng, sizes.stream_msg, "forward"))
        finally:
            suite.teardown(daemons)
            ef.stop()
            er.stop()

    # --- impostor: same key, a claim it does not own -----------------------
    if not suite.selected(PSK_MISMATCH_SCENARIOS):
        return
    (echo_f2, echo_r2, mux2, srv_api2, cli_api2, fwd2, rev2) = free_ports(7)
    ef2 = EchoServer(echo_f2, "k-echo-fwd2")
    er2 = EchoServer(echo_r2, "k-echo-rev2")
    ef2.start()
    er2.start()
    bad = Daemons(
        binary, log_dir,
        server_cfg=build_psk_server(
            mux_port=mux2, echo_port=echo_f2, reverse_listen=rev2,
            api_port=srv_api2, key_file=key_file, loglevel=loglevel),
        client_cfg=build_psk_client(
            mux_port=mux2, echo_port=echo_r2, forward_listen=fwd2,
            api_port=cli_api2, key_file=key_file, claim="impostor",
            loglevel=loglevel),
        server_api=srv_api2, client_api=cli_api2, tag="psk-bad")

    def mismatch() -> Tuple[bool, str]:
        # Both peers own a forwarding listener, so with the impostor refused
        # neither reports healthy; observe the steady state instead of gating
        # on wait_healthy.
        bad.spawn()
        assert bad.server is not None and bad.client is not None
        deadline = time.monotonic() + 15.0
        server_log = log_dir / "psk-bad-server.log"
        rejected = False
        while time.monotonic() < deadline and not rejected:
            if bad.server.poll() is not None:
                return False, "server exited (%s)" % bad.server.returncode
            if bad.client.poll() is not None:
                return False, "client exited (%s)" % bad.client.returncode
            try:
                rejected = "authenticated with the key of" in \
                    server_log.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
            if not rejected:
                time.sleep(0.2)
        if not rejected:
            return False, "server never rejected the mismatched claim"
        status, _body = api_request(cli_api2, "/healthy")
        if status != 503:
            return False, ("client /healthy returned %d after claim rejection; "
                           "expected 503" % status)
        return True, ("claim refused despite a valid key; client "
                      "/healthy=%d" % status)

    try:
        suite.run("psk_mismatch", mismatch)
    finally:
        suite.teardown(bad)
        ef2.stop()
        er2.stop()


def run_identity_verify_topology(binary: Path, log_dir: Path, suite: Suite,
                                 rng: random.Random, sizes: Sizes, *,
                                 window: Optional[int], loglevel: int) -> None:
    """identity.verify end to end: the claim must be named by the certificate.

    Relies on the caller's --identity server,client pairing, which is exactly
    what the identity topology claims, so the honest pair needs no extra
    certificates.  The caller only invokes this when --gencerts produced the
    certificate set.
    """
    if not suite.selected(IDENTITY_VERIFY_MATCH_SCENARIOS
                          + IDENTITY_VERIFY_MISMATCH_SCENARIOS):
        return
    # --- honest peer: claim matches the certificate, traffic flows ----------
    if suite.selected(IDENTITY_VERIFY_MATCH_SCENARIOS):
        (echo_f, echo_r, mux, srv_api, cli_api, fwd_listen,
         rev_listen) = free_ports(7)
        log("identity-verify topology ports: echoF=%d echoR=%d mux=%d" % (
            echo_f, echo_r, mux))
        ef = EchoServer(echo_f, "v-echo-fwd")
        er = EchoServer(echo_r, "v-echo-rev")
        ef.start()
        er.start()
        daemons = Daemons(
            binary, log_dir,
            server_cfg=build_identity_server(
                mux_port=mux, echo_port=echo_f, reverse_listen=rev_listen,
                api_port=srv_api, window=window, loglevel=loglevel,
                verify=True),
            client_cfg=build_identity_client(
                mux_port=mux, echo_port=echo_r, forward_listen=fwd_listen,
                api_port=cli_api, tunnels=1, window=window, loglevel=loglevel,
                verify=True),
            server_api=srv_api, client_api=cli_api, tag="idverify-ok")
        try:
            if not daemons.start():
                suite.start_failed(
                    "identity_verify_match", IDENTITY_VERIFY_MATCH_SCENARIOS,
                    "daemons not healthy with a matching identity")
            else:
                suite.run("identity_verify_match", lambda: scen_integrity(
                    fwd_listen, rng, sizes.stream_msg, "forward"))
        finally:
            suite.teardown(daemons)
            ef.stop()
            er.stop()

    # --- impostor: same certificate, a claim it does not name ---------------
    if not suite.selected(IDENTITY_VERIFY_MISMATCH_SCENARIOS):
        return
    # The certificate still chains to authcerts, so the TLS handshake succeeds
    # and only the post-handshake identity check rejects it.  That is the whole
    # point: without identity.verify this peer would be routed as "server".
    (echo_f2, echo_r2, mux2, srv_api2, cli_api2, fwd_listen2,
     rev_listen2) = free_ports(7)
    ef2 = EchoServer(echo_f2, "v-echo-fwd2")
    er2 = EchoServer(echo_r2, "v-echo-rev2")
    ef2.start()
    er2.start()
    bad = Daemons(
        binary, log_dir,
        server_cfg=build_identity_server(
            mux_port=mux2, echo_port=echo_f2, reverse_listen=rev_listen2,
            api_port=srv_api2, window=window, loglevel=loglevel, verify=True),
        client_cfg=build_identity_client(
            mux_port=mux2, echo_port=echo_r2, forward_listen=fwd_listen2,
            api_port=cli_api2, tunnels=1, window=window, loglevel=loglevel,
            verify=True, claim="impostor"),
        server_api=srv_api2, client_api=cli_api2, tag="idverify-bad")

    def mismatch() -> Tuple[bool, str]:
        # Neither peer can report healthy here: both sides own a forwarding
        # listener, and with the impostor rejected no tunnel is established
        # for either.  That 503 is the expected outcome, so the usual
        # wait_healthy() gate would report success as failure -- spawn both
        # and observe the steady state instead.
        bad.spawn()
        assert bad.server is not None and bad.client is not None
        deadline = time.monotonic() + 15.0
        server_log_path = log_dir / "idverify-bad-server.log"
        rejected = False
        while time.monotonic() < deadline and not rejected:
            if bad.server.poll() is not None:
                return False, "server exited (code %s)" % bad.server.returncode
            if bad.client.poll() is not None:
                return False, "client exited (code %s)" % bad.client.returncode
            try:
                rejected = "does not name it" in server_log_path.read_text(
                    encoding="utf-8", errors="replace")
            except OSError:
                pass
            if not rejected:
                time.sleep(0.2)
        if not rejected:
            return False, "server never logged an identity rejection"
        status, _body = api_request(cli_api2, "/healthy")
        if status != 503:
            return False, ("client /healthy returned %d after claim rejection; "
                           "expected 503" % status)
        return True, ("mismatched claim rejected before any stream; "
                      "client /healthy=%d" % status)

    try:
        suite.run("identity_verify_mismatch", mismatch)
    finally:
        suite.teardown(bad)
        ef2.stop()
        er2.stop()


def run_parallel_topology(binary: Path, log_dir: Path, suite: Suite,
                          rng: random.Random, sizes: Sizes, *,
                          window: Optional[int], loglevel: int) -> None:
    if not suite.selected(PARALLEL_SCENARIOS):
        return
    (echo_f, echo_r, mux, srv_api, cli_api, fwd_listen,
     rev_listen) = free_ports(7)
    log("parallel topology ports: echoF=%d echoR=%d mux=%d tunnels=%d" % (
        echo_f, echo_r, mux, sizes.tunnels))
    ef, er = EchoServer(echo_f, "p-echo-fwd"), EchoServer(echo_r, "p-echo-rev")
    ef.start()
    er.start()
    daemons = Daemons(
        binary, log_dir,
        server_cfg=build_identity_server(
            mux_port=mux, echo_port=echo_f, reverse_listen=rev_listen,
            api_port=srv_api, window=window, loglevel=loglevel),
        client_cfg=build_identity_client(
            mux_port=mux, echo_port=echo_r, forward_listen=fwd_listen,
            api_port=cli_api, tunnels=sizes.tunnels, window=window,
            loglevel=loglevel),
        server_api=srv_api, client_api=cli_api, tag="parallel")
    try:
        if not daemons.start():
            suite.start_failed("parallel_topology_start", PARALLEL_SCENARIOS,
                               "daemons not healthy")
            return

        def distributed(port: int, api: int, identity: str) -> Tuple[bool, str]:
            before = stream_open_counts(api, identity)
            if len(before) != sizes.tunnels:
                return False, "expected %d tunnel counters, got %r" % (
                    sizes.tunnels, before)
            ok, detail = scen_concurrent_streams(
                port, rng, max(sizes.streams, sizes.tunnels), sizes.stream_msg)
            if not ok:
                return False, detail
            after = stream_open_counts(api, identity)
            if before.keys() != after.keys():
                return False, "tunnel set changed: %r -> %r" % (before, after)
            deltas = {tunnel: after[tunnel] - count
                      for tunnel, count in before.items()}
            if any(count <= 0 for count in deltas.values()):
                return False, "streams did not use every tunnel: %r" % deltas
            return True, "%s, stream opens per tunnel %r" % (detail, deltas)

        def parallel() -> Tuple[bool, str]:
            # The client should hold one session per configured tunnel.
            ok, sessions_field = wait_sessions(cli_api, sizes.tunnels)
            if not ok:
                return False, "expected %d sessions, /stats shows %r" % (
                    sizes.tunnels, sessions_field)
            ok, detail = distributed(fwd_listen, cli_api, "server")
            if not ok:
                return False, "forward: %s" % detail
            # Reverse direction over identity routing too.
            ok, reverse_detail = distributed(rev_listen, srv_api, "client")
            if not ok:
                return False, "reverse: %s" % reverse_detail
            ok, rdetail = scen_integrity(rev_listen, rng, sizes.stream_msg,
                                         "reverse")
            if not ok:
                return False, rdetail
            return True, "%d tunnels, forward %s, reverse %s" % (
                sizes.tunnels, detail, reverse_detail)

        suite.run("parallel_tunnels", parallel)

        def shutdown() -> Tuple[bool, str]:
            client_rc, server_rc = daemons.shutdown()
            if client_rc != 0 or server_rc != 0:
                return False, "client rc=%s server rc=%s" % (
                    client_rc, server_rc)
            return True, "clean exit"

        suite.run("parallel_shutdown", shutdown)
    finally:
        suite.teardown(daemons)
        ef.stop()
        er.stop()


def _enable_lossymux(cfg: Dict[str, object]) -> Dict[str, object]:
    mux = cfg["mux"]
    assert isinstance(mux, dict)
    mux["lossymux"] = {"enabled": True, "idle_timeout": 30, "queue": 256}
    return cfg


def scen_identity_routes(routes: Sequence[Tuple[int, bytes]],
                         rng: random.Random, size: int) -> Tuple[bool, str]:
    """Verify concurrent TCP routes against distinct backend greetings."""
    payloads = [make_payload(rng, size) for _ in routes]

    def exchange(route: Tuple[int, bytes], payload: bytes) -> None:
        port, prefix = route
        with connect(port) as sock:
            sock.settimeout(0.2)
            deadline = time.monotonic() + 10.0
            greeting = recv_exact(sock, len(prefix), deadline=deadline)
            if greeting != prefix:
                raise ValueError("port %d reached %r, expected %r" % (
                    port, greeting, prefix))
            sock.settimeout(5.0)
            sock.sendall(payload)
            sock.settimeout(0.2)
            echoed = recv_exact(sock, len(payload), deadline=deadline)
            if echoed != payload:
                raise ValueError("port %d returned corrupt TCP data" % port)

    with ThreadPoolExecutor(max_workers=len(routes)) as pool:
        futures = [pool.submit(exchange, route, payload)
                   for route, payload in zip(routes, payloads)]
        for future in futures:
            future.result()
    return True, "%d TCP routes reached the correct backend" % len(routes)


def scen_udp_multiflow(routes: Sequence[Tuple[int, bytes]],
                       rng: random.Random, count: int, *,
                       after_round: Optional[Callable[[int], None]] = None
                       ) -> Tuple[bool, str]:
    """Keep distinct source sockets alive and verify every flow in each round.

    Retry only missing replies; duplicates from this socket's earlier sends
    are harmless, but any foreign payload or backend prefix is a failure.
    """
    sockets = []
    sent: Dict[socket.socket, set] = {}
    try:
        for port, prefix in routes:
            for _ in range(count):
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sockets.append((sock, prefix))
                sock.settimeout(0.2)
                sock.connect(("127.0.0.1", port))
                sent[sock] = set()
        prefixes = dict(sockets)
        for round_no in range(3):
            pending = {}
            for flow, (sock, prefix) in enumerate(sockets):
                payload = struct.pack("!II", flow, round_no) + make_payload(rng, 128)
                pending[sock] = payload
                sent[sock].add(prefix + payload)
            deadline = time.monotonic() + 5.0
            while pending:
                for sock, payload in pending.items():
                    sock.send(payload)
                retry = min(deadline, time.monotonic() + 0.2)
                while pending:
                    remaining = retry - time.monotonic()
                    if remaining <= 0:
                        break
                    readable, _, _ = select.select(list(sent), [], [], remaining)
                    if not readable:
                        break
                    for sock in readable:
                        data = sock.recv(65536)
                        if data not in sent[sock]:
                            return False, "UDP reply has wrong flow, data or backend"
                        payload = pending.get(sock)
                        if (payload is not None and data == prefixes[sock] + payload
                                and time.monotonic() < deadline):
                            del pending[sock]
                if pending and time.monotonic() >= deadline:
                    return False, "%d UDP flows missing in round %d" % (
                        len(pending), round_no)
            if after_round is not None:
                after_round(round_no)
        return True, "%d UDP flows verified across 3 rounds" % len(sockets)
    finally:
        for sock, _prefix in sockets:
            sock.close()


def scen_udp_tcp_coexistence(ports: Sequence[int], rng: random.Random,
                             size: int) -> Tuple[bool, str]:
    """Exchange UDP while verified TCP streams remain active on the same ports."""
    ready = threading.Event()
    udp_active = threading.Event()
    tcp_progress = threading.Event()
    finish = threading.Event()
    payload = make_payload(rng, size)

    def tcp() -> None:
        sockets = []
        try:
            for port in ports:
                sock = connect(port)
                sockets.append(sock)
                sock.sendall(b"tcp-warmup")
                sock.settimeout(0.2)
                if recv_exact(sock, 10, deadline=time.monotonic() + 5.0) != b"tcp-warmup":
                    raise ValueError("TCP warmup mismatch")
            ready.set()
            if not udp_active.wait(5.0):
                raise TimeoutError("UDP phase never started")
            # The caller does not finish its UDP phase until it observes TCP
            # progress; these exact same sockets stay open for the final chunk.
            for sock in sockets:
                sock.settimeout(5.0)
                sock.sendall(payload)
                sock.settimeout(0.2)
                if recv_exact(sock, size, deadline=time.monotonic() + 5.0) != payload:
                    raise ValueError("TCP data mismatch during UDP")
            tcp_progress.set()
            if not finish.wait(10.0):
                raise TimeoutError("UDP phase never finished")
            for sock in sockets:
                sock.sendall(b"tcp-final")
                if recv_exact(sock, 9, deadline=time.monotonic() + 5.0) != b"tcp-final":
                    raise ValueError("TCP final data mismatch")
        finally:
            for sock in sockets:
                sock.close()

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(tcp)
        try:
            if not ready.wait(5.0):
                return False, "TCP did not verify its warmup"

            def after_round(round_no: int) -> None:
                if round_no == 0:
                    udp_active.set()
                elif round_no == 1 and not tcp_progress.wait(5.0):
                    raise TimeoutError("TCP made no verified progress during UDP")

            ok, detail = scen_udp_multiflow(
                [(port, b"") for port in ports], rng, 1, after_round=after_round)
            if not ok:
                return False, detail
            if not tcp_progress.is_set():
                return False, "TCP made no verified progress during UDP"
        finally:
            udp_active.set()
            finish.set()
            future.result()
    return True, "TCP and UDP verified on %d shared ports" % len(ports)


def run_multi_peer_topology(binary: Path, log_dir: Path, suite: Suite,
                            rng: random.Random, sizes: Sizes, *,
                            window: Optional[int], loglevel: int) -> None:
    if not suite.selected(MULTI_PEER_SCENARIOS):
        return
    (mux, hub_api, a_api, b_api, hub_echo, a_echo, b_echo,
     to_a, to_b, from_a, from_b) = free_ports(
         11, udp=range(4, 11) if suite.selected(("udp_multi_peer",)) else ())
    hub = build_identity_server(
        mux_port=mux, echo_port=hub_echo, reverse_listen=to_a,
        api_port=hub_api, window=window, loglevel=loglevel)
    hub["identity"] = {"claim": "hub", "listen": {
        "spoke-a": "127.0.0.1:%d" % to_a,
        "spoke-b": "127.0.0.1:%d" % to_b}}
    clients = []
    for claim, echo, listen, api in (("spoke-a", a_echo, from_a, a_api),
                                     ("spoke-b", b_echo, from_b, b_api)):
        cfg = build_identity_client(
            mux_port=mux, echo_port=echo, forward_listen=listen,
            api_port=api, tunnels=1, window=window, loglevel=loglevel,
            claim=claim)
        identity = cfg["identity"]
        assert isinstance(identity, dict)
        identity["listen"] = {"hub": "127.0.0.1:%d" % listen}
        clients.append(cfg)
    need_udp = bool(suite.selected(("udp_multi_peer",)))
    if need_udp:
        for cfg in [hub] + clients:
            _enable_lossymux(cfg)
    echoes = []
    for port, prefix in ((hub_echo, b"hub-----"), (a_echo, b"spoke-a-"),
                         (b_echo, b"spoke-b-")):
        echoes.append(EchoServer(port, "multi-tcp", prefix=prefix))
        if need_udp:
            echoes.append(UdpEchoServer(port, "multi-udp", prefix=prefix))
    daemons = Daemons(
        binary, log_dir, server_cfg=hub, client_cfg=clients[0],
        server_api=hub_api, client_api=a_api, tag="multi-peer",
        extra_clients=[(clients[1], b_api)])
    routes = [(to_a, b"spoke-a-"), (to_b, b"spoke-b-"),
              (from_a, b"hub-----"), (from_b, b"hub-----")]
    try:
        for echo in echoes:
            echo.start()
        if not daemons.start():
            suite.start_failed("multi_peer_topology_start", MULTI_PEER_SCENARIOS,
                               "daemons not healthy")
            return
        suite.run("identity_multi_peer", lambda: scen_identity_routes(
            routes, rng, sizes.stream_msg))
        suite.run("udp_multi_peer", lambda: scen_udp_multiflow(routes, rng, 1))
    finally:
        suite.teardown(daemons)
        for echo in echoes:
            echo.stop()


def scen_udp_unnegotiated(port: int, api: int) -> Tuple[bool, str]:
    def dropped() -> int:
        status, text = api_request(api, "/stats")
        if status != 200:
            raise ValueError("/stats returned HTTP %d" % status)
        fields = parse_stats(text).get("Datagrams", "").replace(",", "").split()
        return int(fields[fields.index("Dropped") + 1])

    before = dropped()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.2)
        sock.connect(("127.0.0.1", port))
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            sock.send(b"must-not-forward")
            try:
                sock.recv(65536)
                return False, "unnegotiated lossymux forwarded UDP"
            except socket.timeout:
                pass
    if dropped() <= before:
        return False, "UDP did not increase drops"
    return True, "UDP dropped without an echo"


def run_udp_negotiation_topology(binary: Path, log_dir: Path, suite: Suite,
                                 rng: random.Random, sizes: Sizes, *,
                                 window: Optional[int], loglevel: int) -> None:
    if not suite.selected(UDP_NEGOTIATION_SCENARIOS):
        return

    def negotiation() -> Tuple[bool, str]:
        for enabled in ("server", "client"):
            (echo_f, echo_r, mux, srv_api, cli_api, fwd, rev) = free_ports(
                7, udp=(0, 1, 5, 6))
            server = build_plain_server(
                mux_port=mux, echo_port=echo_f, reverse_listen=rev,
                api_port=srv_api, window=window, loglevel=loglevel)
            client = build_plain_client(
                mux_port=mux, echo_port=echo_r, forward_listen=fwd,
                api_port=cli_api, window=window, loglevel=loglevel)
            _enable_lossymux(server if enabled == "server" else client)
            port, api = (rev, srv_api) if enabled == "server" else (fwd, cli_api)
            daemons = Daemons(
                binary, log_dir, server_cfg=server, client_cfg=client,
                server_api=srv_api, client_api=cli_api, tag="udp-only-" + enabled)
            echoes = [EchoServer(echo_f), EchoServer(echo_r),
                      UdpEchoServer(echo_f), UdpEchoServer(echo_r)]
            try:
                for echo in echoes:
                    echo.start()
                if not daemons.start():
                    return False, "%s-only daemons not healthy" % enabled
                for listen in (fwd, rev):
                    ok, detail = scen_integrity(listen, rng, sizes.stream_msg, enabled)
                    if not ok:
                        return False, detail

                ok, detail = scen_udp_unnegotiated(port, api)
                if not ok:
                    return False, "%s-only: %s" % (enabled, detail)
                for listen in (fwd, rev):
                    ok, detail = scen_integrity(listen, rng, sizes.stream_msg, enabled)
                    if not ok:
                        return False, detail
            finally:
                suite.teardown(daemons)
                for echo in echoes:
                    echo.stop()
        return True, "both unilateral offers drop UDP and preserve TCP"

    suite.run("udp_negotiation", negotiation)


def scen_udp_burst(port: int, rng: random.Random, count: int,
                   size: int) -> Tuple[bool, str]:
    """Fire *count* datagrams back to back and collect the echoes.

    lossymux may drop under load, so success is: at least one echo, and every
    echo byte-identical to a datagram that was sent.
    """
    if not udp_echo(port, b"warmup"):
        return False, "no echo before the burst"
    sent = set()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    try:
        for i in range(count):
            payload = struct.pack("!I", i) + make_payload(rng, size - 4)
            sent.add(payload)
            s.sendto(payload, ("127.0.0.1", port))
        received = 0
        while True:
            try:
                data, _addr = s.recvfrom(65536)
            except socket.timeout:
                break
            if data == b"warmup":
                continue
            if data not in sent:
                return False, "echo of %d bytes matches nothing sent" % len(
                    data)
            received += 1
    finally:
        s.close()
    if received == 0:
        return False, "0/%d echoed" % count
    return True, "%d/%d echoed intact" % (received, count)


def scen_udp_stats(api_port: int, forward_port: int) -> Tuple[bool, str]:
    def counters() -> Tuple[int, int, str]:
        status, text = api_request(api_port, "/stats")
        if status != 200:
            raise ValueError("/stats returned HTTP %d" % status)
        line = parse_stats(text).get("Datagrams")
        if line is None:
            raise ValueError("/stats has no Datagrams line")
        # "Rx <n> (<bytes>), Tx <n> (<bytes>), Dropped <n>, Flows <n>"
        fields = line.replace(",", "").split()
        try:
            rx = int(fields[fields.index("Rx") + 1])
            tx = int(fields[fields.index("Tx") + 1])
        except (ValueError, IndexError):
            raise ValueError("unparsable Datagrams line: %r" % line) from None
        return rx, tx, line

    try:
        before_rx, before_tx, _line = counters()
        if not udp_echo(forward_port, b"lossymux-stats"):
            return False, "no echo for stats probe"
        rx, tx, line = counters()
    except ValueError as exc:
        return False, str(exc)
    if rx <= before_rx or tx <= before_tx:
        return False, "stats probe did not advance Rx and Tx: %r" % line
    return True, line


def run_udp_topology(binary: Path, log_dir: Path, suite: Suite,
                     rng: random.Random, sizes: Sizes, *,
                     window: Optional[int], loglevel: int) -> None:
    plain_scenarios = ("udp_forward", "udp_reverse", "udp_burst", "udp_stats",
                       "udp_shutdown", "udp_multiflow", "udp_tcp_coexistence")
    identity_scenarios = ("udp_identity", "udp_shutdown")
    need_plain = bool(suite.selected(plain_scenarios))
    need_identity = bool(suite.selected(identity_scenarios))
    if not need_plain and not need_identity:
        return
    (echo_f, echo_r, mux, srv_api, cli_api, fwd_listen, rev_listen,
     id_mux, id_srv_api, id_cli_api, id_fwd_listen,
     id_rev_listen) = free_ports(12, udp=(0, 1, 5, 6, 10, 11))
    log("udp topology ports: echoF=%d echoR=%d mux=%d idmux=%d" % (
        echo_f, echo_r, mux, id_mux))
    echoes = [EchoServer(echo_f, "u-echo-fwd"),
              EchoServer(echo_r, "u-echo-rev"),
              UdpEchoServer(echo_f, "u-udp-echo-fwd"),
              UdpEchoServer(echo_r, "u-udp-echo-rev")]
    for e in echoes:
        e.start()
    pairs = []
    plain = ident = None
    if need_plain:
        plain = Daemons(
            binary, log_dir,
            server_cfg=_enable_lossymux(build_plain_server(
                mux_port=mux, echo_port=echo_f, reverse_listen=rev_listen,
                api_port=srv_api, window=window, loglevel=loglevel)),
            client_cfg=_enable_lossymux(build_plain_client(
                mux_port=mux, echo_port=echo_r, forward_listen=fwd_listen,
                api_port=cli_api, window=window, loglevel=loglevel)),
            server_api=srv_api, client_api=cli_api, tag="udp")
        pairs.append((plain, plain_scenarios))
    if need_identity:
        ident = Daemons(
            binary, log_dir,
            server_cfg=_enable_lossymux(build_identity_server(
                mux_port=id_mux, echo_port=echo_f, reverse_listen=id_rev_listen,
                api_port=id_srv_api, window=window, loglevel=loglevel)),
            client_cfg=_enable_lossymux(build_identity_client(
                mux_port=id_mux, echo_port=echo_r, forward_listen=id_fwd_listen,
                api_port=id_cli_api, tunnels=1, window=window,
                loglevel=loglevel)),
            server_api=id_srv_api, client_api=id_cli_api, tag="udp-identity")
        pairs.append((ident, identity_scenarios))
    try:
        ready = []
        for daemons, scenarios in pairs:
            if daemons.start():
                ready.append(daemons)
            else:
                suite.start_failed("%s_topology_start" % daemons.tag, scenarios,
                                   "daemons not healthy")

        def forward() -> Tuple[bool, str]:
            ok = udp_echo(fwd_listen, b"lossymux-forward")
            return ok, "echoed" if ok else "no echo"

        def reverse() -> Tuple[bool, str]:
            ok = udp_echo(rev_listen, b"lossymux-reverse")
            return ok, "echoed" if ok else "no echo"

        def identity() -> Tuple[bool, str]:
            if not udp_echo(id_fwd_listen, b"lossymux-identity-fwd"):
                return False, "no forward echo"
            if not udp_echo(id_rev_listen, b"lossymux-identity-rev"):
                return False, "no reverse echo"
            return True, "both directions echoed"

        if plain in ready:
            suite.run("udp_forward", forward)
            suite.run("udp_reverse", reverse)
            suite.run("udp_burst", lambda: scen_udp_burst(
                fwd_listen, rng, sizes.pings * 10, 1200))
            suite.run("udp_stats", lambda: scen_udp_stats(cli_api, fwd_listen))
            suite.run("udp_multiflow", lambda: scen_udp_multiflow(
                [(fwd_listen, b""), (rev_listen, b"")], rng, sizes.streams // 4))
            suite.run("udp_tcp_coexistence", lambda: scen_udp_tcp_coexistence(
                [fwd_listen, rev_listen], rng, sizes.stream_msg))
        if ident in ready:
            suite.run("udp_identity", identity)

        def shutdown() -> Tuple[bool, str]:
            for daemons in ready:
                client_rc, server_rc = daemons.shutdown()
                if client_rc != 0 or server_rc != 0:
                    return False, "client rc=%s server rc=%s" % (
                        client_rc, server_rc)
            return True, "clean exit"

        if len(ready) == len(pairs):
            suite.run("udp_shutdown", shutdown)
    finally:
        for daemons, _scenarios in pairs:
            suite.teardown(daemons)
        for e in echoes:
            e.stop()


def run_resumption_topology(binary: Path, log_dir: Path, suite: Suite,
                            rng: random.Random, sizes: Sizes, *,
                            window: Optional[int], loglevel: int) -> None:
    if not suite.selected(RESUMPTION_SCENARIOS):
        return
    (echo_f, echo_r, mux_real, relay_front, srv_api, cli_api, fwd_listen,
     rev_listen) = free_ports(8)
    log("resumption topology: relay %d -> server mux %d" %
        (relay_front, mux_real))
    ef, er = EchoServer(echo_f, "r-echo-fwd"), EchoServer(echo_r, "r-echo-rev")
    ef.start()
    er.start()
    relay = MuxRelay(relay_front, mux_real)
    relay.start()
    daemons = Daemons(
        binary, log_dir,
        server_cfg=build_plain_server(
            mux_port=mux_real, echo_port=echo_f, reverse_listen=rev_listen,
            api_port=srv_api, window=window, loglevel=loglevel),
        # The client dials the relay, not the server directly.
        client_cfg=build_plain_client(
            mux_port=relay_front, echo_port=echo_r, forward_listen=fwd_listen,
            api_port=cli_api, window=window, loglevel=loglevel),
        server_api=srv_api, client_api=cli_api, tag="resume")
    try:
        if not daemons.start():
            suite.start_failed("resumption_topology_start",
                               RESUMPTION_SCENARIOS, "daemons not healthy")
            return

        suite.run("session_resumption", lambda: scen_resumption(
            fwd_listen, cli_api, relay, rng,
            size=sizes.resume_size, target_seconds=sizes.resume_seconds,
            drops=sizes.drops))

        def shutdown() -> Tuple[bool, str]:
            client_rc, server_rc = daemons.shutdown()
            if client_rc != 0 or server_rc != 0:
                return False, "client rc=%s server rc=%s" % (
                    client_rc, server_rc)
            return True, "clean exit"

        suite.run("resumption_shutdown", shutdown)
    finally:
        suite.teardown(daemons)
        relay.stop()
        ef.stop()
        er.stop()


# A minimal config that parses cleanly but leaves the transport plaintext, so
# conf_check emits its plaintext-mode warning while --dump-config runs. Shared
# by the two scenarios below; each writes its own copy of it.
PLAINTEXT_PROBE_CONFIG = {
    "mux_listen": "127.0.0.1:1",
    "connect": "127.0.0.1:1",
}


def scen_dump_config(binary: Path, log_dir: Path) -> Tuple[bool, str]:
    """--dump-config must put machine-readable JSON on stdout, and nothing else.

    The config is deliberately plaintext so conf_check warns while parsing it:
    that diagnostic has to reach stderr, because on stdout it would prepend a
    `W ...` line to the JSON and break every caller that pipes the output into
    a parser.
    """
    cfg = log_dir / "dump_config.json"
    write_config(cfg, PLAINTEXT_PROBE_CONFIG)
    cmd = [str(binary), "-c", str(cfg), "--dump-config"]
    log("+ %s" % quote_command(cmd))
    result = subprocess.run(cmd, cwd=str(log_dir), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=30.0)
    if result.returncode != 0:
        return False, "exit %d: %s" % (
            result.returncode, result.stderr.decode(errors="replace").strip())
    try:
        dumped = json.loads(result.stdout.decode("utf-8"))
    except ValueError as exc:
        return False, "stdout is not JSON (%s): %r" % (
            exc, result.stdout[:160])
    if not isinstance(dumped, dict) or "mux_listen" not in dumped:
        return False, "dumped config lacks mux_listen: %r" % (dumped,)
    # Without a diagnostic actually being emitted, the check above would pass
    # even if the sink were still pointed at stdout.
    stderr_text = result.stderr.decode(errors="replace")
    if "plaintext" not in stderr_text:
        return False, ("expected the plaintext-mode warning on stderr, "
                       "got %r" % stderr_text[:160])
    return True, "stdout parsed as JSON, warning on stderr"


def scen_loglevel_range(binary: Path, log_dir: Path) -> Tuple[bool, str]:
    """--loglevel must accept exactly the 0-8 the usage text documents.

    The rejection calls exit(), so it is only observable from outside the
    process; main_test.c covers the accepted bounds but cannot reach this.
    """
    cfg = log_dir / "loglevel_range.json"
    write_config(cfg, PLAINTEXT_PROBE_CONFIG)
    for level, want_ok in ((0, True), (8, True), (9, False), (99, False)):
        cmd = [str(binary), "-c", str(cfg), "--loglevel", str(level),
               "--dump-config"]
        log("+ %s" % quote_command(cmd))
        result = subprocess.run(cmd, cwd=str(log_dir), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=30.0)
        if not want_ok:
            if result.returncode == 0:
                return False, ("--loglevel %d accepted, but the usage text "
                               "documents 0-8" % level)
            continue
        if result.returncode != 0:
            return False, "--loglevel %d rejected: exit %d: %s" % (
                level, result.returncode,
                result.stderr.decode(errors="replace").strip())
        # An accepted level must not disturb the JSON on stdout: level 8 routes
        # every debug line the boot path emits through the sink, so this is what
        # pins those lines to stderr rather than ahead of the dump.
        try:
            json.loads(result.stdout.decode("utf-8"))
        except ValueError as exc:
            return False, "--loglevel %d: stdout is not JSON (%s): %r" % (
                level, exc, result.stdout[:160])
    return True, "0/8 accepted with JSON intact, 9/99 rejected"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Multi-scenario end-to-end smoke test for multiplexd. Builds live "
            "server/client topologies and exercises bidirectional integrity, "
            "concurrency, half-close, DRR fairness, observability, hot reload, "
            "parallel tunnels, session resumption, and graceful shutdown."
        )
    )
    parser.add_argument("--build-dir", default="build",
                        help="CMake build directory (default: build)")
    parser.add_argument(
        "--log-dir",
        help="logs/work dir (default: a new build/smoke_<timestamp>)")
    parser.add_argument("--seed", type=int,
                        help="random seed for reproducibility")
    parser.add_argument(
        "--duration", type=float, default=8.0,
        help="finite positive time budget (s) for time-based scenarios")
    parser.add_argument("--quick", action="store_true",
                        help="smaller sizes/counts for a fast run")
    parser.add_argument("--loglevel", type=int, default=6,
                        help="daemon loglevel 0-8 (default: 6)")
    parser.add_argument("--window", type=int,
                        help="set both stream_window and session_window")
    parser.add_argument("--only",
                        help="comma-separated scenario names to run")
    args = parser.parse_args(argv)
    if not math.isfinite(args.duration) or args.duration <= 0:
        parser.error("--duration must be a finite positive number")
    return args


def parse_only(value: Optional[str]) -> Optional[set]:
    """Parse --only, rejecting any name that is not a registered scenario.

    Checked before anything starts: a mistyped name would otherwise skip every
    scenario and still report [PASS].
    """
    if not value:
        return None
    only = set(s.strip() for s in value.split(","))
    unknown = only - set(ALL_SCENARIOS)
    if unknown:
        raise SystemExit(
            "--only names no known scenario: %s\nknown scenarios: %s"
            % (", ".join(sorted(unknown)), ", ".join(sorted(ALL_SCENARIOS))))
    return only


def make_sizes(args: argparse.Namespace) -> Sizes:
    if args.quick:
        return Sizes(
            bulk=2 << 20, streams=16, stream_msg=32 << 10, coexist_bulk=2 << 20,
            coexist_count=2, pings=12, tunnels=2,
            fuzz_duration=min(args.duration, 3.0), resume_size=1 << 20,
            resume_seconds=min(args.duration, 3.0), drops=2)
    return Sizes(
        bulk=8 << 20, streams=64, stream_msg=64 << 10, coexist_bulk=4 << 20,
        coexist_count=4, pings=30, tunnels=3,
        fuzz_duration=args.duration, resume_size=4 << 20,
        resume_seconds=max(4.0, args.duration), drops=2)


def make_default_log_dir(build_dir: Path) -> Path:
    """Create a log dir no other run is using: build/smoke_<timestamp>[_N].

    Two runs started within the same second must not share one: --gencerts
    refuses to overwrite the other run's certificates, and the scenario configs
    and daemon logs would collide as well.  mkdir() without exist_ok claims a
    name atomically, so a run that loses the race moves on to the next suffix.
    """
    stem = "smoke_%s" % time.strftime("%Y%m%d_%H%M%S")
    log_dir = build_dir / stem
    suffix = 0
    while True:
        try:
            log_dir.mkdir()
            return log_dir
        except FileExistsError:
            suffix += 1
            log_dir = build_dir / ("%s_%d" % (stem, suffix))


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    only = parse_only(args.only)
    ensure_project_root(ROOT)

    build_dir = resolve_path(ROOT, args.build_dir)
    binary = build_dir / "bin" / "multiplexd"
    if not binary.exists():
        raise SystemExit("multiplexd not found: %s" % binary)

    has_tls = build_has_tls(build_dir)
    if has_tls is None:
        # config.h unreadable; fall back to the (less reliable) cache value.
        cmake_cache = parse_cmake_cache(build_dir / "CMakeCache.txt")
        has_tls = cmake_cache.get("USE_TLS_LIBRARY") != "none"
    if not has_tls:
        raise SystemExit(
            "TLS not available in this build (WITH_TLS=0); "
            "smoke test requires TLS and --gencerts")

    if args.log_dir:
        log_dir = resolve_path(ROOT, args.log_dir)
        log_dir.mkdir(parents=True, exist_ok=True)
    else:
        log_dir = make_default_log_dir(build_dir)

    sizes = make_sizes(args)
    rng = random.Random(args.seed)

    log("multiplexd : %s" % binary)
    log("log dir    : %s" % log_dir)
    log("seed       : %s" % args.seed)
    log("mode       : %s" % ("quick" if args.quick else "full"))

    # Provide the shared certificate set for all topologies.  Cert generation
    # (--gencerts) is an OpenSSL-only tool, absent from the mbedTLS and no-TLS
    # builds; when the build under test does not provide it, fall back to the
    # built-in self-signed RSA-4096 cert/key (works with every TLS backend) used
    # for both peers, exactly as the unit tests do.
    # identity.verify needs certificates carrying an identity URI
    # subjectAltName; only --gencerts produces those, so the built-in-cert
    # fallback below cannot exercise it.  --identity is spelled out because
    # certificates carry no identity unless asked; the values match what the
    # identity topology claims.
    have_identity_certs = binary_supports_gencerts(binary)
    if have_identity_certs:
        log("")
        log("generating certificates (ed25519)")
        cmd = [str(binary), "--gencerts", "server,client",
               "--identity", "server,client",
               "--sni", "smoke.test.local", "--keytype", "ed25519"]
        log("+ %s" % quote_command(cmd))
        # --gencerts logs its diagnostics to stdout, not stderr.
        result = subprocess.run(cmd, cwd=str(log_dir), stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=30.0)
        if result.returncode != 0:
            raise SystemExit("gencerts failed (code %d):\n%s" % (
                result.returncode, result.stdout.decode(errors="replace")))
    else:
        log("")
        log("build has no --gencerts (non-OpenSSL backend); "
            "using built-in RSA-4096 certificate")
        for role in ("server", "client"):
            (log_dir / ("%s-cert.pem" % role)).write_text(
                BUILTIN_CERT_PEM, encoding="utf-8")
            (log_dir / ("%s-key.pem" % role)).write_text(
                BUILTIN_KEY_PEM, encoding="utf-8")

    suite = Suite(only=only)
    suite.run("dump_config", lambda: scen_dump_config(binary, log_dir))
    suite.run("loglevel_range", lambda: scen_loglevel_range(binary, log_dir))
    run_load_topology(binary, log_dir, suite, rng, sizes,
                      window=args.window, loglevel=args.loglevel)
    run_parallel_topology(binary, log_dir, suite, rng, sizes,
                          window=args.window, loglevel=args.loglevel)
    if build_has_tls(build_dir) is not False:
        run_psk_topology(binary, log_dir, suite, rng, sizes,
                         loglevel=args.loglevel)
    if have_identity_certs:
        run_identity_verify_topology(binary, log_dir, suite, rng, sizes,
                                     window=args.window,
                                     loglevel=args.loglevel)
    else:
        log("")
        log("skipping identity-verify topology: the built-in certificate "
            "carries no identity subjectAltName")
        suite.skip(IDENTITY_VERIFY_MATCH_SCENARIOS
                   + IDENTITY_VERIFY_MISMATCH_SCENARIOS,
                   "built-in certificate carries no identity")
    run_multi_peer_topology(binary, log_dir, suite, rng, sizes,
                            window=args.window, loglevel=args.loglevel)
    run_udp_negotiation_topology(binary, log_dir, suite, rng, sizes,
                                 window=args.window, loglevel=args.loglevel)
    run_udp_topology(binary, log_dir, suite, rng, sizes,
                     window=args.window, loglevel=args.loglevel)
    run_resumption_topology(binary, log_dir, suite, rng, sizes,
                            window=args.window, loglevel=args.loglevel)

    # --- Summary -----------------------------------------------------------
    log("")
    log("=== summary ===")
    width = max((len(r.name) for r in suite.results), default=4)
    gating_failures = 0
    xfail = 0
    xpass = 0
    for r in suite.results:
        if r.gating_failure:
            gating_failures += 1
        elif r.status == "XFAIL":
            xfail += 1
        elif r.status == "XPASS":
            xpass += 1
        log("  %-5s  %-*s  %6.2fs  %s" %
            (r.status, width, r.name, r.seconds, r.detail))

    for r in suite.results:
        if r.status == "XPASS":
            log("")
            log("note: %s now passes — remove it from KNOWN_FAILING so it "
                "gates again" % r.name)

    log("")
    log("logs: %s" % log_dir)
    total = len(suite.results)
    extras = []
    if xfail:
        extras.append("%d known-failing (xfail)" % xfail)
    if xpass:
        extras.append("%d unexpectedly passing (xpass)" % xpass)
    suffix = (" [%s]" % ", ".join(extras)) if extras else ""
    if gating_failures:
        log("[FAIL] %d/%d scenario(s) failed%s" %
            (gating_failures, total, suffix))
        return 1
    log("[PASS] all gating scenario(s) passed%s" % suffix)
    return 0


if __name__ == "__main__":
    sys.exit(main())
