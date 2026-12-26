"""All networking is replaced; reserved addresses exercise the pinned boundary."""
import socket

import pytest


def test_resolution_checks_every_answer_before_connect(monkeypatch):
    from fxapk.core import pinned_transport as pt
    from fxapk.config import fetch
    monkeypatch.setattr(fetch, "_ip_is_blocked", lambda ip: str(ip) == "192.0.2.2")
    monkeypatch.setattr(pt.socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ("192.0.2.1", "192.0.2.2")])
    monkeypatch.setattr(pt.socket, "socket", lambda *a, **k: pytest.fail("connected before all answers checked"))
    with pytest.raises(ValueError):
        pt.resolve_public("api.example.test", 443)


def test_numeric_connect_never_resolves_again_and_checks_peer(monkeypatch):
    from fxapk.core import pinned_transport as pt
    from fxapk.config import fetch
    monkeypatch.setattr(fetch, "_ip_is_blocked", lambda ip: False)
    monkeypatch.setattr(pt.socket, "getaddrinfo", lambda *a, **k: pytest.fail("numeric pin must not resolve again"))
    class Sock:
        closed = False
        peer = "192.0.2.1"
        def settimeout(self, value): pass
        def connect(self, target): self.target = target
        def getpeername(self): return self.peer, 443
        def close(self): self.closed = True
    sock = Sock()
    monkeypatch.setattr(pt.socket, "socket", lambda *a: sock)
    assert pt.connect_pinned("192.0.2.1", 443, timeout=2) is sock
    assert sock.target == ("192.0.2.1", 443)
    sock.peer = "192.0.2.2"
    with pytest.raises(ValueError):
        pt.connect_pinned("192.0.2.1", 443, timeout=2)
    assert sock.closed


def test_config_guard_unavailable_is_closed(monkeypatch):
    from fxapk.config import fetch
    monkeypatch.setattr(fetch, "_GUARDED_ADAPTER_CLS", None)
    assert fetch._build_guarded_session() is None


def test_config_guard_calls_shared_pin_not_original_connection(monkeypatch):
    from fxapk.core import pinned_transport as pt
    from fxapk.config import fetch
    monkeypatch.setattr(pt, "resolve_public", lambda host, port: ["192.0.2.1"])
    class Sock:
        def getpeername(self): return "192.0.2.1", 443
    sock = Sock()
    calls = []
    monkeypatch.setattr(pt, "connect_pinned", lambda ip, port, **kw: calls.append((ip, port)) or sock)
    class Base:
        host, port, timeout = "api.example.test", 443, 2
        source_address, socket_options = None, None
        def _new_conn(self): pytest.fail("unvalidated second DNS/connection")
    conn = type("Guard", (fetch._PeerGuardMixin, Base), {})()
    assert conn._new_conn() is sock
    assert calls == [("192.0.2.1", 443)]
    assert conn.peer_ip == "192.0.2.1"


def test_resolution_deadline_returns_without_connecting(monkeypatch):
    from fxapk.core import pinned_transport as pt
    import threading
    release, completed = threading.Event(), threading.Event()
    def blocked(*args, **kwargs):
        try:
            release.wait(2)
            return []
        finally:
            completed.set()
    monkeypatch.setattr(pt.socket, "getaddrinfo", blocked)
    try:
        with pytest.raises(TimeoutError):
            pt.resolve_public("api.example.test", 443, timeout=0.01)
    finally:
        release.set()
        completed.wait(1)


def test_response_reader_caps_headers_and_body_together():
    from io import BytesIO
    import time
    from fxapk.core.pinned_transport import _DeadlineReader
    class Sock:
        def settimeout(self, value): pass
    meter = {"remaining": 5, "consumed": 0}
    reader = _DeadlineReader(BytesIO(b"HTTP/1.1 200 OK\r\n"), Sock(), time.monotonic() + 2, meter)
    output = bytearray(100)
    assert reader.readinto(output) == 5
    assert meter == {"remaining": 0, "consumed": 5}
    with pytest.raises(OSError, match="byte_budget"):
        reader.readinto(output)


def test_resolve_public_preserves_getaddrinfo_order(monkeypatch):
    from fxapk.core import pinned_transport as pt
    from fxapk.config import fetch
    monkeypatch.setattr(fetch, "_ip_is_blocked", lambda ip: False)
    monkeypatch.setattr(pt.socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", 443)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::5", 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.5", 443)),
    ])
    assert pt.resolve_public("api.example.test", 443) == ["203.0.113.5", "2001:db8::5"]


def test_connect_first_fallback_and_non_public_fail_closed(monkeypatch):
    from fxapk.core import pinned_transport as pt
    from fxapk.config import fetch
    monkeypatch.setattr(fetch, "_ip_is_blocked", lambda ip: str(ip) == "192.0.2.99")
    attempts = []

    class Sock:
        def __init__(self, peer):
            self.peer = peer
        def settimeout(self, value): pass
        def connect(self, target):
            addr = target[0]
            attempts.append(addr)
            if addr == "203.0.113.5":
                raise ConnectionRefusedError("first_refused")
            if addr == "198.51.100.8":
                raise TimeoutError("second_timed_out")
        def getpeername(self): return self.peer, 443
        def close(self): pass

    monkeypatch.setattr(pt.socket, "socket", lambda *a: Sock("2001:db8::5"))
    sock = pt.connect_first(["203.0.113.5", "2001:db8::5"], 443, timeout=2)
    assert sock.getpeername()[0] == "2001:db8::5"
    assert attempts == ["203.0.113.5", "2001:db8::5"]

    attempts.clear()
    with pytest.raises(ValueError, match="non_public_address"):
        pt.connect_first(["192.0.2.99", "2001:db8::5"], 443, timeout=2)
    assert attempts == []

    attempts.clear()
    with pytest.raises(TimeoutError, match="second_timed_out"):
        pt.connect_first(["203.0.113.5", "198.51.100.8"], 443, timeout=2)
    assert attempts == ["203.0.113.5", "198.51.100.8"]


def test_resolve_public_ip_literals_bypass_dns_slots_and_getaddrinfo(monkeypatch):
    from fxapk.core import pinned_transport as pt
    from fxapk.config import fetch

    monkeypatch.setattr(
        fetch,
        "_ip_is_blocked",
        lambda ip: str(ip) in {"127.0.0.1", "::1", "fe80::1"},
    )
    monkeypatch.setattr(
        pt.socket,
        "getaddrinfo",
        lambda *a, **k: pytest.fail("IP literals must not invoke socket.getaddrinfo"),
    )

    # Drain all 4 _DNS_SLOTS to prove numeric IPv4/IPv6 literals never contend for resolver slots.
    acquired = 0
    while pt._DNS_SLOTS.acquire(blocking=False):
        acquired += 1
    try:
        assert pt.resolve_public("203.0.113.5", 443, timeout=1.0) == ["203.0.113.5"]
        assert pt.resolve_public("2001:DB8::5", 443, timeout=1.0) == ["2001:db8::5"]
        assert pt.resolve_public("[2001:DB8::5]", 443, timeout=1.0) == ["2001:db8::5"]
        with pytest.raises(ValueError, match="non_public_address"):
            pt.resolve_public("[::1]", 443, timeout=1.0)
        with pytest.raises(ValueError, match="non_public_address"):
            pt.resolve_public("[fe80::1%eth0]", 443, timeout=1.0)
        with pytest.raises(TimeoutError, match="resolver_budget_unavailable"):
            pt.resolve_public("203.0.113.5", 443, timeout=0)
    finally:
        for _ in range(acquired):
            pt._DNS_SLOTS.release()


def test_pinned_connection_suppresses_ip_literals_from_tls_sni(monkeypatch):
    import ssl
    from types import SimpleNamespace
    from fxapk.core import pinned_transport as pt
    from fxapk.dynamic.pcap_ingest import _parse_client_hello

    wrapped_calls: list[tuple[object, object]] = []
    fake_sock = SimpleNamespace(close=lambda: None, getpeername=lambda: ("2001:db8::5", 443))
    orig_create_ctx = ssl.create_default_context

    for raw_host, raw_sni in (
        ("[2001:db8::5]", "[2001:db8::5]"),
        ("2001:db8::5", None),
        ("203.0.113.5", "203.0.113.5"),
    ):
        conn = pt.PinnedConnection(
            {"host": raw_host, "port": 443, "scheme": "https", "sni": raw_sni},
            "2001:db8::5",
        )
        assert conn.sni is None, f"IP literal must not populate conn.sni: {raw_host}/{raw_sni}"

        # Verify real OpenSSL ClientHello wire bytes omit SNI extension while check_hostname stays True.
        real_ctx = orig_create_ctx()
        assert real_ctx.check_hostname is True
        server_hostname = conn.sni if conn.sni is not None else conn._verify_ip
        assert server_hostname is not None and not server_hostname.startswith("[")
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        bio_obj = real_ctx.wrap_bio(inc, out, server_hostname=server_hostname)
        try:
            bio_obj.do_handshake()
        except ssl.SSLWantReadError:
            pass
        assert _parse_client_hello(out.read())[0] is None

        # Also verify PinnedConnection.connect() passes unbracketed canonical IP when check_hostname=True,
        # and None when check_hostname=False.
        for chk, expected in ((True, conn._verify_ip), (False, None)):
            fake_ctx = SimpleNamespace(minimum_version=None, check_hostname=chk)
            fake_ctx.wrap_socket = lambda s, *, server_hostname: (
                wrapped_calls.append((chk, server_hostname)) or s
            )
            monkeypatch.setattr(pt.ssl, "create_default_context", lambda c=fake_ctx: c)
            monkeypatch.setattr(pt, "connect_first", lambda *a, **k: fake_sock)
            conn.connect()
            assert wrapped_calls[-1] == (chk, expected)

    # Adversarial checks: no double-bracket Host header, port-suffixed host/sni cleaned,
    # and octal/hex/decimal/%zone IP literals rejected fail-closed without calling getaddrinfo.
    v6_conn = pt.PinnedConnection(
        {"host": "[2001:db8::5]:8443", "port": None, "scheme": "https", "sni": "[2001:db8::5]:8443"},
        "2001:db8::5",
    )
    assert v6_conn.host == "2001:db8::5"
    assert v6_conn.port == 8443
    assert v6_conn.sni is None
    assert v6_conn._wrap_ipv6(v6_conn.host.encode("ascii")) == b"[2001:db8::5]"  # type: ignore[attr-defined]

    dom_conn = pt.PinnedConnection(
        {"host": "api2026.example.test:8443", "port": 8443, "scheme": "https", "sni": None},
        "203.0.113.5",
    )
    assert dom_conn.host == "api2026.example.test"
    assert dom_conn.sni == "api2026.example.test"

    for bad_host in (
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "[203.0.113.5]",
        "fe80::1%eth0",
        "0177\u30020\u30020\u30021",
        "127\uff0e1",
        "0x7f\uff611",
        ":8080",
        "   ",
    ):
        with pytest.raises(ValueError, match="non_public_address"):
            pt.resolve_public(bad_host, 443, timeout=1.0)
        with pytest.raises(ValueError, match="non_public_address"):
            pt.PinnedConnection({"host": bad_host, "port": 443, "scheme": "https"}, "203.0.113.5")

    # IDNA 点号公网 IP 仍须被识别为纯 IP 字面量（禁填 TLS SNI，且标准化为 ASCII IP）。
    # 夹具使用公网地址 1.1.1.1：203.0.113.0/24 属保留文档段，按 A06/A34 地址策略必须拒绝。
    idna_ip_conn = pt.PinnedConnection(
        {"host": "1\u30021\uff0e1\uff611", "port": None, "scheme": "https"},
        "1.1.1.1",
    )
    assert idna_ip_conn.port == 443
    assert idna_ip_conn.sni is None
    assert pt.resolve_public("1\u30021\uff0e1\uff611", 443, timeout=1.0) == ["1.1.1.1"]
    with pytest.raises(ValueError, match="non_public_address"):
        pt.resolve_public("203.0.113.5", 443, timeout=1.0)

    # host 内嵌端口与 request["port"] 冲突时必须显式拒绝。
    with pytest.raises(ValueError, match="invalid_port"):
        pt.PinnedConnection(
            {"host": "[2001:db8::5]:8443", "port": 443, "scheme": "https"},
            "2001:db8::5",
        )


