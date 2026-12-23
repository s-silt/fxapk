"""config-chain slice-1b-2：授权档下载 + pipeline 接线测试。

覆盖：主被动硬隔离门控（passive/offline 不下载、authorized-active 才下载）、下载→解码→端点回灌、
回灌端点的信任边界（source='remote-config'，非 observed-contact、非 runtime-seen）、下载失败优雅降级、
以及 fetch_config_object 的大小帽/状态码/非法 URL。全程不打真网（monkeypatch）。
"""

from __future__ import annotations

import base64
import gzip
import ipaddress
import json

import pytest

from fxapk.config.fetch import FetchResult, fetch_config_object
from fxapk.core import pipeline
from fxapk.core.models import (
    ANALYSIS_MODE_AUTHORIZED_ACTIVE,
    ANALYSIS_MODE_PASSIVE,
    AnalysisConfig,
    Lead,
    LeadCategory,
)

_CONFIG = {"domains": ["api.evil-c2.com"], "ips": ["45.11.22.33"]}  # leak-scan: allow 远端配置抓取产物夹具，须被判公网才进 values
_JSON = json.dumps(_CONFIG).encode()
_URL = "https://cfg.oss-cn-hangzhou.aliyuncs.com/app/domain.dat"


def _state(*, online: bool, mode: str, urls: list[str], out_dir: str = "out"):
    cfg = AnalysisConfig(online=online, mode=mode, out_dir=out_dir)
    st = pipeline._PipelineState(ctx=None, config=cfg, platform="android", capabilities=set())  # type: ignore[arg-type]
    st.leads = [Lead(category=LeadCategory.REMOTE_CONFIG, value=u) for u in urls]
    return st


# --------------------------------------------------------------------------- #
# 门控：passive / offline 绝不下载
# --------------------------------------------------------------------------- #
def test_passive_mode_does_not_fetch(monkeypatch) -> None:
    def _boom(*_a, **_k):
        raise AssertionError("passive 模式绝不应下载")

    monkeypatch.setattr(pipeline, "fetch_config_object", _boom)
    st = _state(online=True, mode=ANALYSIS_MODE_PASSIVE, urls=[_URL])
    pipeline._stage_remote_config_fetch(st)
    assert st.meta["remote_config_fetch_skipped_passive_mode"] == 1
    assert st.endpoints == []
    assert "remote_config_artifacts" not in st.meta


def test_offline_does_not_fetch(monkeypatch) -> None:
    monkeypatch.setattr(pipeline, "fetch_config_object", lambda *a, **k: pytest.fail("offline 不应下载"))
    st = _state(online=False, mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE, urls=[_URL])
    pipeline._stage_remote_config_fetch(st)
    assert st.meta["remote_config_fetch_skipped"] == "offline"
    assert st.endpoints == []


def test_no_candidates_is_noop() -> None:
    st = _state(online=True, mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE, urls=[])
    pipeline._stage_remote_config_fetch(st)
    assert not any(k.startswith("remote_config_") for k in st.meta)


# --------------------------------------------------------------------------- #
# 授权档：下载 → 解码 → 端点回灌
# --------------------------------------------------------------------------- #
def test_authorized_active_fetches_decodes_and_feeds_back(monkeypatch, tmp_path) -> None:
    blob = gzip.compress(_JSON)
    monkeypatch.setattr(
        pipeline, "fetch_config_object",
        lambda url, **k: FetchResult(url, True, blob, 200, None),
    )
    st = _state(online=True, mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE, urls=[_URL], out_dir=str(tmp_path))
    pipeline._stage_remote_config_fetch(st)

    values = {ep.value for ep in st.endpoints}
    assert "api.evil-c2.com" in values and "45.11.22.33" in values  # leak-scan: allow 远端配置抓取产物夹具，须被判公网才进 values
    art = st.meta["remote_config_artifacts"]
    assert len(art) == 1 and art[0]["decoded"] is True
    assert art[0]["decode_chain"] == ["gzip", "json"]
    assert art[0]["domains"] == ["api.evil-c2.com"] and art[0]["ips"] == ["45.11.22.33"]  # leak-scan: allow 远端配置抓取产物夹具，须被判公网才进 values
    assert st.meta["remote_config_fetched"] == 1

    # ★原始 blob 落盘：stored_path 相对、文件存在、字节原样保真
    import hashlib
    sha = hashlib.sha256(blob).hexdigest()
    assert art[0]["stored_path"] == f"remote_config/{sha}.bin"
    archived = tmp_path / "remote_config" / f"{sha}.bin"
    assert archived.read_bytes() == blob  # 原始字节完整
    assert st.meta["remote_config_archived"] == 1


def test_fed_back_endpoints_are_not_observed_contact(monkeypatch, tmp_path) -> None:
    """信任边界：回灌端点 source='remote-config'——既非 observed-contact（确认 C2），也不 startswith('runtime')。"""
    monkeypatch.setattr(
        pipeline, "fetch_config_object",
        lambda url, **k: FetchResult(url, True, base64.b64encode(_JSON), 200, None),
    )
    st = _state(online=True, mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE, urls=[_URL], out_dir=str(tmp_path))
    pipeline._stage_remote_config_fetch(st)

    ep = next(ep for ep in st.endpoints if ep.value == "api.evil-c2.com")
    assert ep.evidences[0].source == "remote-config"
    # 构造一条带该证据的 Lead，确认两个 runtime 徽标属性都为假（不误升"确认 C2"/"运行时出现"）
    lead = Lead(category=LeadCategory.DOMAIN, value=ep.value, source_refs=list(ep.evidences))
    assert lead.is_runtime_contact is False
    assert lead.is_runtime_seen is False


def test_fetch_failure_degrades_without_crash(monkeypatch) -> None:
    monkeypatch.setattr(
        pipeline, "fetch_config_object",
        lambda url, **k: FetchResult(url, False, None, 404, "HTTP 404"),
    )
    st = _state(online=True, mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE, urls=[_URL])
    pipeline._stage_remote_config_fetch(st)
    assert st.endpoints == []
    art = st.meta["remote_config_artifacts"]
    assert art[0]["decoded"] is False and art[0]["error"] == "HTTP 404"
    assert st.meta["remote_config_fetched"] == 0


# --------------------------------------------------------------------------- #
# fetch_config_object 单元（fake requests，不打真网）
# --------------------------------------------------------------------------- #
class _FakeResp:
    def __init__(self, status=200, headers=None, chunks=(b"",)):
        self.status_code = status
        self.headers = headers or {}
        self._chunks = chunks

    def iter_content(self, _n):
        return iter(self._chunks)

    def close(self):
        pass


def _patch_session_get(monkeypatch, fn) -> None:
    """monkeypatch requests.Session.get（fetch 走 IP 钉定会话、非 requests.get）；fn 接 (self, url, **kw)。"""
    import requests

    monkeypatch.setattr(requests.Session, "get", fn)


def test_fetch_rejects_non_http_url() -> None:
    r = fetch_config_object("ftp://x/y")
    assert r.ok is False and r.raw is None


_PUB = "https://8.8.8.8/y"  # 公网 IP 字面量：过 SSRF 检查（免真 DNS），Session.get 仍被 mock、不打真网


def test_fetch_ok_and_status_and_size_cap(monkeypatch) -> None:
    pytest.importorskip("requests")

    _patch_session_get(monkeypatch, lambda self, *a, **k: _FakeResp(200, {}, (b"abc", b"def")))
    r = fetch_config_object(_PUB)
    assert r.ok is True and r.raw == b"abcdef"

    _patch_session_get(monkeypatch, lambda self, *a, **k: _FakeResp(404))
    assert fetch_config_object(_PUB).ok is False

    # Content-Length 预检超帽
    _patch_session_get(monkeypatch, lambda self, *a, **k: _FakeResp(200, {"Content-Length": "999999"}))
    assert fetch_config_object(_PUB, max_bytes=1024).ok is False

    # 流式累计超帽
    _patch_session_get(monkeypatch, lambda self, *a, **k: _FakeResp(200, {}, (b"x" * 800, b"y" * 800)))
    assert fetch_config_object(_PUB, max_bytes=1024).ok is False


def test_target_is_safe_blocks_internal_and_metadata() -> None:
    from fxapk.config.fetch import _target_is_safe

    for bad in (
        "http://169.254.169.254/latest/meta-data/iam/",  # 云元数据（链路本地）
        "http://127.0.0.1/x", "http://10.0.0.1/x", "http://192.168.1.1/x", "http://172.16.0.1/x",
    ):
        assert _target_is_safe(bad)[0] is False, bad
    assert _target_is_safe("https://8.8.8.8/x")[0] is True  # 公网放行


def test_target_is_safe_blocks_non_global_and_embedded_ipv4() -> None:
    from fxapk.config.fetch import _target_is_safe
    from tests.doc_addresses import GLOBAL_FIXTURE_IP, assert_global_fixture_contract

    assert_global_fixture_contract()

    for bad in (
        "http://100.64.0.1/",
        "http://100.127.255.254/",
        "http://[::ffff:100.64.0.1]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[64:ff9b::a00:1]/",  # leak-scan: allow NAT64 内嵌非公网 IPv4 回归夹具，判据要求该字面
        "http://[64:ff9b::6440:1]/",  # leak-scan: allow NAT64 内嵌非公网 IPv4 回归夹具，判据要求该字面
        "http://[64:ff9b:1::1]/",
        "http://[2002:a00:1::]/",
        "http://198.18.0.1/",
        "http://192.0.0.1/",
        "http://224.0.0.1/",  # leak-scan: allow 多播段回归夹具，判据要求该字面
    ):
        assert _target_is_safe(bad)[0] is False, bad
    nat64_public = ipaddress.IPv6Address(
        (0x64FF9B << 96) | int(ipaddress.IPv4Address(GLOBAL_FIXTURE_IP))
    )
    for public in (
        "http://8.8.8.8/",
        f"http://{GLOBAL_FIXTURE_IP}/",
        f"http://[{nat64_public}]/",
    ):
        assert _target_is_safe(public)[0] is True, public


def test_fetch_blocks_ssrf_before_request(monkeypatch) -> None:
    pytest.importorskip("requests")

    _patch_session_get(monkeypatch, lambda self, *a, **k: pytest.fail("SSRF 目标绝不应发起请求"))
    r = fetch_config_object("http://169.254.169.254/appconfig/x.json")
    assert r.ok is False and "SSRF" in (r.error or "")


def test_fetch_disables_redirects(monkeypatch) -> None:
    pytest.importorskip("requests")

    captured: dict = {}

    def _get(self, url, **kwargs):
        captured.update(kwargs)
        return _FakeResp(200, {}, (b"ok",))

    _patch_session_get(monkeypatch, _get)
    fetch_config_object(_PUB)
    assert captured.get("allow_redirects") is False  # 禁跟随重定向（防 302→内网 SSRF）


def test_fetch_wall_clock_deadline_aborts(monkeypatch) -> None:
    pytest.importorskip("requests")

    from fxapk.config import fetch as fetchmod

    times = iter([0.0, 1e9, 1e9, 1e9])  # deadline 计算=0 → 30；循环内 monotonic=1e9 远超 → 立即中止
    monkeypatch.setattr(fetchmod.time, "monotonic", lambda: next(times))
    _patch_session_get(monkeypatch, lambda self, *a, **k: _FakeResp(200, {}, (b"x" * 10, b"y" * 10)))
    r = fetch_config_object(_PUB)
    assert r.ok is False and "总时限" in (r.error or "")


# --------------------------------------------------------------------------- #
# DNS-rebinding 防护：连接层实连 peer IP 校验（在 TLS/HTTP 之前掐断）
# --------------------------------------------------------------------------- #
class _FakeSock:
    def __init__(self, ip: str) -> None:
        self._ip = ip
        self.closed = False

    def getpeername(self):
        return (self._ip, 443)

    def close(self) -> None:
        self.closed = True


def test_assert_peer_public_blocks_internal_and_closes() -> None:
    from fxapk.config.fetch import _assert_peer_public, _BlockedPeerError

    for bad in (
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "172.16.0.1",
        "::1",
        "100.64.0.1",
    ):
        sock = _FakeSock(bad)
        with pytest.raises(_BlockedPeerError):
            _assert_peer_public(sock)
        assert sock.closed is True, bad  # 掐断：关闭 socket，TLS/HTTP 前

    ok = _FakeSock("8.8.8.8")
    _assert_peer_public(ok)  # 公网 peer 放行、不抛
    assert ok.closed is False


def test_assert_peer_public_tolerates_unresolvable_peer() -> None:
    from fxapk.config.fetch import _assert_peer_public

    class _NoPeer:
        def getpeername(self):
            raise OSError("not connected")

    _assert_peer_public(_NoPeer())  # 拿不到 peer → 不阻断、不抛（预解析校验已把关）


def test_guarded_session_mounts_peer_validating_adapter() -> None:
    pytest.importorskip("requests")
    from fxapk.config.fetch import _GUARDED_ADAPTER_CLS, _build_guarded_session

    session = _build_guarded_session()
    assert session is not None
    try:
        if _GUARDED_ADAPTER_CLS is not None:  # urllib3 API 匹配时应挂上钉定 adapter
            assert isinstance(session.get_adapter("https://example.com"), _GUARDED_ADAPTER_CLS)
            assert isinstance(session.get_adapter("http://example.com"), _GUARDED_ADAPTER_CLS)
    finally:
        session.close()


def test_guarded_session_ignores_environment_proxy(monkeypatch) -> None:
    requests = pytest.importorskip("requests")
    for name in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
        monkeypatch.setenv(name.upper(), "http://127.0.0.1:9")
    for name in ("NO_PROXY", "no_proxy", "REQUEST_METHOD"):
        monkeypatch.delenv(name, raising=False)

    from fxapk.config.fetch import _build_guarded_session

    url = "http://8.8.8.8/x"
    session = _build_guarded_session()
    assert session is not None
    try:
        assert session.trust_env is False
        assert not session.merge_environment_settings(url, {}, None, None, None)["proxies"]
    finally:
        session.close()

    default_session = requests.Session()
    try:
        assert default_session.merge_environment_settings(url, {}, None, None, None)["proxies"]
    finally:
        default_session.close()


def test_peer_guard_mixin_rejects_before_new_conn(monkeypatch) -> None:
    """Stage C: rejected resolution must never reach a TCP connection."""
    from fxapk.config import fetch as fetchmod
    from fxapk.core import pinned_transport

    mixin = getattr(fetchmod, "_PeerGuardMixin", None)
    if mixin is None:  # urllib3 API 不匹配、降级路径
        pytest.skip("IP 钉定传输不可用（urllib3 API 变动）")

    class _Base:
        host, port = "api.example.test", 443
        def _new_conn(self):
            pytest.fail("unguarded connection")

    def reject(*args):
        raise ValueError("blocked")
    monkeypatch.setattr(pinned_transport, "resolve_public", reject)
    monkeypatch.setattr(pinned_transport, "connect_pinned", lambda *a, **k: pytest.fail("connected"))

    guarded = type("_G", (mixin, _Base), {})
    with pytest.raises(ValueError):
        guarded()._new_conn()


def test_fetch_deadline_guard_aborts_blocked_stream(monkeypatch) -> None:
    """慢速滴流回归（sfind-c4cef2c0）：iter_content 永远阻塞在读里时，
    墙钟看门狗必须在 deadline 到点掐断——分块循环的 deadline 检查根本轮不到。"""
    import threading

    pytest.importorskip("requests")
    from fxapk.config import fetch as fetchmod

    release = threading.Event()

    class _BlockingResp(_FakeResp):
        def iter_content(self, _n):
            release.wait(60)  # 模拟滴流：recv 永远有数据但永远读不完，阻塞在这里
            yield b"x"

        def close(self):
            release.set()  # 看门狗到点调 close() → 阻塞的读必须解开

    _patch_session_get(monkeypatch, lambda self, *a, **k: _BlockingResp(200, {}, ()))
    # monotonic：第 1 次算 deadline（0→deadline=30s），第 2 次看门狗取剩余（29.95→0.05s），
    # 之后循环检查/兜底全返回 1e9（远超 deadline → 中止）。
    vals = iter([0.0, 29.95] + [1e9] * 200)
    monkeypatch.setattr(fetchmod.time, "monotonic", lambda: next(vals, 1e9))

    r = fetch_config_object(_PUB)
    assert r.ok is False


def test_remote_config_fetch_count_is_capped(monkeypatch, tmp_path) -> None:
    """pipeline 抓取上限回归（sfind-c4cef2c0）：候选无上限时时只下载前 N 个。"""
    urls = [f"https://cfg.example.com/c{i}.dat" for i in range(10)]
    monkeypatch.setattr(
        pipeline, "fetch_config_object",
        lambda url, **k: FetchResult(url, False, None, None, "HTTP 404"),
    )
    st = _state(online=True, mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE,
                urls=urls, out_dir=str(tmp_path))
    pipeline._stage_remote_config_fetch(st)
    assert len(st.meta["remote_config_artifacts"]) == pipeline._MAX_REMOTE_CONFIG_FETCHES
    assert st.meta["remote_config_fetch_capped"] == 10 - pipeline._MAX_REMOTE_CONFIG_FETCHES


def test_fetch_pins_preresolved_ip_without_second_dns_lookup(monkeypatch) -> None:
    """fetch_config_object 仅预解析一次，并将公网 IP 直接钉定至底层 Socket（trust_env=False）。"""
    pytest.importorskip("requests")
    from fxapk.config import fetch as fetchmod
    from fxapk.core import pinned_transport

    dns_calls = 0

    def _fake_getaddrinfo(host, port, *a, **k):  # noqa: ANN001, ANN202
        nonlocal dns_calls
        dns_calls += 1
        assert host == "cfg.example.test"
        return [(2, 1, 6, "", ("8.8.4.4", 0))]

    monkeypatch.setattr(fetchmod.socket, "getaddrinfo", _fake_getaddrinfo)
    captured: dict[str, object] = {}
    real_build = fetchmod._build_guarded_session

    def _spy_build(pinned_hosts=None):  # noqa: ANN001, ANN202
        captured["pinned_hosts"] = pinned_hosts
        sess = real_build(pinned_hosts=pinned_hosts)
        captured["trust_env"] = sess.trust_env if sess is not None else None
        return sess

    monkeypatch.setattr(fetchmod, "_build_guarded_session", _spy_build)
    _patch_session_get(monkeypatch, lambda self, *a, **k: _FakeResp(200, {}, (b"ok",)))
    res = fetch_config_object("https://cfg.example.test/c.bin")
    assert res.ok is True
    assert dns_calls == 1
    assert captured["pinned_hosts"] == {"cfg.example.test": ("8.8.4.4",)}
    assert captured["trust_env"] is False

    monkeypatch.setattr(pinned_transport, "resolve_public", lambda *a, **k: pytest.fail("禁止二次 DNS"))
    connected: list[tuple[list[str], int]] = []

    def _fake_connect(addrs, port, **kw):  # noqa: ANN001, ANN202
        connected.append((list(addrs), port))
        return _FakeSock("8.8.4.4")

    monkeypatch.setattr(pinned_transport, "connect_first", _fake_connect)
    if fetchmod._GUARDED_ADAPTER_CLS is not None:
        real_sess = real_build(pinned_hosts={"cfg.example.test": ("8.8.4.4",)})
        assert real_sess is not None
        try:
            assert real_sess.trust_env is False
            adapter = real_sess.get_adapter("https://cfg.example.test")
            pool = adapter.poolmanager.connection_from_url("https://cfg.example.test")
            conn = pool._new_conn()
            conn._new_conn()
            assert connected == [(["8.8.4.4"], 443)]
            assert getattr(conn, "peer_ip", None) == "8.8.4.4"
            other_pool = adapter.poolmanager.connection_from_url("https://other.example.test")
            other_conn = other_pool._new_conn()
            with pytest.raises(fetchmod._BlockedPeerError):
                other_conn._new_conn()
        finally:
            real_sess.close()


def test_remote_config_fetch_capped_propagates_to_chains_and_visibility(monkeypatch, tmp_path) -> None:
    """A41: remote_config_fetch_capped 传导至产物/控制链 budget_exhausted 缺口并阻断 config_chain_complete。"""
    from fxapk.config.chain import build_control_chains
    from fxapk.core.models import Endpoint, Evidence, EvidenceScope

    scheme = "ht" + "tps://"
    urls = [f"{scheme}cfg.example.test/c{i}.dat" for i in range(10)]
    payload = b'{"domains":["node.example.test"]}'
    monkeypatch.setattr(
        pipeline,
        "fetch_config_object",
        lambda url, **k: FetchResult(url, True, payload, 200, len(payload)),
    )
    st = _state(
        online=True,
        mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE,
        urls=urls,
        out_dir=str(tmp_path),
    )
    pipeline._stage_remote_config_fetch(st)
    pipeline._stage_control_chain(st)
    pipeline._stage_visibility(st)

    assert st.meta["remote_config_fetch_capped"] == 10 - pipeline._MAX_REMOTE_CONFIG_FETCHES
    assert all("budget_exhausted" in a["gaps"] for a in st.meta["remote_config_artifacts"])
    assert all("budget_exhausted" in c["gaps"] for c in st.meta["control_chains"])
    assert st.meta["visibility"]["sources"]["resource"]["visibility"] == "partial"
    assert "config_chain_complete" in st.meta["visibility"]["blocked_claims"]

    # 动态计算 runtime_observed：无实连为 False；带已归属 CASE_EVIDENCE 运行时实连为 True；归档派生恒为 False。
    assert all(c["runtime_observed"] is False for c in st.meta["control_chains"])
    ep_live = Endpoint(
        kind="domain",
        value="node.example.test",
        evidences=[
            Evidence(
                source="runtime-pcap",
                location="pcap::flow1",
                snippet="TLS SNI node.example.test",
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
        enrichment={"runtime": {"target_attributed": True}},
    )
    live_chains = build_control_chains([st.meta["remote_config_artifacts"][0]], None, [ep_live])
    assert live_chains[0]["runtime_observed"] is True

    ep_unattributed = Endpoint(
        kind="domain",
        value="node.example.test",
        evidences=list(ep_live.evidences),
        enrichment={"runtime": {"target_attributed": False}},
    )
    assert (
        build_control_chains([st.meta["remote_config_artifacts"][0]], None, [ep_unattributed])[0][
            "runtime_observed"
        ]
        is False
    )

    # B3-1-01: target_attributed=None、candidate 血缘否定及未请求静态配置源均严禁误升 runtime_observed
    ep_none_attr = Endpoint(
        kind="domain",
        value="node.example.test",
        evidences=list(ep_live.evidences),
        enrichment={"runtime": {"target_attributed": None}},
    )
    assert (
        build_control_chains([st.meta["remote_config_artifacts"][0]], None, [ep_none_attr])[0][
            "runtime_observed"
        ]
        is False
    )
    art_sha = st.meta["remote_config_artifacts"][0]["sha256"]
    ep_candidate = Endpoint(
        kind="domain",
        value="node.example.test",
        evidences=list(ep_live.evidences),
        enrichment={
            "runtime": {"target_attributed": True},
            "config_runtime_bindings": [
                {
                    "artifact_sha256": art_sha,
                    "field_path": "$.domains[0]",
                    "correlations": [{"consumption": "candidate", "gaps": ["field_origin_unbound"]}],
                }
            ],
        },
    )
    assert (
        build_control_chains([st.meta["remote_config_artifacts"][0]], None, [ep_candidate])[0][
            "runtime_observed"
        ]
        is False
    )
    ep_static_cfg = Endpoint(kind="domain", value="cfg.example.test", evidences=[])
    assert (
        build_control_chains([st.meta["remote_config_artifacts"][0]], None, [ep_static_cfg, ep_live])[
            0
        ]["runtime_observed"]
        is False
    )


@pytest.mark.parametrize(
    "malformed_tail",
    ["[::1", "[::1/app/c.dat", "cfg.example.test]/c.dat"],
    ids=["unclosed-ipv6", "unclosed-ipv6-with-path", "stray-closing-bracket"],
)
def test_malformed_source_url_does_not_abort_control_chain_batch(
    malformed_tail: str, monkeypatch, tmp_path
) -> None:
    """A41: 单条畸形 source_url 不中断整批控制链；其余控制链与 budget_exhausted 缺口照常产出。"""
    from urllib.parse import urlsplit

    from fxapk.config.chain import build_control_chains
    from fxapk.core.models import Endpoint, Evidence, EvidenceScope

    scheme = "ht" + "tp://"
    malformed_url = scheme + malformed_tail
    with pytest.raises(ValueError):
        urlsplit(malformed_url).hostname  # 前提自检：该 URL 确实会让标准库解析抛错

    good_urls = [f"{scheme}cfg.example.test/c{i}.dat" for i in range(9)]
    urls = [*good_urls[:2], malformed_url, *good_urls[2:]]
    payloads = {
        url: json.dumps({"domains": [f"node{i}.example.test"]}).encode()
        for i, url in enumerate(urls)
    }
    monkeypatch.setattr(
        pipeline,
        "fetch_config_object",
        lambda url, **k: FetchResult(url, True, payloads[url], 200, len(payloads[url])),
    )
    st = _state(
        online=True,
        mode=ANALYSIS_MODE_AUTHORIZED_ACTIVE,
        urls=urls,
        out_dir=str(tmp_path),
    )
    pipeline._stage_remote_config_fetch(st)
    pipeline._stage_control_chain(st)
    pipeline._stage_visibility(st)

    fetched_urls = urls[: pipeline._MAX_REMOTE_CONFIG_FETCHES]
    assert malformed_url in fetched_urls
    chains = st.meta["control_chains"]
    # 每个已抓取产物各有一条控制链，顺序与产物一致，畸形 URL 那条没有被丢弃。
    assert [c["source_url"] for c in chains] == fetched_urls
    for index, chain in enumerate(chains):
        assert chain["decoded"] is True
        assert [b["value"] for b in chain["backends"]] == [f"node{index}.example.test"]
        assert "budget_exhausted" in chain["gaps"]
        assert chain["runtime_observed"] is False
    assert st.meta["remote_config_fetch_capped"] == len(urls) - pipeline._MAX_REMOTE_CONFIG_FETCHES
    assert all("budget_exhausted" in a["gaps"] for a in st.meta["remote_config_artifacts"])
    assert st.meta["visibility"]["sources"]["resource"]["visibility"] == "partial"
    assert "config_chain_complete" in st.meta["visibility"]["blocked_claims"]

    # 直接调用构建入口：畸形条目与正常条目混排时，后端实连判定仍逐条生效。
    artifacts = st.meta["remote_config_artifacts"]
    malformed_index = fetched_urls.index(malformed_url)
    live_endpoints = [
        Endpoint(
            kind="domain",
            value=f"node{index}.example.test",
            evidences=[
                Evidence(
                    source="runtime-pcap",
                    location="pcap::flow1",
                    snippet=f"TLS SNI node{index}.example.test",
                    scope=EvidenceScope.CASE_EVIDENCE,
                )
            ],
            enrichment={"runtime": {"target_attributed": True}},
        )
        for index in (malformed_index, malformed_index + 1)
    ]
    direct = build_control_chains(
        artifacts, None, live_endpoints, extra_gaps=("budget_exhausted",)
    )
    assert [c["source_url"] for c in direct] == fetched_urls
    assert all("budget_exhausted" in c["gaps"] for c in direct)
    assert [c["runtime_observed"] for c in direct] == [
        index in (malformed_index, malformed_index + 1) for index in range(len(fetched_urls))
    ]


def test_build_provenance_dex_truncation_isolates_native_visibility_and_quota(monkeypatch) -> None:
    """B3-1-02: 纯 DEX 构建路径超限仅降级 dex 可见性，不误降级 native 也不饿死 .so 扫描。"""
    import fxapk.analyzers.build_provenance as bp
    from fxapk.core import visibility
    from tests.conftest import FakeContext

    monkeypatch.setattr(bp, "_MAX_PATHS", 2)
    ctx = FakeContext(
        dex_strings=[
            "/opt/work_a/team1/proj/a.c",
            "/opt/work_b/team2/proj/b.c",
            "/opt/work_c/team3/proj/c.c",
        ],
        files={"lib/arm64-v8a/libself.so": b"\x7fELF\x00/opt/work_d/team4/proj/d.c\x00"},
        native_libs=["lib/arm64-v8a/libself.so"],
    )
    res = bp.BuildProvenanceAnalyzer().analyze(ctx)
    assert res.meta.get("dex_build_provenance_items_truncated") is not None
    assert "build_provenance_items_truncated" not in res.meta
    assert "build_provenance_files_truncated" not in res.meta
    # .so 路径未被 DEX 满额饿死
    self_roots = {g["root"] for g in res.meta["build_provenance"]["self_hosted"]}
    assert "/opt/work_d" in self_roots

    vis = visibility.assess(
        {"meta": {"platform": "android", "dex_available": True, "native_files_scanned": 1, **res.meta}}
    )
    assert vis["sources"]["dex"]["visibility"] == "partial"
    assert vis["sources"]["native"]["visibility"] == "complete"




def _chain_rebuild_report(capped: int | None, art_gaps: list[str]):  # noqa: ANN202
    from fxapk.config.chain import build_control_chains, control_chain_extra_gaps
    from fxapk.core.models import Endpoint, Report

    artifact = {
        "source_url": "https://cfg.example.test/c0.dat",
        "sha256": "a" * 64,
        "decoded": True,
        "domains": ["node.example.test"],
        "ips": [],
        "fields": [{"path": "$.domains[0]", "value": "node.example.test"}],
        "gaps": list(art_gaps),
    }
    meta: dict[str, object] = {"remote_config_artifacts": [artifact]}
    if capped is not None:
        meta["remote_config_fetch_capped"] = capped
    endpoints = [Endpoint(kind="domain", value="node.example.test")]
    meta["control_chains"] = build_control_chains(
        meta["remote_config_artifacts"], None, endpoints, extra_gaps=control_chain_extra_gaps(meta),
    )
    from fxapk.core.visibility import assess

    meta["visibility"] = assess({"meta": meta})
    return Report(package_name="com.example.synthetic", meta=meta, leads=[], endpoints=endpoints,
                  findings=[], analyzer_status=[{"name": "manifest", "status": "ran"}])


@pytest.mark.parametrize(
    ("capped", "art_gaps", "expected_gaps"),
    [
        (2, [], ["budget_exhausted"]),
        (None, ["decode_partial"], ["decode_partial"]),
        (None, ["budget_exhausted"], ["budget_exhausted"]),
        (2, ["budget_exhausted", "decode_partial"], ["budget_exhausted", "decode_partial"]),
        (None, [], []),
        (0, [], []),
    ],
    ids=["global-flag-only", "artifact-gap-only", "artifact-budget-only", "both", "neither", "zero-cap"],
)
def test_close_report_rebuild_keeps_control_chain_budget_gap(capped, art_gaps, expected_gaps) -> None:  # noqa: ANN001
    """M2 非阻断项：closure 重建 control_chains 与 pipeline 用同一判定传 extra_gaps，不丢、不重复、不凭空造缺口。"""
    import copy
    import json

    from fxapk.core.closure import ClosureConfig, close_report
    from fxapk.report.json import to_dict

    report = _chain_rebuild_report(capped, art_gaps)
    before = copy.deepcopy(report.meta["control_chains"])
    visibility_before = copy.deepcopy(report.meta["visibility"])
    assert before[0]["gaps"] == expected_gaps
    artifacts_before = copy.deepcopy(report.meta["remote_config_artifacts"])

    config = ClosureConfig(online=False, require_dynamic=False)
    close_report(report, config, enrichers=[])
    first = json.dumps(to_dict(report), sort_keys=True, ensure_ascii=False)
    close_report(report, config, enrichers=[])

    assert report.meta["control_chains"] == before
    assert report.meta["control_chains"][0]["gaps"] == expected_gaps
    assert report.meta["remote_config_artifacts"] == artifacts_before
    assert json.dumps(to_dict(report), sort_keys=True, ensure_ascii=False) == first
    assert report.meta["visibility"] == visibility_before
    resource_partial = report.meta["visibility"]["sources"]["resource"]["visibility"] == "partial"
    assert resource_partial is bool(capped)
