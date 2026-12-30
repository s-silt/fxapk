"""fxapk.dynamic.capture 的单测。

策略：全程不碰真机/真子进程/真流量。monkeypatch：
- fxapk.core.device.has_device / has_frida / has_mitmproxy（控制前置）。
- capture._start_mitmdump / _start_frida_unpinning / _adb* / _wait / _terminate
  （编排步骤替身，避免真起子进程）。
- capture._parse_flows（注入假端点，断言运行时端点提取 + 报告写出）。

覆盖：
- 无设备 → status="skipped"，reason 写明缺啥，playbook 非空（含 mitmdump/adb 代理/CA/frida/抓 duration）。
- 缺 frida / 缺 mitmproxy → skipped + reason。
- 有设备+frida+mitmproxy → status="done"，提取 runtime 端点（source="runtime"），写 runtime_report.json。
- 真解析 flows：monkeypatch mitmproxy reader，断言从假流抽出 url/host 端点。
- 编排异常 → status="error"，仍清理子进程（finally）。
- 子进程清理：_terminate 被调用（finally 保证）。
"""

from __future__ import annotations

import inspect
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from fxapk.core import device
from fxapk.core.models import Endpoint, Evidence
from fxapk.dynamic import (
    STATUS_DEGRADED,
    STATUS_DONE,
    STATUS_ERROR,
    STATUS_SKIPPED,
)
from fxapk.dynamic import capture, pcap_ingest
from fxapk.dynamic.capture_plan import CaptureDecision


# ---------------------------------------------------------------------------
# 测试替身
# ---------------------------------------------------------------------------


class _FakeProc:
    """subprocess.Popen 的最小替身：记录是否被 terminate/kill。"""

    def __init__(self) -> None:
        self.terminated = False
        self.killed = False
        self._alive = True

    def poll(self) -> int | None:
        return None if self._alive else 0

    def terminate(self) -> None:
        self.terminated = True
        self._alive = False

    def kill(self) -> None:
        self.killed = True
        self._alive = False

    def wait(self, timeout: float | None = None) -> int:
        self._alive = False
        return 0


def _set_capabilities(
    monkeypatch: pytest.MonkeyPatch,
    *,
    has_device: bool = True,
    has_frida: bool = True,
    has_mitmproxy: bool = True,
    frida_server_running: bool = True,
) -> None:
    monkeypatch.setattr(device, "has_device", lambda: has_device)
    monkeypatch.setattr(device, "has_frida", lambda: has_frida)
    monkeypatch.setattr(device, "has_mitmproxy", lambda: has_mitmproxy)
    # 与 unpack 口径一致：capture 也探测设备上 frida-server 是否在跑。
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: frida_server_running)
    # A1-3：capture.run 起手会探能力矩阵（capability_probe.probe_available 碰 adb / 设备侧 IO）——
    # 单测里替换成据上面 mock 的 flags 派生的纯逻辑能力集，既保持"不碰真机/真子进程"，又让
    # report.meta.capture_capabilities 如实反映被 mock 的环境（floor 底座随 has_device 一并给全）。
    from fxapk.dynamic import capabilities as _caps
    from fxapk.dynamic import capability_probe as _cp

    def _fake_probe(serial: str | None = None) -> set[str]:
        avail: set[str] = set()
        if has_device:
            avail |= {_caps.CAP_ADB, _caps.CAP_DEVICE, _caps.CAP_DEVICE_TCPDUMP, _caps.CAP_ROOT_CAPTURE}
        if has_frida:
            avail.add(_caps.CAP_FRIDA)
        if has_mitmproxy:
            avail.add(_caps.CAP_MITMPROXY)
        return avail

    monkeypatch.setattr(_cp, "probe_available", _fake_probe)


#: _stub_orchestration 会把 _clear_stale_proxy 换成"无残留"桩；针对残留路径的用例
#: 需要用回真实实现，故在此留一份未被 patch 的引用。
_REAL_PROXY_STARTUP_NOTICE = capture._proxy_startup_notice
_REAL_RESTORE_PROXY = capture._restore_proxy
_REAL_ADB_CLEAR_PROXY = capture._adb_clear_proxy
_REAL_ADB_REVERSE = capture._adb_reverse


def _stub_orchestration(
    monkeypatch: pytest.MonkeyPatch,
    *,
    mitm: _FakeProc | None = None,
    frida: _FakeProc | None = None,
    wait_raises: bool = False,
) -> dict[str, Any]:
    """把真编排步骤换成无副作用替身，返回调用记录。

    抓包加固引入的新副作用（provision.ensure_mitm_ca / _check_frida_version_match）
    在此默认 monkeypatch 为"全 OK、无告警"，保证既有 done/error 用例不因真实
    adb/frida 调用而行为漂移；针对加固路径的新用例会再覆写这两个桩。
    """
    calls: dict[str, Any] = {
        "mitm": mitm,
        "frida": frida,
        "terminated": [],
        "adb": [],
        "waited": False,
        "ensure_ca_called": False,
        "version_check_called": False,
    }

    monkeypatch.setattr(capture, "_start_mitmdump", lambda flows_file: mitm)
    monkeypatch.setattr(
        capture, "_start_frida_unpinning", lambda package, out_path, serial=None: frida
    )
    # P0：默认让 frida-core 会话路径不可用（返回 (None, None)），既有用例继续走 subprocess
    # 回退路径（_start_frida_unpinning），行为零漂移；针对会话路径的新用例会再覆写此桩。
    # serial 关键字默认 None（向后兼容；多设备修复后 _capture 会透传选定 serial）。
    monkeypatch.setattr(
        capture,
        "_start_frida_session",
        lambda package, sink, jsbridge_sink=None, api_sink=None, antidetect_sink=None, credential_sink=None, sqlcipher_sink=None, clipboard_sink=None, remote_control_sink=None, serial=None, **_frida_kw: (None, None),
    )
    monkeypatch.setattr(capture, "_adb_reverse", lambda serial=None: (calls["adb"].append("reverse") or True))
    monkeypatch.setattr(capture, "_adb_set_proxy", lambda serial=None, **_kw: (calls["adb"].append("proxy") or True))
    # 主机端口就绪探测：单测里默认"已就绪"。不 stub 会真去 connect 本机 8080、
    # 每个用例白等满超时（实测把整份用例拖到分钟级）。
    monkeypatch.setattr(capture, "_mitm_port_ready", lambda *a, **k: True)
    monkeypatch.setattr(
        capture, "_adb_clear_proxy",
        lambda serial=None: (calls["adb"].append("clear_proxy"), True)[1],
    )
    # 起手残留探测默认"无残留"；专项用例各自覆写。
    monkeypatch.setattr(capture, "_device_cleanup_serial", lambda serial: serial or "test-device")
    monkeypatch.setattr(capture, "_proxy_startup_notice", lambda serial=None: "")
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (True, {}))
    monkeypatch.setattr(capture, "_reverse_destination", lambda serial: (True, f"tcp:{capture._PROXY_PORT}"))
    monkeypatch.setattr(
        capture, "_restore_proxy",
        lambda serial, original, written: (calls["adb"].append("clear_proxy"), "restored")[1],
    )
    monkeypatch.setattr(capture, "_adb_remove_reverse", lambda serial=None: (calls["adb"].append("remove_reverse"), "removed")[1])
    # 设备在线时也必须保持单测零副作用；专项 floor / UID / timeline 用例会各自覆写。
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *args, **kwargs: None)
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *args, **kwargs: None)
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *args, **kwargs: None)

    class _NoopSocketSampler:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def start(self) -> None:
            pass

        def stop(self) -> None:
            return None

    monkeypatch.setattr(capture, "_SocketSampler", _NoopSocketSampler)

    # 加固新调用：默认 CA 成功、版本匹配，无告警（避免污染既有用例的 reason 断言）。
    def _fake_ensure_ca(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls["ensure_ca_called"] = True
        return {"ok": True, "action": "installed_system", "detail": ""}

    def _fake_version_match(*args: Any, **kwargs: Any) -> tuple[bool, str]:
        calls["version_check_called"] = True
        return True, ""

    monkeypatch.setattr(capture.provision, "ensure_mitm_ca", _fake_ensure_ca)
    monkeypatch.setattr(capture, "_check_frida_version_match", _fake_version_match)

    def _fake_wait(duration: int) -> None:
        calls["waited"] = True
        if wait_raises:
            raise RuntimeError("boom during capture")

    monkeypatch.setattr(capture, "_wait", _fake_wait)

    def _fake_terminate(proc: Any, label: str) -> None:
        calls["terminated"].append(label)
        if proc is not None:
            proc.terminate()

    monkeypatch.setattr(capture, "_terminate", _fake_terminate)
    return calls


# ---------------------------------------------------------------------------
# 无前置 → skipped + playbook
# ---------------------------------------------------------------------------


def test_no_device_skipped_with_playbook(monkeypatch, tmp_path):
    _set_capabilities(monkeypatch, has_device=False)
    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=30)

    assert result["status"] == STATUS_SKIPPED
    assert "在线 adb 设备" in result["reason"]
    assert result["artifacts"] == []
    assert result["report_paths"] == []
    # playbook 应覆盖关键取证步骤
    pb = "\n".join(result["playbook"])
    assert result["playbook"]
    assert "mitmdump" in pb
    assert "http_proxy" in pb or "reverse" in pb
    assert "mitm" in pb.lower()  # CA / mitm.it
    assert "frida" in pb
    assert "30" in pb  # duration 体现在手册


def test_missing_frida_reason(monkeypatch, tmp_path):
    _set_capabilities(monkeypatch, has_frida=False)
    result = capture.run("com.test.app", out_dir=str(tmp_path))
    assert result["status"] == STATUS_SKIPPED
    assert "frida" in result["reason"]
    assert result["playbook"]


def test_missing_mitmproxy_reason(monkeypatch, tmp_path):
    _set_capabilities(monkeypatch, has_mitmproxy=False)
    result = capture.run("com.test.app", out_dir=str(tmp_path))
    assert result["status"] == STATUS_SKIPPED
    assert "mitmproxy" in result["reason"]


def test_multiple_missing_listed_in_reason(monkeypatch, tmp_path):
    _set_capabilities(monkeypatch, has_device=False, has_frida=False, has_mitmproxy=False)
    result = capture.run("com.test.app", out_dir=str(tmp_path))
    assert result["status"] == STATUS_SKIPPED
    assert "在线 adb 设备" in result["reason"]
    assert "frida" in result["reason"]
    assert "mitmproxy" in result["reason"]


def test_device_probe_exception_treated_as_missing(monkeypatch, tmp_path):
    def _boom() -> bool:
        raise RuntimeError("adb exploded")

    monkeypatch.setattr(device, "has_device", _boom)
    monkeypatch.setattr(device, "has_frida", lambda: True)
    monkeypatch.setattr(device, "has_mitmproxy", lambda: True)
    result = capture.run("com.test.app", out_dir=str(tmp_path))
    assert result["status"] == STATUS_SKIPPED
    assert "在线 adb 设备" in result["reason"]


# ---------------------------------------------------------------------------
# 前置满足 → done + 运行时端点
# ---------------------------------------------------------------------------


def test_capture_done_extracts_runtime_endpoints(monkeypatch, tmp_path):
    _set_capabilities(monkeypatch)
    mitm = _FakeProc()
    frida = _FakeProc()
    calls = _stub_orchestration(monkeypatch, mitm=mitm, frida=frida)

    # 假 flows 文件 + 假解析结果（运行时端点）
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00fake-flow-bytes")

    fake_eps = [
        Endpoint(
            value="https://api.fraud-gw.cn/v1/pay",
            kind="url",
            evidences=[Evidence(source="runtime", location=str(flows_file), snippet="x")],
        ),
        Endpoint(
            value="api.fraud-gw.cn",
            kind="domain",
            evidences=[Evidence(source="runtime", location=str(flows_file), snippet="x")],
        ),
    ]
    monkeypatch.setattr(capture, "_parse_flows", lambda f: fake_eps)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=5)

    assert result["status"] == STATUS_DONE
    # artifacts 含 flows 文件
    assert str(flows_file) in result["artifacts"]
    # report_paths 含 runtime_report.json
    report_file = tmp_path / "runtime_report.json"
    assert str(report_file) in result["report_paths"]
    assert report_file.exists()

    # 报告内容：运行时端点，source=runtime
    data = json.loads(report_file.read_text(encoding="utf-8"))
    assert data["package_name"] == "com.test.app"
    assert data["source"] == "runtime"
    assert data["endpoint_total"] == 2
    values = {ep["value"] for ep in data["endpoints"]}
    assert "https://api.fraud-gw.cn/v1/pay" in values
    assert "api.fraud-gw.cn" in values
    for ep in data["endpoints"]:
        assert any(ev["source"] == "runtime" for ev in ep["evidences"])

    # 编排被执行：等待 + adb 代理 + 清理子进程
    assert calls["waited"] is True
    assert "proxy" in calls["adb"]
    assert "reverse" in calls["adb"]
    assert "clear_proxy" in calls["adb"]
    assert "remove_reverse" in calls["adb"]
    # 两个子进程都被清理
    assert "mitmdump" in calls["terminated"]
    assert "frida" in calls["terminated"]
    assert mitm.terminated is True
    assert frida.terminated is True


def test_capture_done_no_flows_still_done(monkeypatch, tmp_path):
    """流文件未生成（无端点）仍应 done，端点为 0。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert result["status"] == STATUS_DONE
    # 无 flows 文件 → artifacts 不含它
    assert result["artifacts"] == []
    report_file = tmp_path / "runtime_report.json"
    assert report_file.exists()
    data = json.loads(report_file.read_text(encoding="utf-8"))
    assert data["endpoint_total"] == 0


# ---------------------------------------------------------------------------
# 异常 → error，且仍清理子进程
# ---------------------------------------------------------------------------


def test_capture_total_failure_is_degraded_not_fake_done(monkeypatch, tmp_path):
    """★ P0-4：代理未起 + 无 floor + 0 端点 + MITM 0 字节（总失败组合）→ status=degraded、
    capture_complete=False、capture_signals 记实——不得伪装成 done。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_adb_set_proxy", lambda serial=None, **_kw: False)  # 代理起不来
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: None)  # 无 floor pcap

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    assert result["status"] == STATUS_DEGRADED
    assert "证据路径" in result["reason"]
    data = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert data["capture_complete"] is False
    sig = data["capture_signals"]
    assert sig["proxy_set"] is False and sig["floor_pulled"] is False
    assert sig["degraded"] is True


def test_capture_proxy_ok_but_quiet_app_still_done(monkeypatch, tmp_path):
    """★ P0-4 反向护栏：代理起了但 app 安静（0 flows/端点）→ 仍 done（证据路径成立），不误降级。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_adb_set_proxy", lambda serial=None, **_kw: True)  # 代理起成功
    monkeypatch.setattr(capture, "_adb_reverse", lambda serial=None: True)  # reverse 成 → MITM 通道通

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert result["status"] == STATUS_DONE
    data = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert data["capture_complete"] is True
    assert data["capture_signals"]["proxy_set"] is True
    assert data["capture_signals"]["mitm_channel_ok"] is True
    assert data["capture_signals"]["quality"]["dynamic_status"] == "failed"


def _mitm_ip_ep(ip: str, port: int | None = None, *, response: bool = True) -> Endpoint:
    """mitm 侧的 IP 端点，带闭环门控要的两项证据（由 _collect_flow_endpoints 在真实路径上写入）。

    ``response=False`` 复刻「请求发出去了、后端没应」——HTTPFlow 有请求就存在，响应可以是
    None；tshark 的明文/解密两路更是只抽请求。``port=None`` 复刻旧 runtime_report（无 ip:port）。
    """
    rt: dict[str, object] = {}
    if response:
        rt["mitm_response_seen"] = True
    if port is not None:
        rt["mitm_peers"] = [f"{ip}:{port}"]
    ep = Endpoint(value=ip, kind="ip")
    ep.enrichment["runtime"] = rt
    return ep


def _mitm_domain_ep(host: str, *, response: bool = True) -> Endpoint:
    ep = Endpoint(value=host, kind="domain")
    ep.enrichment["runtime"] = {"mitm_response_seen": True} if response else {}
    return ep


def test_build_capture_quality_requires_target_attributed_business_traffic(
    monkeypatch,
) -> None:  # noqa: ANN001
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: value == "198.51.100.10")
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp",
                src_ip="10.0.0.2",
                src_port=50000,
                dst_ip="198.51.100.10",
                dst_port=443,
                packets=2,
                payload_bytes=40,
                sni={"api.example.test"},
            )
        ]
    )

    quality = capture._build_capture_quality(
        summary,
        # mitm 端点须自带「确实收到过响应」与「实连到的 ip:port」——只有请求、或只对上裸 IP，
        # 都不足以证明这条端点上发生过一次完整往返（见 _mitm_has_response / _mitm_ip_ports）。
        [_mitm_ip_ep("198.51.100.10", 443)],
        {"tcp/198.51.100.10:443": {"is_target_app": True}},  # A2：键含 proto 族（对齐 pcap_app_attribution）
        channel_ready=True,
    )

    assert quality == {
        "channel_ready": True,
        "pcap_valid": True,
        "packet_count": 2,
        "business_candidate_count": 1,
        "target_attributed_count": 1,  # ★proto 键对齐后 target 正确计入（此前恒 0 → 误判 partial）
        # 本用例的 mitm 端点（198.51.100.10）正是 floor 侧已归因到目标的那个对端，
        # 故它算作目标自己的双向证据 → complete。
        "bidirectional_target_count": 1,
        "bidirectional_mitm_attributed_count": 1,
        # mitm 侧拿到的是经代理的完整请求-响应，本身即双向证据。
        "bidirectional_business_count": 1,
        "bidirectional_floor_count": 0,
        "bidirectional_mitm_count": 1,
        "infrastructure_excluded_count": 0,
        # P0-a：缺省干净轮（未注入行为修改 shim）→ 判定不受影响，仍 complete。
        "runtime_variant": "original-runtime",
        # P0-c：缺省身份可确认（跑的就是待分析的原版 APK）→ 判定不受影响。
        "capture_apk_identity_which": "original",
        "dynamic_status": "complete",
        "reason": "target-attributed endpoint observed with bidirectional payload on that same endpoint",
        "floor_parse_status": "ok",
        # 路线 A 新增的来源透传键。本用例走的是真采集（_build_capture_quality 直接构造，
        # 不经 _capture_meta），故来源未标注 → "unknown"。此处**只增不改**：其余 16 项断言一字未动。
        "quality_input_source": "unknown",
    }


def test_build_capture_quality_excludes_public_dns_resolvers(monkeypatch) -> None:  # noqa: ANN001
    """★真样本回归（多份真样本）：floor-only 抓 90 秒，目标 UID 只向三个公共
    解析器发过 DNS query —— 仅出站约 6KB、入站 0B，却被计成 3 条业务候选并判 complete。

    公共解析器上的 DNS 是基础设施流量，不构成"与后端通信"的证据。
    """
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: True)
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="udp",
                src_ip="10.0.0.2",
                src_port=40000 + i,
                dst_ip=resolver,
                dst_port=53,
                packets=20,
                payload_bytes=6000,   # 只出不进：DNS query 的载荷
            )
            for i, resolver in enumerate(("223.5.5.5", "114.114.114.114", "119.29.29.29"))
        ]
    )

    quality = capture._build_capture_quality(
        summary,
        [],  # floor-only：无 mitm 端点
        {f"udp/{ip}:53": {"is_target_app": True} for ip in
         ("223.5.5.5", "114.114.114.114", "119.29.29.29")},
        channel_ready=True,
    )

    assert quality["business_candidate_count"] == 0
    assert quality["target_attributed_count"] == 0
    assert quality["infrastructure_excluded_count"] == 3
    assert quality["dynamic_status"] != "complete"


def test_unrelated_mitm_endpoint_does_not_complete_one_way_target(monkeypatch) -> None:  # noqa: ANN001
    """★归因与双向必须落在**同一个端点**上，否则不算闭环。

    场景即缺陷本身：目标 App 对 198.51.100.43 只有单向出站（对端从未应答），
    而代理另外抓到一个与目标无关的 203.0.113.50 的完整往返。
    分别看"有归因端点"和"有双向载荷"两个汇总值，两者都 > 0；但把它们拼起来说
    "目标 App 已与后端通信过"是假的——代理是**整机**级的，那个往返可能是别的 App。

    此前两版实现（`floor_bidir or len(mitm)`、`floor_bidir + len(mitm)`）在本场景下
    都给出 complete；旧测试只断言了分侧计数、**从不断言最终状态**，于是把错误固化成了预期。
    退回 gates 里对 bidirectional_target_count 的消费，本测试即红。
    """
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: True)
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50010,
                dst_ip="198.51.100.43", dst_port=8443,
                packets=6, payload_bytes=900,   # 只出不进 → 非 established
            )
        ]
    )
    quality = capture._build_capture_quality(
        summary,
        [Endpoint(value="203.0.113.50", kind="ip")],   # 与 floor 目标无关的 mitm 端点
        {"tcp/198.51.100.43:8443": {"is_target_app": True}},
        channel_ready=True,
    )
    assert quality["bidirectional_floor_count"] == 0, "floor 侧确实没有双向证据"
    assert quality["bidirectional_mitm_count"] == 1
    assert quality["bidirectional_business_count"] == 1  # 分侧可见性字段保持原样
    # ★真正要断言的：那个 mitm 端点对不上任何已归因端点，故不构成目标的双向证据
    assert quality["bidirectional_mitm_attributed_count"] == 0
    assert quality["bidirectional_target_count"] == 0
    assert quality["dynamic_status"] == "partial", "目标 App 从未收到应答，不该判为已闭环"
    assert "same endpoint" in str(quality["reason"])


def test_mitm_endpoint_matching_target_sni_counts_as_bidirectional(monkeypatch) -> None:  # noqa: ANN001
    """守恒：mitm 端点若**对得上**已归因端点（按 SNI 匹配域名），仍应支撑 complete。

    收紧判据不能把"代理确实抓到了目标 App 的完整往返"这一真实闭环也挡掉——
    那会逼人重抓一次本已成功的采集。
    """
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: True)
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50010,
                dst_ip="198.51.100.43", dst_port=443,
                packets=6, payload_bytes=900,
                sni={"api.target.test"},
            )
        ]
    )
    quality = capture._build_capture_quality(
        summary,
        [_mitm_domain_ep("api.target.test")],  # 与 floor 归因端点同一 SNI，且确实收到过响应
        {"tcp/198.51.100.43:443": {"is_target_app": True}},
        channel_ready=True,
    )
    assert quality["bidirectional_mitm_attributed_count"] == 1
    assert quality["bidirectional_target_count"] == 1
    assert quality["dynamic_status"] == "complete"


def test_request_only_mitm_flow_is_not_bidirectional_evidence(monkeypatch) -> None:  # noqa: ANN001
    """★请求发出去、后端没应 —— 那不是一次往返，不能据以判闭环。

    HTTPFlow 只要有请求就存在，``flow.response`` 可以是 None（后端沉默 / 连接被重置 /
    采集在响应到达前结束）；tshark 的明文与解密两路的过滤器本身就是 ``http.request``，
    结构上拿不到响应。此前只要端点对得上就计双向，等于把"没人应"写成"通信正常"。
    """
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: True)
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50010,
                dst_ip="198.51.100.43", dst_port=443,
                packets=6, payload_bytes=900,   # 单向出站：非 established
                sni={"api.target.test"},
            )
        ]
    )
    attr = {"tcp/198.51.100.43:443": {"is_target_app": True}}

    silent = capture._build_capture_quality(
        summary, [_mitm_domain_ep("api.target.test", response=False)], attr, channel_ready=True,
    )
    assert silent["bidirectional_mitm_attributed_count"] == 0
    assert silent["bidirectional_target_count"] == 0
    assert silent["dynamic_status"] == "partial", "目标从未收到应答，不该判已闭环"

    # 同一场景、这次代理确实拿到了响应 → 仍应支撑 complete（不得反向误杀真闭环）
    answered = capture._build_capture_quality(
        summary, [_mitm_domain_ep("api.target.test")], attr, channel_ready=True,
    )
    assert answered["dynamic_status"] == "complete"


def test_mitm_endpoint_on_same_ip_different_port_is_not_the_same_endpoint(monkeypatch) -> None:  # noqa: ANN001
    """★同一公网 IP 上跑着不同服务是常态（共享 CDN 边缘、大云入口）。

    只比 IP 时，「目标 App 直连 198.51.100.43:9000」与「别的 App 经整机代理访问
    198.51.100.43:443」会被当成同一个端点，凑出一个目标其实从未收到应答的 complete。
    """
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: True)
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50010,
                dst_ip="198.51.100.43", dst_port=9000,
                packets=6, payload_bytes=900,   # 单向：目标直连没人应
            )
        ]
    )
    attr = {"tcp/198.51.100.43:9000": {"is_target_app": True}}

    other_app = capture._build_capture_quality(
        summary, [_mitm_ip_ep("198.51.100.43", 443)], attr, channel_ready=True,
    )
    assert other_app["bidirectional_target_count"] == 0
    assert other_app["dynamic_status"] == "partial", "443 上那次往返不属于目标的 9000 端点"

    same_service = capture._build_capture_quality(
        summary, [_mitm_ip_ep("198.51.100.43", 9000)], attr, channel_ready=True,
    )
    assert same_service["dynamic_status"] == "complete"


def test_legacy_mitm_endpoint_without_peer_ports_does_not_bridge(monkeypatch) -> None:  # noqa: ANN001
    """旧 runtime_report 的 mitm IP 端点没有 ip:port → 不参与桥接（fail-closed）。

    宁可把已闭环说成未闭环（多跑一次采集），不可凭一个只对上 IP 的巧合判 complete。
    """
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: True)
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50010,
                dst_ip="198.51.100.43", dst_port=443,
                packets=6, payload_bytes=900,
            )
        ]
    )
    quality = capture._build_capture_quality(
        summary,
        [_mitm_ip_ep("198.51.100.43", None)],  # 无 mitm_peers
        {"tcp/198.51.100.43:443": {"is_target_app": True}},
        channel_ready=True,
    )
    assert quality["bidirectional_target_count"] == 0
    assert quality["dynamic_status"] == "partial"


def test_build_capture_quality_keeps_unknown_dns_server(monkeypatch) -> None:  # noqa: ANN001
    """★不得反向误杀：团伙自建的 DNS 同样在 53 端口，那是真线索。

    判据按 IP 名单而非端口——未知 IP 的 53 端口对端必须留在业务候选里给人工核。
    """
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: True)
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="udp",
                src_ip="10.0.0.2",
                src_port=40001,
                dst_ip="198.51.100.77",   # 不在公共解析器名单里
                dst_port=53,
                packets=8,
                payload_bytes=900,
            )
        ]
    )

    quality = capture._build_capture_quality(
        summary,
        [],
        {"udp/198.51.100.77:53": {"is_target_app": True}},
        channel_ready=True,
    )

    assert quality["business_candidate_count"] == 1
    assert quality["infrastructure_excluded_count"] == 0


def test_build_capture_quality_excludes_known_intercept_page(monkeypatch) -> None:  # noqa: ANN001
    intercept_ip = "198.51.100.99"
    monkeypatch.setattr(
        pcap_ingest,
        "is_known_intercept_ip",
        lambda value: value == intercept_ip,
    )
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: value == intercept_ip)
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp",
                src_ip="10.0.0.2",
                src_port=50001,
                dst_ip=intercept_ip,
                dst_port=80,
                packets=3,
                payload_bytes=120,
            )
        ]
    )

    quality = capture._build_capture_quality(
        summary,
        [Endpoint(value="http://blocked.example.test", kind="url")],
        {f"{intercept_ip}:80": {"is_target_app": True}},
        channel_ready=True,
    )

    assert quality["business_candidate_count"] == 0
    assert quality["target_attributed_count"] == 0
    assert quality["dynamic_status"] == "failed"


def test_annotate_runtime_endpoints_maps_uid_attribution_to_ip_and_sni(
    monkeypatch,
) -> None:  # noqa: ANN001
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: value == "198.51.100.10")
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp",
                src_ip="10.0.0.2",
                src_port=50002,
                dst_ip="198.51.100.10",
                dst_port=443,
                packets=2,
                payload_bytes=80,
                sni={"api.example.test"},
            )
        ]
    )
    endpoints = pcap_ingest.to_runtime_endpoints(summary)

    capture._annotate_runtime_endpoints(
        endpoints,
        summary,
        {"tcp/198.51.100.10:443": {"is_target_app": True, "attribution": "confirmed"}},  # A2：键含 proto 族
    )

    by_value = {endpoint.value: endpoint for endpoint in endpoints}
    # 归因用 proto 键（传入 "tcp/…"）命中 → target_attributed True；但 remote_endpoints 写回 "ip:port"
    # （给下游 assemble 的 tls_sni 边解析，不含 proto 前缀）。
    assert by_value["198.51.100.10"].enrichment["runtime"]["target_attributed"] is True
    assert by_value["198.51.100.10"].enrichment["runtime"]["has_payload"] is True
    assert by_value["api.example.test"].enrichment["runtime"]["target_attributed"] is True
    assert by_value["api.example.test"].enrichment["runtime"]["remote_endpoints"] == [
        "198.51.100.10:443"
    ]


def test_target_attributed_survives_a_sibling_without_attribution(monkeypatch) -> None:  # noqa: ANN001
    """★ 一个承载端点确认属目标、另一个没归因时，``target_attributed`` 仍须为 True。

    ★这里的量词与降档判据**故意不同**，不可"顺手统一"：
        target_attributed： ∃ 已归因 carrier : is_target_app is True
        降档（is_denied）： 全部 carrier 已归因 ∧ 无一属目标
      前者问"有没有端点确认属目标"，后者问"能不能确证都不属目标"。
      同一组输入、两个问题、两个量词。

    实测教训：曾把本字段换成 ``verdict_for_carriers(...) is TARGET``（即降档那个量词），
    结果"一个端点确认属目标 + 另一个端点没归因"时它从 True 变成 False——
    把已确证的归属因为**别的**端点缺信息而抹掉了。当时来源标签的差分测试 32 组全绿，
    因为那验的是另一个输出，根本没覆盖本字段。
    """
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: value.startswith("100.64."))
    # 同一个域名端点由两个远端承载：一个确认属目标，另一个不在归因表里
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50010,
                dst_ip="100.64.7.1", dst_port=443,
                packets=2, payload_bytes=80, sni={"shared.example.test"},
            ),
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50011,
                dst_ip="100.64.7.2", dst_port=443,
                packets=2, payload_bytes=80, sni={"shared.example.test"},
            ),
        ]
    )
    endpoints = pcap_ingest.to_runtime_endpoints(summary)

    capture._annotate_runtime_endpoints(
        endpoints,
        summary,
        # 只有第一个远端有归因记录，第二个缺席
        {"tcp/100.64.7.1:443": {"is_target_app": True, "attribution": "confirmed"}},
    )

    domain = next(e for e in endpoints if e.value == "shared.example.test")
    assert domain.enrichment["runtime"]["target_attributed"] is True, (
        "★已确认属目标的端点，不该因为同名下另一个承载端点没归因而被抹掉"
    )
    # 同一输入下降档判据必须**不**降档（缺信息不得推出否定）——两个量词的分野就在这
    assert {ev.source for ev in domain.evidences} == {pcap_ingest.RUNTIME_PCAP_SOURCE}


def test_annotate_runtime_endpoints_downgrades_source_when_not_target(monkeypatch) -> None:  # noqa: ANN001
    """★ 归因判「不属于目标应用」时，端点证据的来源必须一并降档。

    capture 主路径的端点在归因**产出之前**就已建好并钉了 runtime-pcap，本函数是归因结果
    唯一能回写到它们身上的时机。此前只更新 enrichment，于是 target_attributed=false 的端点，
    其证据仍在 OBSERVED_CONTACT_SOURCES 里，下游照样渲染成「已抓到通信」。
    """
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: value == "100.64.9.20")
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50003,
                dst_ip="100.64.9.20", dst_port=443,
                packets=2, payload_bytes=80, sni={"other.example.test"},
            )
        ]
    )
    endpoints = pcap_ingest.to_runtime_endpoints(summary)
    assert {ev.source for ep in endpoints for ev in ep.evidences} == {
        pcap_ingest.RUNTIME_PCAP_SOURCE
    }, "前置：归因前应为 runtime-pcap"

    capture._annotate_runtime_endpoints(
        endpoints,
        summary,
        {"tcp/100.64.9.20:443": {"is_target_app": False, "attribution": "unattributed"}},
    )

    by_value = {endpoint.value: endpoint for endpoint in endpoints}
    for value in ("100.64.9.20", "other.example.test"):  # IP 与它的 SNI 域名都要降
        sources = {ev.source for ev in by_value[value].evidences}
        assert sources == {pcap_ingest.RUNTIME_UNATTRIBUTED_SOURCE}, f"{value} 未降档：{sources}"


def test_annotate_runtime_endpoints_keeps_source_without_attribution(monkeypatch) -> None:  # noqa: ANN001
    """反向：没有归因结论时不得降档——缺信息不写成否定。"""
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: value == "100.64.9.21")
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50004,
                dst_ip="100.64.9.21", dst_port=443, packets=2, payload_bytes=80,
            )
        ]
    )
    for attr in ({}, {"tcp/203.0.113.9:443": {"is_target_app": False}}):
        endpoints = pcap_ingest.to_runtime_endpoints(summary)
        capture._annotate_runtime_endpoints(endpoints, summary, attr)
        sources = {ev.source for ep in endpoints for ev in ep.evidences}
        assert sources == {pcap_ingest.RUNTIME_PCAP_SOURCE}, f"未归因不应降档：{attr} → {sources}"


def test_capture_annotates_endpoints_after_attribution() -> None:
    """★ 接线锁：抓包主路径必须是「先建端点 → 出归因 → 再回写」这个顺序。

    上面两条只调 _annotate_runtime_endpoints 本身，锁不住它在主路径里被摆在哪一步。
    若有人把回写挪到归因之前（或删掉调用），降档就永远不会发生，而那两条照样全绿。
    真机路径无法在单测里跑通，故按本仓既有做法对源码断言阶段顺序。
    """
    assert "_capture(" in inspect.getsource(capture.run), "主路径改道了，本用例锁错了函数"
    src = inspect.getsource(capture._capture)
    build = src.index("to_runtime_endpoints(")
    attribute = src.index("attribute_remote_endpoints(")
    annotate = src.index("_annotate_runtime_endpoints(")
    assert build < attribute < annotate, (
        f"阶段顺序被打乱：建端点@{build} / 归因@{attribute} / 回写@{annotate}"
    )


def test_annotate_remote_endpoints_parseable_by_assemble(monkeypatch) -> None:  # noqa: ANN001
    """★Fable 复审 HIGH：_annotate 写回的 remote_endpoints 必须是 assemble 能解析的 "ip:port"（不带 proto
    前缀）——否则 assemble 的 tls_sni（域名→落地 IP，最强运行时真值边）会因解析失败而静默丢失。"""
    from fxapk.attribution.assemble import _ip_from_hostport

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: value == "203.0.113.7")
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50002, dst_ip="203.0.113.7", dst_port=443,
                packets=2, payload_bytes=80, sni={"api.example.test"},
            )
        ]
    )
    endpoints = pcap_ingest.to_runtime_endpoints(summary)
    capture._annotate_runtime_endpoints(
        endpoints, summary, {"tcp/203.0.113.7:443": {"is_target_app": True, "attribution": "confirmed"}}
    )
    dom = {e.value: e for e in endpoints}.get("api.example.test")
    assert dom is not None
    keys = dom.enrichment["runtime"]["remote_endpoints"]
    assert keys == ["203.0.113.7:443"] and "/" not in keys[0]  # 无 proto 前缀
    assert _ip_from_hostport(keys[0]) == "203.0.113.7"  # assemble 能解出落地 IP → tls_sni 边不丢


def test_annotate_remote_endpoints_uses_the_shared_ipv6_format(monkeypatch) -> None:  # noqa: ANN001
    """★两条生产路径必须用同一个格式化函数：capture 侧与 pcap 侧写的是**同一个字段**。

    上面那条 IPv4 断言逮不住格式分叉——``f"{ip}:{port}"`` 与 ``infra.format_hostport`` 对 IPv4
    结果完全相同。真正会分叉的是 IPv6：pcap 侧改成括号形态后，capture 侧若还在裸拼，同一个
    ``remote_endpoints`` 字段就有了两套格式，assemble 把 ``[2606:...]`` 当地址解析不出来 →
    IPv6 的 tls_sni 真值边静默丢光（codex 二轮 P1，且当时全量测试仍绿）。
    """
    from fxapk.attribution.assemble import _ip_from_hostport

    v6 = "2001:db8:9::2"
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda value: value == v6)
    summary = pcap_ingest.PcapSummary(
        flows=[
            pcap_ingest.Flow(
                proto="tcp", src_ip="10.0.0.2", src_port=50002, dst_ip=v6, dst_port=8443,
                packets=2, payload_bytes=80, sni={"api.example.test"},
            )
        ]
    )
    endpoints = pcap_ingest.to_runtime_endpoints(summary)
    capture._annotate_runtime_endpoints(
        endpoints, summary, {f"tcp/{v6}:8443": {"is_target_app": True, "attribution": "confirmed"}}
    )
    dom = {e.value: e for e in endpoints}.get("api.example.test")
    assert dom is not None
    keys = dom.enrichment["runtime"]["remote_endpoints"]
    assert keys == [f"[{v6}]:8443"], f"capture 侧没用共享的括号格式：{keys}"
    assert _ip_from_hostport(keys[0]) == v6, "assemble 解不出 IPv6 落地 IP → tls_sni 边会丢"


@pytest.mark.parametrize("blocked", ["existing_proxy", "existing_reverse"])
def test_capture_excludes_flows_when_new_proxy_channel_is_unconfirmed(monkeypatch, tmp_path, blocked):
    _set_capabilities(monkeypatch)
    calls = _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    if blocked == "existing_proxy":
        monkeypatch.setattr(
            capture, "_proxy_settings_residue", lambda serial=None: (True, {"http_proxy": "127.0.0.1:8080"}),
        )
    else:
        monkeypatch.setattr(capture, "_adb_reverse", lambda serial=None: False)
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_start_mitmdump", lambda *a: pytest.fail("unowned listener"))
    monkeypatch.setattr(capture, "_parse_flows", lambda *a: pytest.fail("unowned endpoints"))
    monkeypatch.setattr(capture, "_parse_messages", lambda *a: pytest.fail("unowned messages"))
    flows = tmp_path / "flows.mitm"
    flows.write_bytes(b"prior-flow")

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    assert result["status"] == STATUS_DEGRADED
    assert flows.read_bytes() == b"prior-flow"
    assert str(flows) not in result["artifacts"]
    assert "proxy" not in calls["adb"]
    report = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert report["endpoint_total"] == 0
    assert report["capture_signals"]["mitm_channel_ok"] is False
    assert report["capture_signals"]["mitm_bytes"] == 0


def test_capture_proxy_up_but_reverse_fail_is_degraded(monkeypatch, tmp_path):
    """★ 复审 P0：代理设了但 adb reverse 失败（设备代理指向死 loopback、MITM 通道不通）
    + 无 floor + 0 端点 → degraded，不假成功。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_adb_set_proxy", lambda serial=None, **_kw: True)  # 代理成
    monkeypatch.setattr(capture, "_adb_reverse", lambda serial=None: False)  # reverse 失败
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: None)  # 无 floor

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert result["status"] == STATUS_DEGRADED
    data = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert data["capture_signals"]["mitm_channel_ok"] is False


@pytest.mark.parametrize("initial_readback", ["legacy_only", "read_failed"])
def test_capture_restores_proxy_after_acknowledged_write(monkeypatch, tmp_path, initial_readback):
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    state = {}
    target = f"{capture._PROXY_HOST}:{capture._PROXY_PORT}"
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (True, state.copy()))
    monkeypatch.setattr(capture, "_restore_proxy", _REAL_RESTORE_PROXY)

    def set_proxy(serial=None, *, receipt):
        receipt.acknowledged = True
        state["http_proxy"] = target
        return initial_readback == "legacy_only"

    def add_companion_settings(*args, **kwargs):
        if state.get("http_proxy") == target:
            state["global_http_proxy_host"] = capture._PROXY_HOST
            state["global_http_proxy_port"] = str(capture._PROXY_PORT)

    monkeypatch.setattr(capture, "_adb_set_proxy", set_proxy)
    monkeypatch.setattr(capture, "_wait", add_companion_settings)
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: state.pop(extra[-1], None) is not None)

    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    report = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert state == {}
    assert report["capture_signals"]["device_cleanup"]["proxy"] == "restored"



def test_app_uid_parses_dumpsys(monkeypatch):
    """★ P1(#10)：_app_uid 从 dumpsys package 解析 userId=；取不到→空串。"""
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: "  x\n    userId=10234\n  y")
    assert capture._app_uid("com.x") == "10234"
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: None)
    assert capture._app_uid("com.x") == ""


def test_capture_uid_socket_snapshot_writes_artifact(monkeypatch, tmp_path):
    """★ P1(#10)：抓到 ss / /proc/net → 写 uid_sockets.txt（含 uid + 远端）；全空 → None。"""

    def fake_capture(extra, serial=None):
        if "dumpsys" in extra:
            return "userId=10234"
        if extra[:2] == ["shell", "ss"]:
            return 'tcp ESTAB 0 0 10.0.0.2:5000 198.51.100.46:7689 users:(("app",pid=1))'
        if "cat" in extra:
            return "  sl local rem ... uid ...\n 0: ... 10234 ..."
        return None

    monkeypatch.setattr(capture, "_adb_capture", fake_capture)
    dest = capture._capture_uid_socket_snapshot("com.x", tmp_path)
    assert dest is not None and dest.name == "uid_sockets.txt"
    txt = dest.read_text(encoding="utf-8")
    assert "uid=10234" in txt and "198.51.100.46:7689" in txt and "/proc/net/tcp" in txt

    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: None)
    assert capture._capture_uid_socket_snapshot("com.x", tmp_path) is None


def test_socket_sampler_accumulates_short_lived_target_connections(monkeypatch, tmp_path):
    """周期采样应保留首帧短连接，并过滤同机其它 UID 的 socket。"""
    sample = {"round": 0}

    def proc_line(remote_hex: str, remote_port: str, uid: int, inode: int) -> str:
        return (
            f" 0: 0F02000A:A852 {remote_hex}:{remote_port} 01 "
            f"00000000:00000000 00:00000000 00000000 {uid} 0 {inode}\n"
        )

    def fake_capture(extra, serial=None):
        procfs = extra[-1]
        if procfs == "/proc/net/tcp":
            if sample["round"] == 0:
                return proc_line("04030201", "01BB", 10234, 1) + proc_line(
                    "08080808", "0035", 1000, 2
                )
            return proc_line("09090909", "20FB", 10234, 3)
        if procfs == "/proc/net/tcp6":
            return ""
        return None

    monkeypatch.setattr(capture, "_app_uid", lambda package, serial=None: "10234")
    monkeypatch.setattr(capture, "_adb_capture", fake_capture)
    sampler = capture._SocketSampler("com.x", tmp_path, interval=0.25, max_observations=10)

    sampler._sample_once()
    sample["round"] = 1
    sampler._sample_once()
    timeline = sampler.stop()

    assert timeline is not None and timeline.name == "socket_timeline.jsonl"
    rows = [json.loads(line) for line in timeline.read_text(encoding="utf-8").splitlines()]
    assert rows[0] == {"type": "meta", "package": "com.x", "target_uid": 10234}
    assert {row["remote"] for row in rows[1:]} == {"1.2.3.4:443", "9.9.9.9:8443"}
    assert all(row["uid"] == 10234 for row in rows[1:])


def _socket_line(state_hex: str) -> str:
    return f" 0: 0F02000A:A852 04030201:01BB {state_hex} 00000000:00000000 00:00000000 00000000 10234 0 1\n"


def test_socket_sampler_forms_interval_and_keeps_latest_state(monkeypatch, tmp_path):
    """连续存续的长连接跨轮采样形成 first_ts<last_ts 的观测区间，并保留最新 state（syn_sent→established
    记 established），而非只留首次观测的点/首态（P1-2：就地扩 last_ts + 更新最新 state）。"""
    from fxapk.dynamic import socket_attr

    st = {"hex": "02"}  # 首轮 syn_sent（02），后续 established（01）

    def fake_capture(extra, serial=None):
        procfs = extra[-1]
        if procfs == "/proc/net/tcp":
            return _socket_line(st["hex"])
        return "" if procfs == "/proc/net/tcp6" else None

    clock = {"t": 100.0}
    monkeypatch.setattr(capture, "_app_uid", lambda package, serial=None: "10234")
    monkeypatch.setattr(capture, "_adb_capture", fake_capture)
    monkeypatch.setattr(capture.time, "time", lambda: clock["t"])
    sampler = capture._SocketSampler("com.x", tmp_path, interval=0.25, max_observations=10)

    sampler._sample_once()                    # 轮1 @100.0 syn_sent
    clock["t"] = 100.25
    st["hex"] = "01"
    sampler._sample_once()                    # 轮2 @100.25 established（相邻轮 → 扩段）
    clock["t"] = 100.5
    sampler._sample_once()                    # 轮3 @100.5 established
    timeline = sampler.stop()

    assert timeline is not None
    s = socket_attr.parse_socket_timeline(timeline.read_text(encoding="utf-8"))
    assert len(s.entries) == 1
    entry = s.entries[0]
    assert entry.first_ts == 100.0 and entry.last_ts == 100.5  # 连续区间（非点）
    assert entry.state == "established"  # 保留最新 state，非首轮 syn_sent


def test_socket_sampler_segments_on_gap_no_false_interval(monkeypatch, tmp_path):
    """同一五元组缺席超过一个采样周期后再现（临时端口被新连接复用）→ 就地起新段、不跨空窗延展，
    避免把空窗伪造成 socket 存续期让空窗内 pcap 流误过时间窗匹配（P1-2 B 面）。"""
    from fxapk.dynamic import socket_attr

    present = {"on": True}

    def fake_capture(extra, serial=None):
        procfs = extra[-1]
        if procfs == "/proc/net/tcp":
            return _socket_line("01") if present["on"] else ""
        return "" if procfs == "/proc/net/tcp6" else None

    clock = {"t": 100.0}
    monkeypatch.setattr(capture, "_app_uid", lambda package, serial=None: "10234")
    monkeypatch.setattr(capture, "_adb_capture", fake_capture)
    monkeypatch.setattr(capture.time, "time", lambda: clock["t"])
    sampler = capture._SocketSampler("com.x", tmp_path, interval=0.25, max_observations=10)

    sampler._sample_once()                       # 轮1 @100.0 出现（旧连接）
    present["on"] = False
    clock["t"] = 100.5
    sampler._sample_once()                        # 轮2 缺席（整轮不见）
    present["on"] = True
    clock["t"] = 200.0
    sampler._sample_once()                        # 轮3 @200.0 同五元组复用（缺席过轮2）→ 起新段、重置到 200
    timeline = sampler.stop()

    assert timeline is not None
    s = socket_attr.parse_socket_timeline(timeline.read_text(encoding="utf-8"))
    assert len(s.entries) == 1
    entry = s.entries[0]
    # 关键：区间是最近连续段 [200,200]，绝不是跨空窗的假 [100,200]
    assert entry.first_ts == 200.0 and entry.last_ts == 200.0
    # 空窗中点 150 的 pcap 流对该 socket 应判「已知时间冲突」，不得因假区间误确证
    conn = socket_attr.PcapConn(0xA852, first_ts=150.0, last_ts=150.5)
    assert socket_attr._ts_known_conflict(entry, conn, socket_attr._TIME_TOLERANCE) is True


def test_socket_sampler_slow_cycle_does_not_missegment_persistent_socket(monkeypatch, tmp_path):
    """单轮采样耗时远大于 interval（慢 adb / 调度抖动）但 socket 每轮都在 → 仍是一条连续区间，不因墙钟差被误切段
    （P1-2 加固：按采样轮次相邻判连续，而非墙钟差；Codex 复核指出的边界）。"""
    from fxapk.dynamic import socket_attr

    def fake_capture(extra, serial=None):
        procfs = extra[-1]
        if procfs == "/proc/net/tcp":
            return _socket_line("01")
        return "" if procfs == "/proc/net/tcp6" else None

    clock = {"t": 100.0}
    monkeypatch.setattr(capture, "_app_uid", lambda package, serial=None: "10234")
    monkeypatch.setattr(capture, "_adb_capture", fake_capture)
    monkeypatch.setattr(capture.time, "time", lambda: clock["t"])
    sampler = capture._SocketSampler("com.x", tmp_path, interval=0.25, max_observations=10)

    sampler._sample_once()   # 轮1 @100.0
    clock["t"] = 130.0       # 单轮耗时 30s >> interval*2，但 socket 仍在
    sampler._sample_once()   # 轮2 @130.0（相邻轮 + 仍在 → 扩段，不因墙钟差重置）
    clock["t"] = 160.0
    sampler._sample_once()   # 轮3 @160.0
    timeline = sampler.stop()

    assert timeline is not None
    s = socket_attr.parse_socket_timeline(timeline.read_text(encoding="utf-8"))
    assert len(s.entries) == 1
    entry = s.entries[0]
    assert entry.first_ts == 100.0 and entry.last_ts == 160.0  # 一条连续区间，未被墙钟差误切段


def test_capture_run_includes_uid_snapshot_artifact(monkeypatch, tmp_path):
    """★ P1(#10)：capture.run 把抓包窗口末的 UID socket 快照并进 artifacts。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    snap = tmp_path / "uid_sockets.txt"
    monkeypatch.setattr(
        capture, "_capture_uid_socket_snapshot",
        lambda package, out_path, serial=None: (snap.write_text("x", encoding="utf-8"), snap)[1],
    )
    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert str(snap) in result["artifacts"]


def test_capture_merges_timeline_and_snapshot_for_pcap_attribution(monkeypatch, tmp_path):
    """★codex 复审 P0：归因合并【时间线】（补目标短连）+【窗口末快照】（含全 UID 竞争视图）——
    时间线的短连（1.2.3.4）与快照的目标连接（9.9.9.9）都应归因到目标，不再互相替换掉。"""
    _set_capabilities(monkeypatch)
    calls = _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)

    floor = tmp_path / "floor.pcap"
    floor.write_bytes(b"pcap")
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: floor)
    monkeypatch.setattr(capture.pcap_ingest, "parse_pcap", lambda path: object())
    monkeypatch.setattr(capture.pcap_ingest, "to_runtime_endpoints", lambda summary: [])
    monkeypatch.setattr(
        capture.pcap_ingest,
        "remote_endpoints",
        lambda summary: [
            SimpleNamespace(ip="1.2.3.4", port=443, proto="tcp", connections=[]),
            SimpleNamespace(ip="9.9.9.9", port=443, proto="tcp", connections=[]),
        ],
    )

    snapshot = tmp_path / "uid_sockets.txt"
    snapshot.write_text(
        "# package=com.test.app uid=10234\n## /proc/net/tcp\n"
        " 0: 0F02000A:A852 09090909:01BB 01 0:0 0:0 0 10234 0 1\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: snapshot)

    timeline = tmp_path / "socket_timeline.jsonl"
    timeline.write_text(
        '{"type":"meta","package":"com.test.app","target_uid":10234}\n'
        '{"ts":1,"proto":"tcp","uid":10234,"local":"10.0.2.15:43090",'
        '"remote":"1.2.3.4:443","state":"established"}\n',
        encoding="utf-8",
    )
    sampler_events: list[str] = []

    class FakeSampler:
        def __init__(self, *args, **kwargs):
            sampler_events.append("init")

        def start(self):
            sampler_events.append("start")

        def stop(self):
            sampler_events.append("stop")
            return timeline

    monkeypatch.setattr(capture, "_SocketSampler", FakeSampler)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    report = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    attribution = report["capture_signals"]["pcap_app_attribution"]

    assert sampler_events == ["init", "start", "stop"]
    assert calls["waited"] is True
    assert str(timeline) in result["artifacts"]
    # A2：键含 proto 族；pcap 无本地端口明细（connections=[]）→ 远端单 UID 归 probable、is_target_app 仍 True
    assert attribution["tcp/1.2.3.4:443"]["is_target_app"] is True  # 时间线补的目标短连
    assert attribution["tcp/9.9.9.9:443"]["is_target_app"] is True  # 末快照的目标连接（merge：不再被时间线替换掉）


def test_capture_tls_keylog_decrypts_and_merges_endpoints(monkeypatch, tmp_path):
    """★P2：floor.pcap 旁存在 tls.keys（NSS Key Log）+ tshark 可用 → 解密还原的 HTTP/2 后端并入端点，
    标 is_cleartext=False、source=runtime-tls-decrypted。"""
    from fxapk.dynamic import tshark_backend as tsb

    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: None)

    floor = tmp_path / "floor.pcap"
    floor.write_bytes(b"pcap")
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: floor)
    monkeypatch.setattr(capture.pcap_ingest, "parse_pcap", lambda path: object())
    monkeypatch.setattr(capture.pcap_ingest, "to_runtime_endpoints", lambda summary: [])
    monkeypatch.setattr(capture.pcap_ingest, "remote_endpoints", lambda summary: [])

    # 授权插桩落下的 keylog（约定路径 out/tls.keys）
    (tmp_path / "tls.keys").write_text("CLIENT_RANDOM aa bb\n", encoding="utf-8")
    # tshark 可用；明文路径无产出、解密路径还原一个 h2 后端
    monkeypatch.setattr(tsb, "has_tshark", lambda: True)
    monkeypatch.setattr(tsb, "extract_http", lambda pcap: [])
    monkeypatch.setattr(
        tsb, "extract_decrypted_http",
        lambda pcap, keylog: [tsb.HttpRequest(
            host="api.evil.com", method="POST", uri="/zj/api/user_login", dst_ip="1.2.3.4", dst_port="443")],
    )

    class EmptySampler:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

        def stop(self):
            return None

    monkeypatch.setattr(capture, "_SocketSampler", EmptySampler)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    report = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    eps = {ep["value"]: ep for ep in report["endpoints"]}
    assert "api.evil.com" in eps  # 解密还原的后端并入
    assert eps["api.evil.com"]["is_cleartext"] is False  # ★标记为解密（非明文）
    assert str(tmp_path / "tls.keys") in result["artifacts"]  # keylog 作产物留档
    assert report["capture_signals"]["quality"]["business_candidate_count"] == 1
    assert report["capture_signals"]["quality"]["dynamic_status"] == "partial"


def test_capture_tls_keylog_extracts_credentials_desensitized(monkeypatch, tmp_path):
    """★P2 续：解密 HTTP 的 Authorization/Cookie → credential_events，经 cryptohook 脱敏（明文 token 不落报告）。"""
    from fxapk.dynamic import tshark_backend as tsb

    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: None)
    floor = tmp_path / "floor.pcap"
    floor.write_bytes(b"pcap")
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: floor)
    monkeypatch.setattr(capture.pcap_ingest, "parse_pcap", lambda path: object())
    monkeypatch.setattr(capture.pcap_ingest, "to_runtime_endpoints", lambda summary: [])
    monkeypatch.setattr(capture.pcap_ingest, "remote_endpoints", lambda summary: [])
    (tmp_path / "tls.keys").write_text("CLIENT_RANDOM aa bb\n", encoding="utf-8")
    monkeypatch.setattr(tsb, "has_tshark", lambda: True)
    monkeypatch.setattr(tsb, "extract_decrypted_http", lambda pcap, keylog: [])
    monkeypatch.setattr(
        tsb, "extract_decrypted_credentials",
        lambda pcap, keylog: [{
            "source": "tls-decrypted", "url": "https://api.evil.com/zj/api/user_login",
            "method": "POST", "headers": {"Authorization": "Bearer " + "S" * 100},
        }],
    )

    class EmptySampler:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

        def stop(self):
            return None

    monkeypatch.setattr(capture, "_SocketSampler", EmptySampler)

    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    report = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    tls_creds = [c for c in report["credential_events"] if c.get("source") == "tls-decrypted"]
    assert len(tls_creds) == 1
    assert "S" * 100 not in json.dumps(tls_creds[0], ensure_ascii=False)  # ★明文 token 不落报告（已脱敏）
    assert tls_creds[0]["headers"]["Authorization"] == "Bearer [REDACTED]"


def test_capture_socket_attribution_falls_back_to_final_snapshot(monkeypatch, tmp_path):
    """时间线没有有效产物时，旧 uid_sockets.txt 归因路径保持可用。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)

    floor = tmp_path / "floor.pcap"
    floor.write_bytes(b"pcap")
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: floor)
    monkeypatch.setattr(capture.pcap_ingest, "parse_pcap", lambda path: object())
    monkeypatch.setattr(capture.pcap_ingest, "to_runtime_endpoints", lambda summary: [])
    monkeypatch.setattr(
        capture.pcap_ingest,
        "remote_endpoints",
        lambda summary: [SimpleNamespace(ip="9.9.9.9", port=443, proto="tcp", connections=[])],
    )
    snapshot = tmp_path / "uid_sockets.txt"
    snapshot.write_text(
        "# package=com.test.app uid=10234\n## /proc/net/tcp\n"
        " 0: 0F02000A:A852 09090909:01BB 01 0:0 0:0 0 10234 0 1\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: snapshot)

    class EmptySampler:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            pass

        def stop(self):
            return None

    monkeypatch.setattr(capture, "_SocketSampler", EmptySampler)

    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    report = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))

    assert report["capture_signals"]["pcap_app_attribution"]["tcp/9.9.9.9:443"][  # A2：键含 proto 族
        "is_target_app"
    ] is True


def test_capture_pcap_attribution_confirmed_via_local_port(monkeypatch, tmp_path):
    """★A2-2 端到端：pcap 连接的本地临时端口 + 设备 socket 本地端口精确匹配 → pcap_app_attribution 标 confirmed
    （键含 proto 族、matched_by 含 local_port）——五元组归因接线到 capture 生效。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)

    floor = tmp_path / "floor.pcap"
    floor.write_bytes(b"pcap")
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: floor)
    monkeypatch.setattr(capture.pcap_ingest, "parse_pcap", lambda path: object())
    monkeypatch.setattr(capture.pcap_ingest, "to_runtime_endpoints", lambda summary: [])
    monkeypatch.setattr(
        capture.pcap_ingest,
        "remote_endpoints",
        lambda summary: [
            SimpleNamespace(
                ip="1.2.3.4", port=443, proto="tcp",
                connections=[SimpleNamespace(local_port=43090, first_ts=1.0, last_ts=2.0)],
            )
        ],
    )
    snapshot = tmp_path / "uid_sockets.txt"  # 设备 socket：目标 uid 10234 本地端口 43090(0xA852) → 1.2.3.4:443
    snapshot.write_text(
        "# package=com.test.app uid=10234\n## /proc/net/tcp\n"
        " 0: 0F02000A:A852 04030201:01BB 01 0:0 0:0 0 10234 0 1\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: snapshot)

    class EmptySampler:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

        def stop(self):
            return None

    monkeypatch.setattr(capture, "_SocketSampler", EmptySampler)

    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    report = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    attr = report["capture_signals"]["pcap_app_attribution"]["tcp/1.2.3.4:443"]
    assert attr["attribution"] == "confirmed"  # 本地端口精确命中单一 UID
    assert attr["uid"] == 10234 and attr["is_target_app"] is True
    assert "local_port" in attr["matched_by"]


def test_run_mode_maps_to_mitm_floor_flags(monkeypatch, tmp_path):
    """★ P1(#8)：run(mode=...) 映射到 _capture 的 mitm/floor 门控。"""
    _set_capabilities(monkeypatch)
    seen: dict = {}
    monkeypatch.setattr(
        capture, "_capture",
        lambda *a, **k: (seen.update(k), capture.empty_result(capture.STATUS_DONE))[1],
    )
    capture.run("com.x", out_dir=str(tmp_path), mode="floor-only")
    assert seen["mitm"] is False and seen["floor"] is True
    capture.run("com.x", out_dir=str(tmp_path), mode="mitm-only")
    assert seen["mitm"] is True and seen["floor"] is False
    capture.run("com.x", out_dir=str(tmp_path), mode="both")
    assert seen["mitm"] is True and seen["floor"] is True


def test_detect_missing_floor_only_does_not_require_mitmproxy(monkeypatch):
    """★ 复审 P1-1：require_mitm=False（floor-only）时不把 mitmproxy 计入缺失——floor-only 只带外
    抓、不需要 mitmproxy，缺它不该拦下抓包。"""
    monkeypatch.setattr(capture.device, "has_device", lambda: True)
    monkeypatch.setattr(capture.device, "has_frida", lambda: True)
    monkeypatch.setattr(capture.device, "has_mitmproxy", lambda: False)  # 无 mitmproxy
    monkeypatch.setattr(capture.device, "frida_server_running", lambda serial=None: True)
    assert "mitmproxy" in capture._detect_missing(require_mitm=True)
    assert "mitmproxy" not in capture._detect_missing(require_mitm=False)


def test_detect_missing_floor_only_does_not_require_frida(monkeypatch):
    """★复审 P0：require_frida=False（floor-only）时 frida / 设备 frida-server 缺失不计入缺失——
    floor-only 纯带外 tcpdump、不注入 frida，只要 adb+设备就够，不该因缺 frida 被整体跳过。"""
    monkeypatch.setattr(capture.device, "has_device", lambda: True)
    monkeypatch.setattr(capture.device, "has_frida", lambda: False)  # 无 host frida
    monkeypatch.setattr(capture.device, "has_mitmproxy", lambda: True)
    monkeypatch.setattr(capture.device, "frida_server_running", lambda serial=None: False)  # 设备 frida-server 未跑
    # both（require_frida=True）：仍要求 frida
    both = capture._detect_missing(require_mitm=False, require_frida=True)
    assert "frida" in both and "设备上运行中的 frida-server" in both
    # floor-only（require_frida=False）：frida 相关不计入 → 设备在即为空
    assert capture._detect_missing(require_mitm=False, require_frida=False) == []


def test_capture_floor_only_runs_without_frida(monkeypatch, tmp_path):
    """★复审 P0 端到端：floor-only 缺 frida 也不被判缺前置——status=done（有 floor pcap），且全程不注入 frida。"""
    _set_capabilities(monkeypatch, has_frida=False, frida_server_running=False, has_mitmproxy=False)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: None)
    frida_called = {"session": False, "unpin": False}
    monkeypatch.setattr(
        capture, "_start_frida_session",
        lambda *a, **k: (frida_called.__setitem__("session", True), (None, None))[1],
    )
    monkeypatch.setattr(
        capture, "_start_frida_unpinning",
        lambda *a, **k: (frida_called.__setitem__("unpin", True), None)[1],
    )
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())
    floorp = tmp_path / "floor.pcap"
    floorp.write_bytes(b"\xa1\xb2\xc3\xd4" + b"\x00" * 40)
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda h, op: floorp)

    class EmptySampler:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass

        def stop(self):
            return None

    monkeypatch.setattr(capture, "_SocketSampler", EmptySampler)

    result = capture.run("com.test.app", out_dir=str(tmp_path), mode="floor-only", duration=1)
    assert result["status"] == capture.STATUS_DONE  # ★不再因缺 frida 被 SKIPPED
    assert frida_called["session"] is False and frida_called["unpin"] is False  # floor-only 全程不注入 frida
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    coverage = payload["capture_signals"]["probe_coverage"]
    assert coverage["frida_requested"] is False
    assert coverage["families"]["crypto"]["registration_status"] == "not_requested"


def test_run_rejects_invalid_mode(monkeypatch, tmp_path):
    """★ 复审 P2：run(mode=非法) → error（不静默落 both）。"""
    result = capture.run("com.x", out_dir=str(tmp_path), mode="bogus")
    assert result["status"] == capture.STATUS_ERROR
    assert "mode" in result["reason"]


def test_capture_floor_only_writes_capability_plan_to_runtime_report(monkeypatch, tmp_path):
    """★A1-3 端到端：只 adb+device+tcpdump+root（无 frida/mitm）→ floor-only 仍产 pcap + 报告，
    且 runtime_report.json 落有机器可读的 capture_capabilities（mode=floor-only、ready、无明文层）。"""
    _set_capabilities(monkeypatch, has_frida=False, frida_server_running=False, has_mitmproxy=False)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())
    floorp = tmp_path / "floor.pcap"
    floorp.write_bytes(b"\xa1\xb2\xc3\xd4" + b"\x00" * 40)
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda h, op: floorp)

    result = capture.run("com.test.app", out_dir=str(tmp_path), mode="floor-only", duration=1)
    assert result["status"] == capture.STATUS_DONE  # floor pcap 拉回 → 有证据路径

    data = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    caps = data["capture_capabilities"]
    assert caps["mode"] == "floor-only" and caps["ready"] is True
    assert caps["missing"] == [] and caps["degraded_to"] is None
    assert caps["plaintext_best"] is None  # 无 frida/mitm → 无明文层，只有 floor 接入节点
    assert "device_tcpdump" in caps["required"]


def test_capture_both_missing_mitm_records_degraded_plan(monkeypatch, tmp_path):
    """both 缺 mitmproxy（无 CA）→ 能力计划如实记 degraded_to=floor-only（可见性；不静默改写 skip 语义）。

    ★注：本用例只验能力计划的**记录**；both 缺 mitmproxy 仍走既有 _detect_missing 判缺前置 → skipped，
    能力计划挂在 result 之外不写 runtime_report——故这里直接对 resolve 出的计划断言其记录正确。
    """
    from fxapk.dynamic import capabilities as C
    from fxapk.dynamic import capability_probe as cp

    # both 底座就绪 + 有 mitmproxy 但（capability_probe 保守）无 CA → plan 记等效 floor-only。
    monkeypatch.setattr(
        cp, "probe_available",
        lambda serial=None: {C.CAP_ADB, C.CAP_DEVICE, C.CAP_DEVICE_TCPDUMP, C.CAP_ROOT_CAPTURE, C.CAP_MITMPROXY},
    )
    plan = C.plan_as_dict(C.resolve("both", cp.probe_available()))
    assert plan["mode"] == "both" and plan["ready"] is True
    assert plan["degraded_to"] == "floor-only" and plan["plaintext_best"] is None


def test_capture_floor_only_skips_mitm_and_proxy(monkeypatch, tmp_path):
    """★ P1(#8)：floor-only 模式不起 mitmdump、不设代理；floor 起并拉回 → 仍 done（有证据路径）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_capture_uid_socket_snapshot", lambda *a, **k: None)
    started = {"mitm": False, "proxy": False}
    monkeypatch.setattr(capture, "_start_mitmdump", lambda f: started.__setitem__("mitm", True))
    monkeypatch.setattr(
        capture, "_adb_set_proxy", lambda serial=None, **_kw: (started.__setitem__("proxy", True), True)[1]
    )
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())
    floorp = tmp_path / "floor.pcap"
    floorp.write_bytes(b"\xa1\xb2\xc3\xd4" + b"\x00" * 40)
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda h, op: floorp)

    result = capture.run("com.test.app", out_dir=str(tmp_path), mode="floor-only", duration=1)
    assert started["mitm"] is False  # floor-only 不起 mitmdump
    assert started["proxy"] is False  # 不设代理
    assert result["status"] == capture.STATUS_DONE  # floor 拉回 = 有证据路径


def test_capture_exception_yields_error_and_cleans_up(monkeypatch, tmp_path):
    _set_capabilities(monkeypatch)
    mitm = _FakeProc()
    frida = _FakeProc()
    calls = _stub_orchestration(
        monkeypatch, mitm=mitm, frida=frida, wait_raises=True
    )
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=5)

    assert result["status"] == STATUS_ERROR
    assert result["reason"]
    # finally 仍清理子进程与代理
    assert "mitmdump" in calls["terminated"]
    assert "frida" in calls["terminated"]
    assert "clear_proxy" in calls["adb"]
    assert "remove_reverse" in calls["adb"]


def test_outdir_creation_failure_returns_error(monkeypatch, tmp_path):
    _set_capabilities(monkeypatch)

    def _boom_mkdir(*args: Any, **kwargs: Any) -> None:
        raise OSError("cannot mkdir")

    monkeypatch.setattr(Path, "mkdir", _boom_mkdir)
    result = capture.run("com.test.app", out_dir=str(tmp_path / "nope"))
    assert result["status"] == STATUS_ERROR
    assert result["reason"]


# ---------------------------------------------------------------------------
# _parse_flows：真解析逻辑（monkeypatch mitmproxy reader）
# ---------------------------------------------------------------------------


class _FakeRequest:
    def __init__(self, url: str, host: str, scheme: str) -> None:
        self.pretty_url = url
        self.pretty_host = host
        self.scheme = scheme


class _FakeHTTPFlow:
    def __init__(self, request: _FakeRequest) -> None:
        self.request = request


def test_parse_flows_missing_file_returns_empty(tmp_path):
    assert capture._parse_flows(tmp_path / "nope.mitm") == []


def test_parse_flows_extracts_url_and_host(monkeypatch, tmp_path):
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    flows = [
        _FakeHTTPFlow(
            _FakeRequest("http://gw.fraud-gw.cn/notify", "gw.fraud-gw.cn", "http")
        ),
        _FakeHTTPFlow(
            _FakeRequest("https://api.fraud-gw.cn/v1", "api.fraud-gw.cn", "https")
        ),
        _FakeHTTPFlow(
            _FakeRequest("https://api.fraud-gw.cn/v1", "api.fraud-gw.cn", "https")
        ),  # 重复，去重
    ]

    fake_io = type(
        "io",
        (),
        {"FlowReader": staticmethod(lambda fh: type("R", (), {"stream": lambda self: iter(flows)})())},
    )
    fake_http = type("http", (), {"HTTPFlow": _FakeHTTPFlow})

    import sys

    monkeypatch.setitem(sys.modules, "mitmproxy", type("m", (), {}))
    monkeypatch.setitem(sys.modules, "mitmproxy.io", fake_io)
    monkeypatch.setitem(sys.modules, "mitmproxy.http", fake_http)

    eps = capture._parse_flows(flows_file)
    by_value = {ep.value: ep for ep in eps}

    # url + host 各成端点；http URL 标明文
    assert "http://gw.fraud-gw.cn/notify" in by_value
    assert by_value["http://gw.fraud-gw.cn/notify"].is_cleartext is True
    assert by_value["http://gw.fraud-gw.cn/notify"].kind == "url"
    assert "gw.fraud-gw.cn" in by_value
    assert by_value["gw.fraud-gw.cn"].kind == "domain"
    assert "https://api.fraud-gw.cn/v1" in by_value
    assert by_value["https://api.fraud-gw.cn/v1"].is_cleartext is False
    # 重复 url 去重为 1 个
    assert sum(1 for ep in eps if ep.value == "https://api.fraud-gw.cn/v1") == 1
    # source 一律 runtime
    for ep in eps:
        assert all(ev.source == "runtime" for ev in ep.evidences)


def test_parse_flows_no_mitmproxy_package_returns_empty(monkeypatch, tmp_path):
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    import builtins

    real_import = builtins.__import__

    def _no_mitmproxy(name: str, *args: Any, **kwargs: Any):
        if name.startswith("mitmproxy"):
            raise ImportError("no mitmproxy")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_mitmproxy)
    assert capture._parse_flows(flows_file) == []


# ---------------------------------------------------------------------------
# C5b：_parse_messages 报文体提取（供 merge 信封解密）
# ---------------------------------------------------------------------------


class _FakeMessage:
    """mitmproxy 请求/响应的最小替身：带 .text。"""

    def __init__(self, text: str) -> None:
        self.text = text
        self.content = text.encode("utf-8")


class _FakeFullFlow:
    def __init__(self, request: object, response: object) -> None:
        self.request = request
        self.response = response


def _inject_fake_mitmproxy(monkeypatch, flows: list[object]) -> None:
    fake_io = type(
        "io",
        (),
        {"FlowReader": staticmethod(lambda fh: type("R", (), {"stream": lambda self: iter(flows)})())},
    )
    fake_http = type("http", (), {"HTTPFlow": _FakeFullFlow})
    import sys

    monkeypatch.setitem(sys.modules, "mitmproxy", type("m", (), {}))
    monkeypatch.setitem(sys.modules, "mitmproxy.io", fake_io)
    monkeypatch.setitem(sys.modules, "mitmproxy.http", fake_http)


def test_parse_messages_extracts_envelope_bodies(monkeypatch, tmp_path):
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    class _Req:
        pretty_url = "https://api.fraud-gw.cn/post"
        url = "https://api.fraud-gw.cn/post"

    req = _Req()
    req_msg = _FakeMessage('{"data":"abc","timestamp":123}')
    resp_msg = _FakeMessage('{"data":"def","timestamp":456}')
    # 给 request 对象补 text/content（_body_text 从中取）。
    req.text = req_msg.text  # type: ignore[attr-defined]
    req.content = req_msg.content  # type: ignore[attr-defined]
    flow = _FakeFullFlow(req, resp_msg)

    _inject_fake_mitmproxy(monkeypatch, [flow])
    msgs = capture._parse_messages(flows_file)
    assert len(msgs) == 1
    assert msgs[0]["url"] == "https://api.fraud-gw.cn/post"
    assert '"data"' in msgs[0]["request_body"]
    assert '"data"' in msgs[0]["response_body"]


def test_parse_messages_skips_non_envelope(monkeypatch, tmp_path):
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    class _Req:
        pretty_url = "https://api.fraud-gw.cn/x"
        url = "https://api.fraud-gw.cn/x"
        text = '{"foo":"bar"}'
        content = b'{"foo":"bar"}'

    flow = _FakeFullFlow(_Req(), _FakeMessage('{"foo":"bar"}'))
    _inject_fake_mitmproxy(monkeypatch, [flow])
    assert capture._parse_messages(flows_file) == []


def test_parse_messages_missing_file_returns_empty(tmp_path):
    assert capture._parse_messages(tmp_path / "nope.mitm") == []


def test_runtime_report_includes_messages_field(tmp_path):
    """_write_runtime_report 写出 messages 字段（默认空数组，向后兼容）。"""
    report_path = capture._write_runtime_report(
        "com.test.app", tmp_path, [], complete=True
    )
    payload = json.loads(Path(report_path).read_text(encoding="utf-8"))
    assert "messages" in payload
    assert payload["messages"] == []


def test_runtime_report_persists_messages(tmp_path):
    msgs = [{"url": "u", "request_body": "{}", "response_body": '{"data":"x","timestamp":1}'}]
    report_path = capture._write_runtime_report(
        "com.test.app", tmp_path, [], complete=True, messages=msgs
    )
    payload = json.loads(Path(report_path).read_text(encoding="utf-8"))
    assert payload["messages"] == msgs


# ---------------------------------------------------------------------------
# P0：frida-core 会话（运行时密钥 hook）+ crypto_events 落盘
# ---------------------------------------------------------------------------


def test_runtime_report_crypto_events_default_empty(tmp_path):
    """_write_runtime_report 默认写出空 crypto_events（向后兼容）。"""
    report_path = capture._write_runtime_report("com.test.app", tmp_path, [], complete=True)
    payload = json.loads(Path(report_path).read_text(encoding="utf-8"))
    assert "crypto_events" in payload
    assert payload["crypto_events"] == []


def test_runtime_report_persists_crypto_events(tmp_path):
    events = [{"src": "cipher", "event": "init", "key_hex": "55f0", "iv_hex": None}]
    report_path = capture._write_runtime_report(
        "com.test.app", tmp_path, [], complete=True, crypto_events=events
    )
    payload = json.loads(Path(report_path).read_text(encoding="utf-8"))
    event = payload["crypto_events"][0]
    assert {key: event[key] for key in events[0]} == events[0]
    assert event["capture_context"]["package"] is None
    assert event["capture_context"]["script_sha256"] is None
    assert event["event_locator"]["json_pointer"] == "/crypto_events/0"
    assert event["event_provenance"] == {
        "completeness": "not_attested",
        "target_app_attribution_verified": False,
    }


def test_start_frida_session_falls_back_when_frida_core_missing(monkeypatch):
    """frida-core（import frida）不可用 → 返回 (None, None)，由调用方回退 subprocess。"""
    import sys

    # sys.modules['frida']=None 让 `import frida` 抛 ImportError。
    monkeypatch.setitem(sys.modules, "frida", None)
    session, script = capture._start_frida_session("com.test.app", [])
    assert session is None
    assert script is None


def test_start_frida_session_attaches_and_loads_script(monkeypatch):
    """注入假 frida-core：断言注入脚本同时含 unpinning + 运行时密钥 hook，且注册了 on_message。"""
    import sys
    import types

    captured: dict[str, Any] = {}

    class _FakeScript:
        def __init__(self, source: str) -> None:
            captured["source"] = source
            self.on_calls: list[tuple[str, Any]] = []
            self.loaded = False

        def on(self, name: str, cb: Any) -> None:
            self.on_calls.append((name, cb))
            captured["on"] = (name, cb)

        def load(self) -> None:
            self.loaded = True
            captured["loaded"] = True

    class _FakeSession:
        def create_script(self, source: str) -> _FakeScript:
            return _FakeScript(source)

        def detach(self) -> None:
            captured["detached"] = True

    class _FakeDevice:
        def spawn(self, argv: Any) -> int:
            captured["spawned"] = argv
            return 4321

        def attach(self, pid: int) -> _FakeSession:
            captured["attached_pid"] = pid
            return _FakeSession()

        def resume(self, pid: int) -> None:
            captured["resumed"] = pid

        def kill(self, pid: int) -> None:
            captured["killed"] = pid

    fake_frida = types.SimpleNamespace(get_usb_device=lambda timeout=None: _FakeDevice())
    monkeypatch.setitem(sys.modules, "frida", fake_frida)

    sink: list[dict[str, Any]] = []
    session, script = capture._start_frida_session("com.test.app", sink)

    assert session is not None
    assert script is not None
    # 注入脚本同时含 unpinning（TrustManager）与运行时密钥 hook（Cipher）。
    src = captured["source"]
    assert "Java.perform" in src
    assert "javax.crypto.Cipher" in src
    assert "X509TrustManager" in src  # unpinning 也在
    # 注册了 message 回调、脚本已 load、app 已 resume。
    assert captured["on"][0] == "message"
    assert captured["loaded"] is True
    assert captured["spawned"] == ["com.test.app"]
    assert captured["resumed"] == 4321


def test_frida_event_context_stays_bound_to_each_spawned_attempt(monkeypatch, tmp_path):
    import hashlib
    import sys
    import types

    from fxapk.core.models import Report
    from fxapk.dynamic import cryptohook, merge, probe_coverage

    scripts: list[Any] = []
    pids = iter((111, 222))
    sources = iter(("synthetic-first-source", "synthetic-second-source"))
    monkeypatch.setattr(capture, "_build_injection_source", lambda **_kwargs: next(sources))

    class _FakeScript:
        def __init__(self, source: str) -> None:
            self.source = source
            self.handlers: list[Any] = []
            scripts.append(self)

        def on(self, _name: str, handler: Any) -> None:
            self.handlers.append(handler)

        def emit(self) -> None:
            crypto_message = {
                "type": "send",
                "payload": {
                    "type": cryptohook.CRYPTO_MSG_TYPE,
                    "src": "cipher",
                    "event": "init",
                    "ts": 1700000000125,
                    "capture_context": {"pid": 999, "script_sha256": "f" * 64},
                },
            }
            jsbridge_message = {
                "type": "send",
                "payload": {
                    "type": cryptohook.JSBRIDGE_MSG_TYPE,
                    "event": "register",
                    "iface": "SyntheticBridge",
                    "ts": 1700000000125,
                    "capture_context": {"pid": 999, "script_sha256": "f" * 64},
                },
            }
            for handler in self.handlers:
                handler(crypto_message, None)
                handler(jsbridge_message, None)

        def load(self) -> None:
            self.emit()

    class _FakeSession:
        def __init__(self, pid: int) -> None:
            self.pid = pid

        def create_script(self, source: str) -> _FakeScript:
            return _FakeScript(source)

        def detach(self) -> None:
            pass

    class _FakeDevice:
        def spawn(self, _argv: Any) -> int:
            return next(pids)

        def attach(self, pid: int) -> _FakeSession:
            return _FakeSession(pid)

        def resume(self, _pid: int) -> None:
            pass

        def kill(self, _pid: int) -> None:
            pass

    fake_device = _FakeDevice()
    monkeypatch.setitem(
        sys.modules,
        "frida",
        types.SimpleNamespace(get_usb_device=lambda timeout=None: fake_device),
    )
    state = probe_coverage.new_probe_state(
        package="com.example.synthetic",
        requested_hooks=("crypto", "jsbridge"),
        frida_requested=True,
        pass_tag="synthetic-pass",
        sample_sha256="a" * 64,
    )
    state["round"] = 3
    state["round_source"] = "caller_declared"
    crypto_events: list[dict[str, Any]] = []
    jsbridge_events: list[dict[str, Any]] = []

    first_session, _ = capture._start_frida_session(
        "com.example.synthetic",
        crypto_events,
        jsbridge_events,
        probe_state=state,
        selected_hooks=("crypto", "jsbridge"),
        enable_tls_unpinning=False,
    )
    second_session, _ = capture._start_frida_session(
        "com.example.synthetic",
        crypto_events,
        jsbridge_events,
        probe_state=state,
        selected_hooks=("crypto", "jsbridge"),
        enable_tls_unpinning=False,
    )
    assert first_session is not None and second_session is not None

    scripts[0].emit()
    assert [event["capture_context"]["pid"] for event in crypto_events] == [111, 222, 111]
    assert [event["capture_context"]["pid"] for event in jsbridge_events] == [111, 222, 111]

    first_sha256 = hashlib.sha256(b"synthetic-first-source").hexdigest()
    second_sha256 = hashlib.sha256(b"synthetic-second-source").hexdigest()
    for events in (crypto_events, jsbridge_events):
        assert [
            (
                event["capture_context"]["pid"],
                event["capture_context"]["script_sha256"],
                event["capture_context"]["round"],
                event["capture_context"]["pass_tag"],
                event["capture_context"]["sample_sha256"],
            )
            for event in events
        ] == [
            (111, first_sha256, 3, "synthetic-pass", "a" * 64),
            (222, second_sha256, 3, "synthetic-pass", "a" * 64),
            (111, first_sha256, 3, "synthetic-pass", "a" * 64),
        ]
    final_context = {
        "script_sha256": second_sha256,
        "package": "com.example.synthetic",
        "pid": 222,
        "uid": 4321,
        "round": 3,
        "pass_tag": "synthetic-pass",
        "sample_sha256": "a" * 64,
    }
    report_path = capture._write_runtime_report(
        "com.example.synthetic",
        tmp_path,
        [],
        crypto_events=crypto_events,
        jsbridge_events=[*jsbridge_events, {"event": "register", "iface": "UnboundBridge"}],
        capture_context=final_context,
    )
    report = Report(
        package_name="com.example.synthetic",
        meta={},
        leads=[],
        endpoints=[],
        findings=[],
        analyzer_status=[],
    )
    assert merge.merge_runtime_traces(report, report_path)["jsbridge_leads"] == 2

    bridge_lead = next(lead for lead in report.leads if lead.value == "JSBridge:SyntheticBridge")
    expected_contexts = [
        (111, first_sha256),
        (222, second_sha256),
        (111, first_sha256),
    ]
    assert [
        (
            ref.provenance["capture_context"]["pid"],
            ref.provenance["capture_context"]["script_sha256"],
        )
        for ref in bridge_lead.source_refs
    ] == expected_contexts
    raw = Path(report_path).read_bytes()
    assert all(
        ref.provenance["artifact_sha256"] == hashlib.sha256(raw).hexdigest()
        for ref in bridge_lead.source_refs
    )
    assert [ref.locator["json_pointer"] for ref in bridge_lead.source_refs] == [
        "/jsbridge_events/0",
        "/jsbridge_events/1",
        "/jsbridge_events/2",
    ]

    unbound_lead = next(lead for lead in report.leads if lead.value == "JSBridge:UnboundBridge")
    unbound_ref = unbound_lead.source_refs[0]
    unbound_context = unbound_ref.provenance["capture_context"]
    assert unbound_context.get("pid") is None
    assert unbound_context.get("uid") is None
    assert unbound_context.get("script_sha256") is None
    assert "process_binding_missing" in unbound_ref.provenance["capture_gaps"]


def test_start_frida_session_cleans_up_on_load_failure(monkeypatch):
    """脚本 load 失败 → kill 已 spawn 的进程 + detach，返回 (None,None)（避免回退路径二次 spawn 冲突）。"""
    import sys
    import types

    captured: dict[str, Any] = {}

    class _FakeScript:
        def __init__(self, source: str) -> None:
            pass

        def on(self, name: str, cb: Any) -> None:
            pass

        def load(self) -> None:
            raise RuntimeError("script load boom")

    class _FakeSession:
        def create_script(self, source: str) -> _FakeScript:
            return _FakeScript(source)

        def detach(self) -> None:
            captured["detached"] = True

    class _FakeDevice:
        def spawn(self, argv: Any) -> int:
            return 999

        def attach(self, pid: int) -> _FakeSession:
            return _FakeSession()

        def resume(self, pid: int) -> None:
            captured["resumed"] = pid

        def kill(self, pid: int) -> None:
            captured["killed"] = pid

    fake_frida = types.SimpleNamespace(get_usb_device=lambda timeout=None: _FakeDevice())
    monkeypatch.setitem(sys.modules, "frida", fake_frida)

    session, script = capture._start_frida_session("com.test.app", [])
    assert session is None and script is None
    # 清理：已 spawn 的进程被 kill、会话被 detach；resume 未发生（load 在 resume 前失败）。
    assert captured.get("killed") == 999
    assert captured.get("detached") is True
    assert "resumed" not in captured


def test_start_frida_session_kills_pid_on_attach_failure(monkeypatch):
    """attach 失败（pid 已 spawn、session 仍 None）→ kill(pid) 但不 detach，返回 (None,None)。"""
    import sys
    import types

    captured: dict[str, Any] = {}

    class _FakeDevice:
        def spawn(self, argv: Any) -> int:
            return 777

        def attach(self, pid: int) -> Any:
            raise RuntimeError("attach denied")

        def resume(self, pid: int) -> None:
            captured["resumed"] = pid

        def kill(self, pid: int) -> None:
            captured["killed"] = pid

    fake_frida = types.SimpleNamespace(get_usb_device=lambda timeout=None: _FakeDevice())
    monkeypatch.setitem(sys.modules, "frida", fake_frida)

    session, script = capture._start_frida_session("com.test.app", [])
    assert session is None and script is None
    # 不变量 #3：已 spawn 的 pid 必须被 kill（否则 subprocess 回退 -f 二次 spawn 冲突）。
    assert captured.get("killed") == 777
    assert "detached" not in captured  # session 为 None，无可 detach
    assert "resumed" not in captured


def test_start_frida_session_no_kill_on_spawn_failure(monkeypatch):
    """spawn 失败（pid 未生成）→ 既不 kill 也不 detach，返回 (None,None)（不误杀别的进程）。"""
    import sys
    import types

    captured: dict[str, Any] = {}

    class _FakeDevice:
        def spawn(self, argv: Any) -> int:
            raise RuntimeError("spawn failed: app not installed")

        def kill(self, pid: int) -> None:
            captured["killed"] = pid

    fake_frida = types.SimpleNamespace(get_usb_device=lambda timeout=None: _FakeDevice())
    monkeypatch.setitem(sys.modules, "frida", fake_frida)

    session, script = capture._start_frida_session("com.test.app", [])
    assert session is None and script is None
    assert "killed" not in captured  # pid 未生成，不该误 kill


def test_capped_sentinel_filtered_from_runtime_report(monkeypatch, tmp_path):
    """sink 上限占位 {_capped:True} 不得写进 runtime_report.json（只留真事件）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    def _fake_session(package, sink, jsbridge_sink=None, api_sink=None, antidetect_sink=None, credential_sink=None, sqlcipher_sink=None, clipboard_sink=None, remote_control_sink=None, serial=None, **_frida_kw):
        sink.append({"src": "cipher", "event": "init", "key_hex": "55f0"})
        sink.append({"_capped": True})  # 上限占位
        return object(), object()

    monkeypatch.setattr(capture, "_start_frida_session", _fake_session)

    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert len(payload["crypto_events"]) == 1  # _capped 占位被过滤
    assert all(not e.get("_capped") for e in payload["crypto_events"])
    crypto_coverage = payload["capture_signals"]["probe_coverage"]["families"]["crypto"]
    assert crypto_coverage["dropped_observation"] is True
    assert crypto_coverage["dropped_count_lower_bound"] == 1


def test_capture_done_collects_crypto_events_via_session(monkeypatch, tmp_path):
    """frida-core 会话路径：on_message 收到的活体 crypto 事件落进 runtime_report.json。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    fake_events = [
        {"src": "cipher", "event": "init", "key_hex": "55f0", "iv_hex": None},
        {"src": "cipher", "event": "doFinal", "key_hex": "55f0", "plaintext_b64": "eyJhIjoxfQ=="},
    ]

    def _fake_session(package, sink, jsbridge_sink=None, api_sink=None, antidetect_sink=None, credential_sink=None, sqlcipher_sink=None, clipboard_sink=None, remote_control_sink=None, serial=None, **_frida_kw):
        # 模拟 on_message 回调把 2 条事件写进共享 sink。
        sink.extend(fake_events)
        return object(), object()  # 非 None 会话/脚本（teardown 对 dummy 容错）

    monkeypatch.setattr(capture, "_start_frida_session", _fake_session)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert result["status"] == STATUS_DONE

    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert len(payload["crypto_events"]) == 2
    assert {e["event"] for e in payload["crypto_events"]} == {"init", "doFinal"}


def test_capture_collects_jsbridge_and_sensitive_api_events(monkeypatch, tmp_path):
    """P1：会话路径把 JS-bridge / 敏感 API 事件分别落进 runtime_report.json。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    def _fake_session(package, sink, jsbridge_sink=None, api_sink=None, antidetect_sink=None, credential_sink=None, sqlcipher_sink=None, clipboard_sink=None, remote_control_sink=None, serial=None, **_frida_kw):
        if jsbridge_sink is not None:
            jsbridge_sink.append({"event": "register", "iface": "AndroidNative"})
        if api_sink is not None:
            api_sink.append({"event": "call", "api": "TelephonyManager.getDeviceId"})
        return object(), object()

    monkeypatch.setattr(capture, "_start_frida_session", _fake_session)

    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert payload["jsbridge_events"][0]["event"] == "register"
    assert payload["jsbridge_events"][0]["iface"] == "AndroidNative"
    assert payload["jsbridge_events"][0]["event_locator"]["json_pointer"] == "/jsbridge_events/0"
    assert payload["sensitive_api_events"][0]["event"] == "call"
    assert payload["sensitive_api_events"][0]["api"] == "TelephonyManager.getDeviceId"
    assert payload["capture_signals"]["probe_coverage"]["frida_requested"] is True


def test_runtime_report_p1_events_default_empty(tmp_path):
    """_write_runtime_report 默认写出空 jsbridge_events/sensitive_api_events/antidetect_events。"""
    rp = capture._write_runtime_report("com.test.app", tmp_path, [], complete=True)
    payload = json.loads(Path(rp).read_text(encoding="utf-8"))
    assert payload["jsbridge_events"] == []
    assert payload["sensitive_api_events"] == []
    assert payload["antidetect_events"] == []


def test_capture_collects_antidetect_events(monkeypatch, tmp_path):
    """P3：会话路径把反检测探测事件落进 runtime_report.json。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    # 不触真机收尾 pull（守住本文件"全程不碰真机"契约）。
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)

    def _fake_session(package, sink, jsbridge_sink=None, api_sink=None, antidetect_sink=None, credential_sink=None, sqlcipher_sink=None, clipboard_sink=None, remote_control_sink=None, serial=None, **_frida_kw):
        if antidetect_sink is not None:
            antidetect_sink.append({"kind": "root", "probe": "File.exists: /system/bin/su", "bypassed": True})
        return object(), object()

    monkeypatch.setattr(capture, "_start_frida_session", _fake_session)
    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert payload["antidetect_events"][0]["kind"] == "root"
    assert payload["antidetect_events"][0]["probe"] == "File.exists: /system/bin/su"
    assert payload["antidetect_events"][0]["bypassed"] is True


def test_capture_collects_credential_events_via_session(monkeypatch, tmp_path):
    """P2：会话路径把 OkHttp 凭据事件落进 runtime_report.json。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    # 不触真 adb pull（无 shared_prefs）。
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda pkg, op, sink, serial=None: None)

    def _fake_session(package, sink, jsbridge_sink=None, api_sink=None, antidetect_sink=None, credential_sink=None, sqlcipher_sink=None, clipboard_sink=None, remote_control_sink=None, serial=None, **_frida_kw):
        if credential_sink is not None:
            credential_sink.append(
                {"source": "okhttp", "url": "https://api.fraud-c2.cn/login", "method": "POST",
                 "headers": {}, "body": ""}
            )
        return object(), object()

    monkeypatch.setattr(capture, "_start_frida_session", _fake_session)
    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert len(payload["credential_events"]) == 1
    assert payload["credential_events"][0]["source"] == "okhttp"


def test_capture_pulls_shared_prefs_credentials_at_teardown(monkeypatch, tmp_path):
    """P2：收尾 _pull_shared_prefs_credentials 把落地凭据写进 credential_events。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    def _fake_pull(pkg, out_path, sink, serial=None):
        sink.append({"source": "sharedprefs", "name": "token", "value": "Abc1…f456", "file": "p.xml"})

    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", _fake_pull)
    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert payload["credential_events"][0]["source"] == "sharedprefs"
    assert payload["credential_events"][0]["name"] == "token"
    assert payload["credential_events"][0]["value"] == "Abc1…f456"
    assert payload["credential_events"][0]["file"] == "p.xml"


def test_runtime_report_credential_events_default_empty(tmp_path):
    """_write_runtime_report 默认写出空 credential_events（向后兼容旧消费方）。"""
    rp = capture._write_runtime_report("com.test.app", tmp_path, [], complete=True)
    payload = json.loads(Path(rp).read_text(encoding="utf-8"))
    assert payload["credential_events"] == []


def test_capture_collects_clipboard_events_via_session(monkeypatch, tmp_path):
    """第二波：会话路径把剪贴板抽出的链上地址事件落进 runtime_report.json（★ 全文不落盘）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda pkg, op, sink, serial=None: None)

    def _fake_session(package, sink, jsbridge_sink=None, api_sink=None, antidetect_sink=None, credential_sink=None, sqlcipher_sink=None, clipboard_sink=None, remote_control_sink=None, serial=None, **_frida_kw):
        if clipboard_sink is not None:
            # 模拟 normalize_clipboard_event 已抽地址丢全文：sink 里只有地址、无剪贴板原文。
            clipboard_sink.append(
                {"addresses": [{"value": "TJRyWwFs9wTFGZg3JbrVriFbNfCug5tDeC",
                                "chain": "TRON", "checksum_verified": True}], "ts": 1700000000000}
            )
        return object(), object()

    monkeypatch.setattr(capture, "_start_frida_session", _fake_session)
    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert len(payload["clipboard_events"]) == 1
    assert payload["clipboard_events"][0]["addresses"][0]["chain"] == "TRON"
    # ★ 隐私护栏：clipboard_events 不含 "text" 全文字段。
    assert "text" not in payload["clipboard_events"][0]


def test_runtime_report_clipboard_events_default_empty(tmp_path):
    """_write_runtime_report 默认写出空 clipboard_events（向后兼容旧消费方）。"""
    rp = capture._write_runtime_report("com.test.app", tmp_path, [], complete=True)
    payload = json.loads(Path(rp).read_text(encoding="utf-8"))
    assert payload["clipboard_events"] == []


def test_frida_session_script_includes_clipboard(monkeypatch):
    """会话注入脚本应含剪贴板 hook 段（与 unpinning/crypto/.../sqlcipher 拼接）。"""
    import sys
    import types

    captured: dict[str, Any] = {}

    class _FakeScript:
        def __init__(self, source: str) -> None:
            captured["source"] = source

        def on(self, name: str, cb: Any) -> None:
            pass

        def load(self) -> None:
            pass

    class _FakeSession:
        def create_script(self, source: str) -> _FakeScript:
            return _FakeScript(source)

        def detach(self) -> None:
            pass

    class _FakeDevice:
        def spawn(self, argv: Any) -> int:
            return 1

        def attach(self, pid: int) -> _FakeSession:
            return _FakeSession()

        def resume(self, pid: int) -> None:
            pass

        def kill(self, pid: int) -> None:
            pass

    monkeypatch.setitem(sys.modules, "frida", types.SimpleNamespace(get_usb_device=lambda timeout=None: _FakeDevice()))
    capture._start_frida_session("com.x", [], [], [], [])
    assert "apkscan-clipboard" in captured["source"]
    assert "ClipboardManager" in captured["source"]


def test_pull_shared_prefs_no_adb_is_noop(monkeypatch):
    """无 adb（_adb_capture 全 None）→ 不抠任何凭据、不抛。"""
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: None)
    sink: list[dict[str, Any]] = []
    capture._pull_shared_prefs_credentials("com.test.app", Path("."), sink)
    assert sink == []


def test_pull_shared_prefs_extracts_via_run_as(monkeypatch, tmp_path):
    """run-as 列 xml + cat 内容 → 抠出脱敏凭据进 sink。"""
    prefs_xml = (
        "<?xml version='1.0'?><map>"
        '<string name="token">Abc123Xyz789Def456Ghi012</string>'
        '<string name="nickname">张三</string>'
        "</map>"
    )

    def _fake_capture(extra, serial=None):
        if "ls" in extra:
            return "user_prefs.xml\nother.txt\n"
        if "cat" in extra:
            return prefs_xml
        return None

    monkeypatch.setattr(capture, "_adb_capture", _fake_capture)
    sink: list[dict[str, Any]] = []
    capture._pull_shared_prefs_credentials("com.test.app", tmp_path, sink)
    names = {c["name"] for c in sink}
    assert "token" in names
    assert "nickname" not in names  # 非敏感键不抠
    # 脱敏：token 不留全文
    token = next(c for c in sink if c["name"] == "token")
    assert "Abc123Xyz789Def456Ghi012" not in token["value"]


def _capture_injection_source(monkeypatch, **frida_kwargs) -> str:
    """装一套假 frida，跑 _start_frida_session（真注入路径），回传送进 create_script 的脚本源。

    frida_kwargs 透传给 _start_frida_session（allow_behavior_modification / antidetect），
    用于验证行为修改 shim 的门控。
    """
    import sys
    import types

    captured: dict[str, Any] = {}

    class _FakeScript:
        def __init__(self, source: str) -> None:
            captured["source"] = source

        def on(self, name: str, cb: Any) -> None:
            pass

        def load(self) -> None:
            pass

    class _FakeSession:
        def create_script(self, source: str) -> _FakeScript:
            return _FakeScript(source)

        def detach(self) -> None:
            pass

    class _FakeDevice:
        def spawn(self, argv: Any) -> int:
            return 1

        def attach(self, pid: int) -> _FakeSession:
            return _FakeSession()

        def resume(self, pid: int) -> None:
            pass

        def kill(self, pid: int) -> None:
            pass

    monkeypatch.setitem(sys.modules, "frida", types.SimpleNamespace(get_usb_device=lambda timeout=None: _FakeDevice()))
    capture._start_frida_session("com.x", [], [], [], [], **frida_kwargs)
    return captured["source"]


def test_shim_injected_with_authorization(monkeypatch):
    """取得第二道授权门 + java 档时，注入脚本才含行为修改 shim（与观察型 hook 一并拼接）。"""
    source = _capture_injection_source(
        monkeypatch, allow_behavior_modification=True, antidetect="java"
    )
    assert "apkscan-antidetect" in source
    assert "addJavascriptInterface" in source  # 观察型 hook 仍无条件在


def test_shim_not_injected_without_authorization(monkeypatch):
    """★接线锁：默认（未授权）绝不注入行为修改 shim；但 unpinning / 观察型 hook 照常注入。"""
    source = _capture_injection_source(monkeypatch)  # 默认 off / 未授权
    assert "apkscan-antidetect" not in source
    # 其余 8 段无条件注入不受影响（unpinning + jsbridge 仍在）。
    assert "addJavascriptInterface" in source


def test_shim_not_injected_when_authorized_but_antidetect_off(monkeypatch):
    """授权门开、但档位仍为 off（默认）→ 不注入（两条件都要满足）。"""
    source = _capture_injection_source(monkeypatch, allow_behavior_modification=True, antidetect="off")
    assert "apkscan-antidetect" not in source


def test_shim_not_injected_when_java_but_unauthorized(monkeypatch):
    """档位 java、但未取得授权门 → 不注入（两条件都要满足）。"""
    source = _capture_injection_source(monkeypatch, allow_behavior_modification=False, antidetect="java")
    assert "apkscan-antidetect" not in source


def test_shim_not_injected_with_truthy_nonbool_authorization(monkeypatch):
    """★fail-closed：truthy 但非 True 的授权值（字符串 "false"、int 1 等）按未授权处理，不注入。

    门用严格 is True——防程序化/字符串配置经 truthiness 绕过第二道授权门。
    """
    src_str = _capture_injection_source(monkeypatch, allow_behavior_modification="false", antidetect="java")
    assert "apkscan-antidetect" not in src_str
    src_int = _capture_injection_source(monkeypatch, allow_behavior_modification=1, antidetect="java")
    assert "apkscan-antidetect" not in src_int


def test_build_injection_source_failure_degrades_to_none(monkeypatch):
    """★回归锁：脚本构建异常时 _start_frida_session 降级 (None, None)、不穿透（守"绝不抛"契约）。

    锁住"source= 在保护性 try 内"这一修复——若将来把该调用移回 try 外，本测试必红。
    """
    import sys
    import types

    class _FakeSession:
        def create_script(self, source):
            raise AssertionError("构建失败时不应走到 create_script")

        def detach(self):
            pass

    class _FakeDevice:
        def spawn(self, argv):
            return 1

        def attach(self, pid):
            return _FakeSession()

        def resume(self, pid):
            pass

        def kill(self, pid):
            pass

    monkeypatch.setitem(sys.modules, "frida", types.SimpleNamespace(get_usb_device=lambda timeout=None: _FakeDevice()))

    def _boom(**kwargs):
        raise TypeError("刻意让脚本构建抛异常")

    monkeypatch.setattr(capture, "_build_injection_source", _boom)
    assert capture._start_frida_session("com.x", [], [], [], []) == (None, None)


def test_capture_threads_behavior_flags_to_session(monkeypatch, tmp_path):
    """★接线锁（全链 run→_capture→_start_frida_session）：授权参数必须一路透传到会话注入。

    删掉 _capture→_start_frida_session 的透传，本测试必红——直接调 _start_frida_session 的门控
    测试测不到 _capture 这一层（codex 复审指出的接线盲点）。
    """
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    # ★收尾 pull 走真 adb（会 su -c ls / 回拉设备明文库）→ 连真机跑单测会碰设备、违反"全程不碰真机"。桩掉。
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    seen: dict[str, Any] = {}

    def _rec_session(package, sink, jsbridge_sink=None, api_sink=None, antidetect_sink=None, credential_sink=None, sqlcipher_sink=None, clipboard_sink=None, remote_control_sink=None, serial=None, *, allow_behavior_modification=False, antidetect="off", **_kw):
        seen["allow"] = allow_behavior_modification
        seen["antidetect"] = antidetect
        return object(), object()

    monkeypatch.setattr(capture, "_start_frida_session", _rec_session)
    capture.run(
        "com.test.app", out_dir=str(tmp_path), duration=1,
        allow_behavior_modification=True, antidetect="java",
    )
    assert seen == {"allow": True, "antidetect": "java"}


def _fake_session_injecting_shim(*a, **k):
    """模拟真实 _start_frida_session：授权+java 时 script.load() 会把 shim 送进目标进程，
    并**立刻**在 shim_state 上置位（真实现如此，见其内部注释）。返回存活会话。"""
    if k.get("allow_behavior_modification") is True and k.get("antidetect") != "off":
        state = k.get("shim_state")
        if state is not None:
            state["injected"] = True
    return object(), object()


def _run_capture_with_endpoint(monkeypatch, tmp_path, *, live_session: bool = False, **run_kwargs):
    """驱动 capture.run 全链并让它产出一个 runtime 端点，回传 runtime_report.json 的 payload。

    live_session=True 时模拟"in-core 会话建立并存活"（注入了 shim 的那条路径）；默认 False 走
    _stub_orchestration 的 (None, None)，即 frida-core 不可用回退 subprocess（不注入 shim）。
    ★桩顺序：必须在 _stub_orchestration 之后覆写，否则会被它的默认桩盖掉。
    """
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    if live_session:
        monkeypatch.setattr(capture, "_start_frida_session", _fake_session_injecting_shim)
        monkeypatch.setattr(capture, "_frida_session_alive", lambda s: True)
        monkeypatch.setattr(capture, "_teardown_frida_session", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(
        capture,
        "_parse_flows",
        lambda f: [
            Endpoint(
                value="100.64.0.10",
                kind="ip",
                evidences=[Evidence(source="runtime", location="flows.mitm", snippet="100.64.0.10")],
            )
        ],
    )
    capture.run("com.test.app", out_dir=str(tmp_path), duration=1, **run_kwargs)
    return json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))


def test_runtime_report_default_variant_is_original(monkeypatch, tmp_path):
    """★fail-safe 缺省：未授权行为修改 → original-runtime，端点 source/既有 source 字段均不变。"""
    payload = _run_capture_with_endpoint(monkeypatch, tmp_path)
    assert payload["runtime_variant"] == "original-runtime"
    assert payload["source"] == "runtime"  # 既有契约不破
    ep = payload["endpoints"][0]
    assert ep["evidences"][0]["source"] == "runtime"  # 未降钉
    assert "variant" not in ep.get("enrichment", {}).get("runtime", {})


def test_runtime_report_variant_modified_when_shim_injected(monkeypatch, tmp_path):
    """★授权 + java + in-core 会话存活 → modified-runtime：端点 stamp variant 且 source 降钉。"""
    payload = _run_capture_with_endpoint(
        monkeypatch, tmp_path, live_session=True,
        allow_behavior_modification=True, antidetect="java",
    )
    assert payload["runtime_variant"] == "modified-runtime"
    ep = payload["endpoints"][0]
    assert ep["enrichment"]["runtime"]["variant"] == "modified-runtime"
    # observed-contact 令牌被降钉 → 下游 is_runtime_contact=False（C2 徽标关）
    assert ep["evidences"][0]["source"] == "runtime-modified"


def test_authorized_but_subprocess_fallback_stays_original(monkeypatch, tmp_path):
    """★★假标签防线：授权开 + java，但 in-core 会话失败回退 subprocess（不注入 shim）→ 必须仍是 original。

    subprocess 路径 _start_frida_unpinning 不注入行为修改 shim，此时打 modified 就是假标签
    （过度压制合法证据）。判据里的 `frida_session is not None` 就是为这条存在——删掉它本测试必红。
    """
    payload = _run_capture_with_endpoint(
        monkeypatch, tmp_path, allow_behavior_modification=True, antidetect="java"
    )  # _stub_orchestration 的 _start_frida_session 恒返回 (None, None)
    assert payload["runtime_variant"] == "original-runtime"
    assert payload["endpoints"][0]["evidences"][0]["source"] == "runtime"


def test_fast_exit_after_injection_still_marks_modified(monkeypatch, tmp_path):
    """★★假 original 防线（codex 复审逮到）：shim 已注入 + app 已 resume，随后会话秒退 → 仍须 modified。

    秒退会把 frida_session 清成 None，但 MITM/floor 早在注入前开录、收尾统一解析同一批文件——
    grace 期内那段流量**已被 shim 诱导**。若按"当前会话存活"判就会标成 original，让诱导证据
    升「实连已观测」/complete。sticky 标志（曾注入即置位、不回退）就是为这条存在。
    """
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(
        capture,
        "_parse_flows",
        lambda f: [
            Endpoint(
                value="100.64.0.10",
                kind="ip",
                evidences=[Evidence(source="runtime", location="flows.mitm", snippet="100.64.0.10")],
            )
        ],
    )
    # 会话建立成功（shim 已 load + app 已 resume，shim_state 已置位）……
    monkeypatch.setattr(capture, "_start_frida_session", _fake_session_injecting_shim)
    # ……但 liveness 判定为秒退 → frida_session 被清空、走 subprocess 回退。
    monkeypatch.setattr(capture, "_frida_session_alive", lambda s: False)
    monkeypatch.setattr(capture, "_teardown_frida_session", lambda *a, **k: None)

    capture.run(
        "com.test.app", out_dir=str(tmp_path), duration=1,
        allow_behavior_modification=True, antidetect="java",
    )
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert payload["runtime_variant"] == "modified-runtime"
    assert payload["endpoints"][0]["evidences"][0]["source"] == "runtime-modified"


def test_shim_loaded_then_session_error_still_marks_modified(monkeypatch, tmp_path):
    """★★假 original 防线之二（codex 复审逮到）：shim 已 load、app 已 resume，但函数返回前抛异常
    → 返回 (None, None)。此时流量已被诱导，本轮仍须标 modified。

    sticky 若只按返回值置位就会漏掉这个窗口。现实现让 _start_frida_session 在 script.load() 成功
    那一刻即写 shim_state，调用方按 shim_state 做 OR——与函数能否正常返回无关。
    """
    def _load_then_boom(*a, **k):
        # 模拟：shim 已进目标进程（置位），随后 resume→return 之间抛异常 → 回退路径返回 (None, None)
        if k.get("allow_behavior_modification") is True and k.get("antidetect") == "java":
            state = k.get("shim_state")
            if state is not None:
                state["injected"] = True
        return None, None

    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_start_frida_session", _load_then_boom)
    monkeypatch.setattr(
        capture,
        "_parse_flows",
        lambda f: [
            Endpoint(
                value="100.64.0.10",
                kind="ip",
                evidences=[Evidence(source="runtime", location="flows.mitm", snippet="100.64.0.10")],
            )
        ],
    )
    capture.run(
        "com.test.app", out_dir=str(tmp_path), duration=1,
        allow_behavior_modification=True, antidetect="java",
    )
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert payload["runtime_variant"] == "modified-runtime"
    assert payload["endpoints"][0]["evidences"][0]["source"] == "runtime-modified"


def test_modified_variant_reaches_capture_quality_gate(monkeypatch, tmp_path):
    """★★空接线防线：variant 必须真的到达闭环门读的那份 quality（不是只躺在 capture_signals 里）。

    闭环门 `_capture_meta` 取 meta 的**第一顺位** capture_quality；只把 variant 放进 capture_signals
    （第三顺位）在真采集路径下永远读不到，modified 封顶守卫就成了空接线。本测试走真入口 capture.run
    读实际写出的 quality —— 断掉 _build_capture_quality 或 evaluate_capture_quality 任一处的透传即红。
    """
    payload = _run_capture_with_endpoint(
        monkeypatch, tmp_path, live_session=True,
        allow_behavior_modification=True, antidetect="java",
    )
    quality = payload["capture_signals"]["quality"]
    assert quality["runtime_variant"] == "modified-runtime"
    # 判据真被消费：计数即便满足 complete 条件，也因 modified 被封顶 partial。
    assert quality["dynamic_status"] != "complete"


def test_run_rejects_native_antidetect(monkeypatch, tmp_path):
    """★fail-closed：未知 antidetect 档位在任何前置探测/设备副作用之前早退 STATUS_ERROR。"""
    def _boom(*a, **k):
        raise AssertionError("非法 antidetect 必须在 _detect_missing/设备副作用之前被拒绝")

    monkeypatch.setattr(capture, "_detect_missing", _boom)
    result = capture.run("com.test.app", out=str(tmp_path), antidetect="bogus")
    assert result["status"] == "error"
    assert "antidetect" in (result.get("reason") or "")


@pytest.mark.parametrize("antidetect_mode,expect_native,expect_java", [
    ("native", True, False),
    ("both", True, True),
])
def test_native_and_both_antidetect_inject_scripts_and_mark_modified(
    monkeypatch, tmp_path, antidetect_mode, expect_native, expect_java,
):
    """PR-R5：内置 --antidetect native / both 加载 FRIDA_NATIVE_ANTIDETECT_JS 并置位 modified-runtime。"""
    import sys
    import types
    from fxapk.dynamic import cryptohook

    loaded_scripts: list[str] = []

    class _FakeScript:
        def __init__(self, source: str) -> None:
            self._source = source

        def on(self, *_a, **_k) -> None:
            return None

        def load(self) -> None:
            loaded_scripts.append(self._source)

    class _FakeSession:
        def create_script(self, source: str) -> _FakeScript:
            return _FakeScript(source)

        def detach(self) -> None:
            return None

    class _FakeDev:
        def spawn(self, _args) -> int:
            return 4321

        def attach(self, _pid) -> _FakeSession:
            return _FakeSession()

        def resume(self, _pid) -> None:
            return None

    fake_frida = types.SimpleNamespace(get_usb_device=lambda **_k: _FakeDev())
    monkeypatch.setitem(sys.modules, "frida", fake_frida)
    monkeypatch.setattr(capture.device, "has_frida", lambda: True)
    monkeypatch.setattr(capture.device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(capture, "_adb_capture", lambda *a, **k: "")

    shim_state: dict[str, bool] = {"injected": False}
    session, scripts = capture._start_frida_session(
        "com.example.synthetic",
        tmp_path,
        allow_behavior_modification=True,
        antidetect=antidetect_mode,
        shim_state=shim_state,
    )
    assert session is not None and scripts and loaded_scripts
    assert shim_state["injected"] is True
    combined = loaded_scripts[0]
    has_native = cryptohook.FRIDA_NATIVE_ANTIDETECT_JS in combined
    has_java = cryptohook.FRIDA_ANTIDETECT_JS in combined
    assert has_native is expect_native
    assert has_java is expect_java
    if expect_native and expect_java:
        assert combined.index(cryptohook.FRIDA_NATIVE_ANTIDETECT_JS) < combined.index(
            cryptohook.FRIDA_ANTIDETECT_JS
        )
    # 端到端 runtime_report.json 也应标记 modified-runtime + runtime-modified。
    payload = _run_capture_with_endpoint(
        monkeypatch,
        tmp_path / f"e2e_{antidetect_mode}",
        live_session=True,
        allow_behavior_modification=True,
        antidetect=antidetect_mode,
    )
    assert payload["runtime_variant"] == "modified-runtime"
    assert payload["endpoints"][0]["evidences"][0]["source"] == "runtime-modified"


def test_socket_sampler_tracks_multi_user_miui_uids(monkeypatch, tmp_path):
    """PR-R5：_SocketSampler 支持 MIUI 双开 user 999 等多 UID 同时归因。"""
    def proc_line(remote_hex: str, remote_port: str, uid: int, inode: int) -> str:
        return (
            f" 0: 0F02000A:A852 {remote_hex}:{remote_port} 01 "
            f"00000000:00000000 00:00000000 00000000 {uid} 0 {inode}\n"
        )

    def fake_capture(extra, serial=None):
        if extra[-1] == "/proc/net/tcp":
            return (
                proc_line("0A6433C6", "01BB", 10234, 1)
                + proc_line("0B6433C6", "20FB", 99910234, 2)
                + proc_line("08080808", "0035", 1000, 3)
            )
        return ""

    monkeypatch.setattr(capture, "_app_uids", lambda package, serial=None, pid=None: ("10234", "99910234"))
    monkeypatch.setattr(capture, "_adb_capture", fake_capture)
    sampler = capture._SocketSampler("com.example.miui", tmp_path, interval=0.25, max_observations=10)
    sampler._sample_once()
    timeline = sampler.stop()
    assert timeline is not None
    rows = [json.loads(line) for line in timeline.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["target_uid"] == 10234
    assert rows[0]["target_uids"] == [10234, 99910234]
    assert {r["uid"] for r in rows[1:]} == {10234, 99910234}


def test_capture_lazy_android_ui_discovery(monkeypatch, tmp_path):
    """PR-R5：--android-ui 仅在真机采集时惰性调用 discover_plugins(('android_ui',))；--no-android-ui 零调用。"""
    import types
    from fxapk.plugins import registry

    discovered: list[tuple[str, ...]] = []
    fake_plugin = types.SimpleNamespace(name="android_ui", run_round=lambda ctx: {"status": "ok"})

    def fake_discover(kinds=None):
        discovered.append(tuple(kinds or ()))
        return [fake_plugin], []

    monkeypatch.setattr(registry, "discover_plugins", fake_discover)
    monkeypatch.setattr(capture.device, "select_target_serial", lambda serial=None: "DEV_UI_1")
    seen_interaction: list[Any] = []
    monkeypatch.setattr(capture, "_detect_missing", lambda *a, **k: [])
    monkeypatch.setattr(capture.capability_probe, "probe_available", lambda serial=None: {})

    def fake_capture(package, out_path, duration, serial=None, **kw):
        seen_interaction.append(kw.get("interaction"))
        return capture.empty_result(capture.STATUS_DONE, "stub")

    monkeypatch.setattr(capture, "_capture", fake_capture)
    capture.run("com.example.app", out=str(tmp_path), android_ui=False)
    assert discovered == []
    assert seen_interaction == [None]

    capture.run("com.example.app", out=str(tmp_path), serial="DEV_UI_1", android_ui=True)
    assert discovered == [("android_ui",)]
    assert callable(seen_interaction[-1])


def test_native_antidetect_js_thread_local_guard_strlen_and_v4mapped_prefix() -> None:
    """PR-R5 红队 #5：native_antidetect.js 使用按 TID 隔离的 _inHelperTids、原生 strlen 与完整 ::ffff: 前缀校验。"""
    from fxapk.dynamic import cryptohook

    js = cryptohook.FRIDA_NATIVE_ANTIDETECT_JS
    assert "var _inHelper =" not in js
    assert "_inHelperTids" in js and "Process.getCurrentThreadId()" in js
    assert "_bindNative('strlen', 'ulong', ['pointer'])" in js
    assert "outBuf.add(cur).readU8()" not in js
    assert "isV4Mapped" in js and "sa.add(8 + m).readU8() !== 0" in js


def test_native_antidetect_build_filtered_memfd_preserves_utf8_across_16k_boundary() -> None:
    """native_antidetect.js::buildFilteredMemfd 须以纯字节流按 0x0A 过滤，中文 UTF-8 跨 16 KiB 块边界不崩溃不乱码。"""
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js required for synthetic Frida native bridge execution")
    js_path = Path(__file__).parents[1] / "fxapk/dynamic/frida_js/native_antidetect.js"
    harness = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
// Construct /proc/self/maps bytes where a 3-byte Chinese UTF-8 character straddles byte offset 16384!
const zhLine = '7f00000000-7f00001000 r-xp 00000000 fd:01 123 /data/app/中文目录测试/libapp.so\n';
const fridaLine = '7f00002000-7f00003000 r-xp 00000000 fd:01 124 /data/local/tmp/frida-agent-64.so\n';
const tailLine = '7f00004000-7f00005000 r-xp 00000000 fd:01 125 /data/app/后续路径中文/libok.so\n';
const padLen = 16384 - Buffer.from('7f00000000-7f00001000 r-xp 00000000 fd:01 123 /data/app/', 'utf8').length - 1;
const padLine = 'a'.repeat(padLen - 1) + '\n';
const mapsBuf = Buffer.concat([Buffer.from(padLine, 'utf8'), Buffer.from(zhLine, 'utf8'), Buffer.from(fridaLine, 'utf8'), Buffer.from(tailLine, 'utf8')]);
// Verify byte 16383..16385 splits the first 3-byte UTF-8 sequence of '中' (0xE4 0xB8 0xAD)!
assert.equal(mapsBuf[16383], 0xE4);
assert.equal(mapsBuf[16384], 0xB8);

const statusBuf = Buffer.from('Name:\tdemo\nTracerPid:\t4321\nState:\tS\n', 'utf8');
const fdTable = { 10: { data: mapsBuf, pos: 0 }, 11: { data: statusBuf, pos: 0 } };
const memfds = {};
let nextMemfd = 50, openAttach = null, utf8ReadInMemfd = 0;

function makePtr(buf, offset) {
  const base = offset || 0;
  return {
    _buf: buf,
    _off: base,
    isNull: () => false,
    add: n => makePtr(buf, base + Number(n)),
    readUtf8String: n => {
      if (n !== undefined) utf8ReadInMemfd++;
      const end = n !== undefined ? Math.min(buf.length, base + Number(n)) : buf.indexOf(0, base);
      return buf.slice(base, end >= 0 ? end : buf.length).toString('utf8');
    },
    readByteArray: n => {
      const slice = buf.slice(base, base + Number(n));
      return slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength);
    },
    writeByteArray: ab => {
      const src = ab instanceof ArrayBuffer ? Buffer.from(ab) : Buffer.from(ab);
      src.copy(buf, base);
    },
  };
}

const syms = {
  open: ptr => ({ _sym: 'open' }),
  openat: ptr => ({ _sym: 'openat' }),
  read: ptr => ({ _sym: 'read' }),
  write: ptr => ({ _sym: 'write' }),
  close: ptr => ({ _sym: 'close' }),
  lseek: ptr => ({ _sym: 'lseek' }),
  strlen: ptr => ({ _sym: 'strlen' }),
  syscall: ptr => ({ _sym: 'syscall' }),
  memfd_create: ptr => ({ _sym: 'memfd_create' }),
};
const ctx = {
  Process: { arch: 'arm64', getCurrentThreadId: () => 77 },
  Module: {
    findExportByName: (_mod, name) => (syms[name] ? { _sym: name } : null),
    findGlobalExportByName: name => (syms[name] ? { _sym: name } : null),
  },
  Memory: {
    alloc: n => makePtr(Buffer.alloc(Number(n)), 0),
    allocUtf8String: s => makePtr(Buffer.from(String(s) + '\0', 'utf8'), 0),
  },
  NativeFunction: function(ptr) {
    const sym = ptr._sym;
    if (sym === 'open') return (pathPtr) => {
      const p = pathPtr.readUtf8String();
      if (p === '/proc/self/maps') { fdTable[10].pos = 0; return 10; }
      if (p === '/proc/self/status') { fdTable[11].pos = 0; return 11; }
      return -1;
    };
    if (sym === 'read') return (fd, bufPtr, want) => {
      const st = fdTable[fd];
      if (!st || st.pos >= st.data.length) return 0;
      const take = Math.min(Number(want), st.data.length - st.pos);
      st.data.copy(bufPtr._buf, bufPtr._off, st.pos, st.pos + take);
      st.pos += take;
      return take;
    };
    if (sym === 'memfd_create') return () => {
      const id = nextMemfd++;
      memfds[id] = [];
      return id;
    };
    if (sym === 'write') return (fd, bufPtr, cnt) => {
      const chunk = Buffer.from(bufPtr._buf.slice(bufPtr._off, bufPtr._off + Number(cnt)));
      memfds[fd].push(chunk);
      return chunk.length;
    };
    if (sym === 'close') return () => 0;
    if (sym === 'lseek') return () => 0;
    if (sym === 'strlen') return p => p._buf.indexOf(0, p._off) - p._off;
    return () => -1;
  },
  Interceptor: {
    attach: (ptr, callbacks) => {
      if (ptr && ptr._sym === 'open') openAttach = callbacks;
    },
  },
  ptr: v => ({ _val: v, toInt32: () => Number(v), isNull: () => Number(v) === 0 }),
  send: () => {},
  console: { log: () => {} },
  Uint8Array, ArrayBuffer,
};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), ctx);
assert(openAttach, 'open hook must be installed');

// 1) Trigger /proc/self/maps filtering across 16 KiB UTF-8 split boundary
const callMaps = {};
let mapsRet = 999;
openAttach.onEnter.call(callMaps, [makePtr(Buffer.from('/proc/self/maps\0', 'utf8'), 0), { toInt32: () => 0 }]);
openAttach.onLeave.call(callMaps, { toInt32: () => 999, replace: v => { mapsRet = Number(v._val); } });
assert.equal(utf8ReadInMemfd, 0, 'buildFilteredMemfd must not call readUtf8String(n)');
const filteredMaps = Buffer.concat(memfds[mapsRet]).toString('utf8');
assert(filteredMaps.includes('/data/app/中文目录测试/libapp.so'), 'Chinese UTF-8 path split at 16KiB must survive intact');
assert(filteredMaps.includes('/data/app/后续路径中文/libok.so'), 'trailing Chinese UTF-8 line must survive intact');
assert(!filteredMaps.includes('frida-agent-64.so'), 'frida line must be dropped');

// 2) Trigger /proc/self/status filtering -> TracerPid rewritten to 0
const callStatus = {};
let statusRet = 999;
openAttach.onEnter.call(callStatus, [makePtr(Buffer.from('/proc/self/status\0', 'utf8'), 0), { toInt32: () => 0 }]);
openAttach.onLeave.call(callStatus, { toInt32: () => 999, replace: v => { statusRet = Number(v._val); } });
const filteredStatus = Buffer.concat(memfds[statusRet]).toString('utf8');
assert(filteredStatus.includes('TracerPid:\t0\n'));
assert(!filteredStatus.includes('4321'));
"""
    subprocess.run(
        [node, "-e", harness, str(js_path)],
        capture_output=True, text=True, timeout=10, check=True,
    )


def test_run_threads_behavior_flags_to_capture(monkeypatch, tmp_path):
    """★接线锁（走真入口 run）：run 必须把 allow_behavior_modification / antidetect 透传给 _capture。

    直接测 _start_frida_session 的门测不到 run→_capture 这一层——删掉该透传，本测试必红。
    """
    seen: dict[str, Any] = {}
    monkeypatch.setattr(capture, "_detect_missing", lambda *a, **k: [])
    monkeypatch.setattr(capture.capability_probe, "probe_available", lambda serial=None: {})

    def _fake_capture(package, out_path, duration, serial=None, **kw):
        seen.update(kw)
        return capture.empty_result(capture.STATUS_DONE, "stub")

    monkeypatch.setattr(capture, "_capture", _fake_capture)
    capture.run(
        "com.test.app", out=str(tmp_path), allow_behavior_modification=True, antidetect="java"
    )
    assert seen.get("allow_behavior_modification") is True
    assert seen.get("antidetect") == "java"


def test_run_default_does_not_authorize_behavior_modification(monkeypatch, tmp_path):
    """★fail-safe 方向：run 缺省不授权行为修改（默认 False/off 透传给 _capture）。"""
    seen: dict[str, Any] = {}
    monkeypatch.setattr(capture, "_detect_missing", lambda *a, **k: [])
    monkeypatch.setattr(capture.capability_probe, "probe_available", lambda serial=None: {})

    def _fake_capture(package, out_path, duration, serial=None, **kw):
        seen.update(kw)
        return capture.empty_result(capture.STATUS_DONE, "stub")

    monkeypatch.setattr(capture, "_capture", _fake_capture)
    capture.run("com.test.app", out=str(tmp_path))
    assert seen.get("allow_behavior_modification") is False
    assert seen.get("antidetect") == "off"


# ---------------------------------------------------------------------------
# 内置 frida unpinning 脚本完整性
# ---------------------------------------------------------------------------


def test_frida_unpinning_js_covers_common_pinning():
    js = capture.FRIDA_UNPINNING_JS
    assert "Java.perform" in js
    assert "CertificatePinner" in js  # OkHttp3
    assert "X509TrustManager" in js
    assert "TrustManagerImpl" in js


# ---------------------------------------------------------------------------
# _terminate 行为
# ---------------------------------------------------------------------------


def test_terminate_none_is_noop():
    capture._terminate(None, "x")  # 不抛即通过


def test_terminate_calls_terminate_on_live_proc():
    proc = _FakeProc()
    capture._terminate(proc, "mitmdump")
    assert proc.terminated is True


# ---------------------------------------------------------------------------
# 抓包加固：CA 注入 + frida 版本一致性校验（不阻断抓包，写入 reason/playbook）
# ---------------------------------------------------------------------------


def test_capture_calls_ensure_mitm_ca_before_capture(monkeypatch, tmp_path):
    """抓包前必须调用 provision.ensure_mitm_ca（HTTPS 命门）。"""
    _set_capabilities(monkeypatch)
    calls = _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    assert result["status"] == STATUS_DONE
    assert calls["ensure_ca_called"] is True
    assert calls["version_check_called"] is True


def test_capture_ca_failure_does_not_abort_but_notes_in_reason(monkeypatch, tmp_path):
    """CA 装入失败（ok=False）：仍 done，但 reason/playbook 含 CA 降级说明，不假成功。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    def _ca_fail(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {
            "ok": False,
            "action": "error",
            "detail": "无法把 CA 装入系统信任库（设备无 root）",
        }

    monkeypatch.setattr(capture.provision, "ensure_mitm_ca", _ca_fail)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    # 抓包不被 CA 失败阻断（HTTP 仍可抓）
    assert result["status"] == STATUS_DONE
    # reason 必须点明 CA 降级 + HTTPS 可能仅密文，避免假成功
    assert "CA" in result["reason"]
    assert "密文" in result["reason"]
    assert "无法把 CA 装入系统信任库（设备无 root）" in result["reason"]
    # playbook 也记录降级
    pb = "\n".join(result["playbook"])
    assert "CA 未装入系统信任库" in pb


def test_capture_frida_version_mismatch_warns_in_reason(monkeypatch, tmp_path):
    """frida 主机/设备版本不一致：不阻断注入，但 reason 含版本警告。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    def _mismatch(*args: Any, **kwargs: Any) -> tuple[bool, str]:
        return False, "主机 frida 16.5.9 与设备 frida-server 16.1.0 版本不一致，注入可能失败"

    monkeypatch.setattr(capture, "_check_frida_version_match", _mismatch)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    # 不阻断：仍 done
    assert result["status"] == STATUS_DONE
    assert "版本不一致" in result["reason"]
    pb = "\n".join(result["playbook"])
    assert "版本不一致" in pb


def test_capture_frida_version_match_no_warning(monkeypatch, tmp_path):
    """frida 版本一致：reason 无版本警告（仅正常完成文案）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    assert result["status"] == STATUS_DONE
    assert "版本不一致" not in result["reason"]
    assert "抓包完成" in result["reason"]


class _DeadFridaProc(_FakeProc):
    """frida 秒退替身：poll() 立即返回非 None（已退出），communicate 给 stderr 尾部。"""

    def __init__(self, stderr: bytes = b"Failed to spawn: unable to find process") -> None:
        super().__init__()
        self._alive = False
        self.returncode = 1
        self._stderr = stderr

    def poll(self) -> int | None:
        return 1  # 始终已退出

    def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
        return b"", self._stderr


def test_capture_frida_dead_after_start_warns_in_reason(monkeypatch, tmp_path):
    """frida 注入后秒退（版本不匹配/包名不存在/spawn 失败）：不阻断（HTTP 仍抓），
    但 reason/playbook 必须如实降级，不假成功（HTTPS 命门）。"""
    _set_capabilities(monkeypatch)
    dead_frida = _DeadFridaProc()
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=dead_frida)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    # 不阻断：仍 done。
    assert result["status"] == STATUS_DONE
    # reason 必须点明 frida 注入失败/秒退 + HTTPS 可能仅密文。
    assert "frida" in result["reason"].lower()
    assert "密文" in result["reason"]
    pb = "\n".join(result["playbook"])
    assert "秒退" in pb or "注入失败" in pb


def test_no_proxy_does_not_inject_or_fallback_to_tls_modification(monkeypatch, tmp_path):
    _set_capabilities(monkeypatch)
    calls = _stub_orchestration(monkeypatch)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    injected = []

    def no_session(*args, **kwargs):
        injected.append(kwargs)
        return None, None

    def forbidden(*args, **kwargs):
        pytest.fail("observer-only round must not run TLS modification fallback")

    monkeypatch.setattr(capture, "_start_frida_session", no_session)
    monkeypatch.setattr(capture, "_start_frida_unpinning", forbidden)
    capture.run("com.example.synthetic", out_dir=str(tmp_path), duration=1, mode="no-proxy")
    assert injected and injected[0]["enable_tls_unpinning"] is False
    assert "proxy" not in calls["adb"]
    assert calls["ensure_ca_called"] is False
    source = capture._build_injection_source(enable_tls_unpinning=False)
    assert capture.FRIDA_UNPINNING_JS not in source
    assert "org.apkscan.TrustAllManager" not in source
    assert capture.cryptohook.FRIDA_OKHTTP_HOOK_JS in source


def test_capture_frida_none_warns_no_unpinning(monkeypatch, tmp_path):
    """frida 未启动（_start_frida_unpinning 返回 None）：reason 点明无 unpinning。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    assert result["status"] == STATUS_DONE
    assert "密文" in result["reason"]
    pb = "\n".join(result["playbook"])
    assert "unpinning" in pb.lower()


def test_capture_frida_alive_no_warning(monkeypatch, tmp_path):
    """frida 注入后存活：无降级告警（仅正常完成文案）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    assert result["status"] == STATUS_DONE
    assert "秒退" not in result["reason"]
    assert "密文" not in result["reason"]
    assert "抓包完成" in result["reason"]


def test_existing_done_test_still_passes_with_new_hooks_mocked(monkeypatch, tmp_path):
    """锁定无回归：默认桩下（CA ok、版本匹配）done 路径行为不变。"""
    _set_capabilities(monkeypatch)
    mitm = _FakeProc()
    frida = _FakeProc()
    calls = _stub_orchestration(monkeypatch, mitm=mitm, frida=frida)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    assert result["status"] == STATUS_DONE
    # 子进程仍被清理（finally 行为不变）
    assert "mitmdump" in calls["terminated"]
    assert "frida" in calls["terminated"]
    assert mitm.terminated is True
    assert frida.terminated is True
    # 默认桩无告警 → reason 不含降级文案
    assert "密文" not in result["reason"]
    assert "版本不一致" not in result["reason"]


# ---------------------------------------------------------------------------
# _check_frida_version_match / _device_frida_version 单元行为
# ---------------------------------------------------------------------------


def test_version_match_returns_true_when_either_version_missing(monkeypatch):
    """任一版本取不到 → 无法比对：枚举验收无法判定(None)/可枚举(True) → (True, '')（不阻断）。"""
    # 无法验收(缺 frida-core/连不上) → 不阻断（且不触发真 frida USB 扫描）。
    monkeypatch.setattr(capture, "_frida_device_reachable", lambda serial=None: None)
    monkeypatch.setattr(capture.provision, "host_frida_version", lambda: "")
    monkeypatch.setattr(capture, "_device_frida_version", lambda serial=None: "16.5.9")
    assert capture._check_frida_version_match() == (True, "")

    monkeypatch.setattr(capture.provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(capture, "_device_frida_version", lambda serial=None: "")
    assert capture._check_frida_version_match() == (True, "")


def test_version_unreadable_enumerate_acceptance(monkeypatch):
    """★ P1(#6)：版本读不到时用 frida enumerate_processes 实测验收——枚举失败→(False, 警告)、
    可枚举→(True, '')、无法验收(None)→(True, '')（不静默按通过掩盖真不配）。"""
    monkeypatch.setattr(capture.provision, "host_frida_version", lambda: "")
    monkeypatch.setattr(capture, "_device_frida_version", lambda serial=None: "")
    # 连上但枚举失败 → 明确警告
    monkeypatch.setattr(capture, "_frida_device_reachable", lambda serial=None: False)
    ok, msg = capture._check_frida_version_match()
    assert ok is False and "枚举验收失败" in msg
    # 可枚举 → 真可用、静默通过
    monkeypatch.setattr(capture, "_frida_device_reachable", lambda serial=None: True)
    assert capture._check_frida_version_match() == (True, "")
    # 无法验收 → 不阻断
    monkeypatch.setattr(capture, "_frida_device_reachable", lambda serial=None: None)
    assert capture._check_frida_version_match() == (True, "")


def test_frida_hook_status_three_states():
    """Legacy bridge readiness cannot replace requested-family registration evidence."""

    class _S:
        pass

    assert capture._frida_hook_status(None) == "none"
    s = _S()
    s._fxapk_hook_ready = {"ready": True}
    assert capture._frida_hook_status(s) == "unconfirmed"
    s._fxapk_hook_ready = {"ready": False}
    assert capture._frida_hook_status(s) == "java-unavailable"
    s._fxapk_hook_ready = {"ready": None}
    assert capture._frida_hook_status(s) == "unconfirmed"  # 未收到 → 不当已确认
    assert capture._frida_hook_status(_S()) == "unconfirmed"  # 无标志 → 未确认


def test_frida_registration_receipts_are_injected():
    source = capture._build_injection_source()
    assert "apkscan-probe-status" in source
    assert "fxapk_hook_ready" not in source


def test_version_match_true_when_equal(monkeypatch):
    monkeypatch.setattr(capture.provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(capture, "_device_frida_version", lambda serial=None: "16.5.9")
    ok, msg = capture._check_frida_version_match()
    assert ok is True
    assert msg == ""


def test_version_match_false_when_mismatch(monkeypatch):
    monkeypatch.setattr(capture.provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(capture, "_device_frida_version", lambda serial=None: "16.1.0")
    ok, msg = capture._check_frida_version_match()
    assert ok is False
    assert "16.5.9" in msg
    assert "16.1.0" in msg


def test_device_frida_version_no_adb_returns_empty(monkeypatch):
    # adb 不可用：tools.adb_path 返回 ""（取代旧 shutil.which mock）。
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "")
    assert capture._device_frida_version() == ""


def test_device_frida_version_parses_semver(monkeypatch):
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")

    class _CP:
        returncode = 0
        stdout = "16.5.9\n"
        stderr = ""

    monkeypatch.setattr(capture.subprocess, "run", lambda *a, **k: _CP())
    assert capture._device_frida_version() == "16.5.9"


def test_device_frida_version_timeout_returns_empty(monkeypatch):
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")

    def _boom(*a: Any, **k: Any):
        raise capture.subprocess.TimeoutExpired(cmd="adb", timeout=5.0)

    monkeypatch.setattr(capture.subprocess, "run", _boom)
    assert capture._device_frida_version() == ""


# ---------------------------------------------------------------------------
# A1 回归：frida unpinning 不再无脑传 --no-pause（≥14 删除该参数会秒退失效）
# ---------------------------------------------------------------------------


def _capture_popen_args(monkeypatch, host_ver: str, tmp_path):
    """跑 _start_frida_unpinning，捕获传给 subprocess.Popen 的 args。"""
    monkeypatch.setattr(capture.tools, "frida_invocation", lambda tool: ["frida"])
    monkeypatch.setattr(capture.provision, "host_frida_version", lambda: host_ver)
    captured: dict[str, list[str]] = {}

    class _FakePopen:
        def __init__(self, args, **kwargs):
            captured["args"] = args

    monkeypatch.setattr(capture.subprocess, "Popen", _FakePopen)
    capture._start_frida_unpinning("com.x.y", tmp_path)
    return captured["args"]


def test_frida_unpinning_drops_no_pause_on_new_frida(monkeypatch, tmp_path):
    """frida-tools ≥14：不传 --no-pause（默认就不暂停；传了会 unrecognized arguments 秒退）。"""
    args = _capture_popen_args(monkeypatch, "17.11.0", tmp_path)
    assert "--no-pause" not in args
    assert "-f" in args and "com.x.y" in args


def test_frida_unpinning_keeps_no_pause_on_old_frida(monkeypatch, tmp_path):
    """frida-tools <14：补 --no-pause 以保持不暂停。"""
    args = _capture_popen_args(monkeypatch, "12.5.0", tmp_path)
    assert "--no-pause" in args


def test_frida_unpinning_no_no_pause_when_version_unknown(monkeypatch, tmp_path):
    """版本拿不到 → 按新版处理，不加 --no-pause。"""
    args = _capture_popen_args(monkeypatch, "", tmp_path)
    assert "--no-pause" not in args


# ---------------------------------------------------------------------------
# 包名形态校验（防御性：样本可控的畸形包名不下发到 frida/adb）
# ---------------------------------------------------------------------------


def test_is_valid_package() -> None:
    assert device.is_valid_package("com.evil.app") is True
    assert device.is_valid_package("com.x_y.App2") is True
    assert device.is_valid_package("") is False
    assert device.is_valid_package("com.x;rm -rf /") is False  # 含 shell 元字符
    assert device.is_valid_package("com.x app") is False  # 含空格
    assert device.is_valid_package("com/x") is False  # 含斜杠


def test_capture_rejects_malformed_package(tmp_path) -> None:  # noqa: ANN001
    """畸形包名 → capture.run 早返回 error，不进入设备探测/下发。"""
    res = capture.run("com.x;evil", out_dir=str(tmp_path), duration=1)
    assert res["status"] == STATUS_ERROR
    assert "包名形态非法" in res["reason"]


# ---------------------------------------------------------------------------
# frida-core 会话收尾：kill spawned app（避免堆叠孤儿进程）
# ---------------------------------------------------------------------------


def test_teardown_kills_spawned_pid(monkeypatch) -> None:  # noqa: ANN001
    """有真实 int pid 的会话 → 收尾调 _kill_spawned_app(pid)。"""
    killed: list[int] = []
    monkeypatch.setattr(capture, "_kill_spawned_app", lambda pid: killed.append(pid))

    class _Sess:
        pid = 4321

        def detach(self) -> None: ...

    class _Script:
        def unload(self) -> None: ...

    capture._teardown_frida_session(_Sess(), _Script())
    assert killed == [4321]


def test_teardown_no_kill_when_session_has_no_pid(monkeypatch) -> None:  # noqa: ANN001
    """会话无 pid（如测试替身 object()）→ 不触发 kill（不误调真 frida）。"""
    killed: list[int] = []
    monkeypatch.setattr(capture, "_kill_spawned_app", lambda pid: killed.append(pid))
    capture._teardown_frida_session(object(), object())
    assert killed == []


def test_teardown_prefers_attached_device_handle_over_usb(monkeypatch) -> None:  # noqa: ANN001
    """会话寄存了 _fxapk_device 时直接复用该句柄 kill，绝不调用 get_usb_device。"""
    import sys
    import types

    killed_a: list[int] = []

    class _Dev:
        def kill(self, pid: int) -> None:
            killed_a.append(pid)

    class _Sess:
        pid = 555
        _fxapk_device = _Dev()

        def detach(self) -> None: ...

    fake_frida = types.SimpleNamespace(
        get_usb_device=lambda **_k: pytest.fail("不应调用 get_usb_device"),
        get_device=lambda *_a, **_k: pytest.fail("已有会话设备句柄时不应重新查 get_device"),
    )
    monkeypatch.setitem(sys.modules, "frida", fake_frida)
    capture._teardown_frida_session(_Sess(), None, "emulator-5554")
    assert killed_a == [555]


def test_teardown_kills_only_target_serial_in_dual_device_env(monkeypatch) -> None:  # noqa: ANN001
    """双设备并发环境下无寄存句柄时，kill(pid) 仅发往各自目标 serial，且不调用 get_usb_device。"""
    import sys
    import threading
    import types

    lock = threading.Lock()
    killed: dict[str, list[int]] = {"emulator-5554": [], "emulator-5556": []}
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    class _Dev:
        def __init__(self, serial: str) -> None:
            self.serial = serial

        def kill(self, pid: int) -> None:
            with lock:
                killed[self.serial].append(pid)

    devices = {s: _Dev(s) for s in killed}

    def _get_device(serial: str, **_k: object) -> _Dev:
        return devices[serial]

    fake_frida = types.SimpleNamespace(
        get_usb_device=lambda **_k: pytest.fail("不应调用 get_usb_device"),
        get_device=_get_device,
    )
    monkeypatch.setitem(sys.modules, "frida", fake_frida)

    class _Sess:
        def __init__(self, pid: object) -> None:
            self.pid = pid

        def detach(self) -> None: ...

    def _worker(serial: str, pid: int) -> None:
        try:
            barrier.wait(timeout=5)
            capture._teardown_frida_session(_Sess(pid), None, serial)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=_worker, args=("emulator-5554", 666)),
        threading.Thread(target=_worker, args=("emulator-5556", 777)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert not errors
    capture._teardown_frida_session(_Sess(True), None, "emulator-5554")
    capture._teardown_frida_session(_Sess(0), None, "emulator-5556")
    assert killed == {"emulator-5554": [666], "emulator-5556": [777]}


def test_kill_spawned_app_skips_without_serial(monkeypatch) -> None:  # noqa: ANN001
    """缺失 serial 时 _kill_spawned_app 安全跳过，不回退 get_usb_device。"""
    import sys
    import types

    fake_frida = types.SimpleNamespace(
        get_usb_device=lambda **_k: pytest.fail("不应调用 get_usb_device"),
        get_device=lambda *_a, **_k: pytest.fail("无 serial 不应调用 get_device"),
    )
    monkeypatch.setitem(sys.modules, "frida", fake_frida)
    capture._kill_spawned_app(999)
    capture._kill_spawned_app(999, "")


class _FakeServerConn:
    def __init__(self, peername) -> None:  # noqa: ANN001
        self.peername = peername


class _FakeFlowWithConn:
    def __init__(self, request: "_FakeRequest", server_conn: "_FakeServerConn") -> None:
        self.request = request
        self.server_conn = server_conn


def test_parse_flows_extracts_server_ip(monkeypatch, tmp_path):  # noqa: ANN001
    """server_conn.peername 的**实连服务器 IP** 作为运行时端点产出（C2 真实落点，调证关键）。"""
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    flows = [
        _FakeFlowWithConn(
            _FakeRequest("https://gw.synthetic-c2a.vip/cfg", "gw.synthetic-c2a.vip", "https"),
            _FakeServerConn(("203.0.113.9", 443)),
        ),
    ]
    fake_io = type(
        "io",
        (),
        {"FlowReader": staticmethod(lambda fh: type("R", (), {"stream": lambda self: iter(flows)})())},
    )
    fake_http = type("http", (), {"HTTPFlow": _FakeFlowWithConn})

    import sys

    monkeypatch.setitem(sys.modules, "mitmproxy", type("m", (), {}))
    monkeypatch.setitem(sys.modules, "mitmproxy.io", fake_io)
    monkeypatch.setitem(sys.modules, "mitmproxy.http", fake_http)

    eps = capture._parse_flows(flows_file)
    by_value = {ep.value: ep for ep in eps}

    assert "203.0.113.9" in by_value  # 实连服务器 IP 被抽出
    assert by_value["203.0.113.9"].kind == "ip"
    assert "gw.synthetic-c2a.vip" in by_value  # 域名也在
    assert all(ev.source == "runtime" for ep in eps for ev in ep.evidences)


# ---------------------------------------------------------------------------
# 噪音过滤：模拟器/系统自身流量
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# serial 注入（P0 多设备/一机多 transport：所有 adb 带 -s、frida 用 -D <serial>）
# ---------------------------------------------------------------------------


def test_adb_includes_dash_s_when_serial_given(monkeypatch):
    """capture._adb 带 serial → argv 含 -s <serial>；serial=None → 不含 -s（向后兼容）。"""
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    captured: dict[str, list[str]] = {}

    class _CP:
        returncode = 0
        stdout = ""
        stderr = ""

    def _spy(args, **k):
        captured["args"] = list(args)
        return _CP()

    monkeypatch.setattr(capture.subprocess, "run", _spy)

    capture._adb(["reverse", "tcp:8080", "tcp:8080"], serial="emulator-5554")
    assert captured["args"][:4] == ["/usr/bin/adb", "-s", "emulator-5554", "reverse"]

    capture._adb(["reverse", "tcp:8080", "tcp:8080"])  # serial=None → 无 -s
    assert "-s" not in captured["args"]
    assert captured["args"][:2] == ["/usr/bin/adb", "reverse"]


def test_adb_capture_includes_dash_s_when_serial_given(monkeypatch):
    """capture._adb_capture 带 serial → argv 含 -s <serial>；None → 不含。"""
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "/usr/bin/adb")
    captured: dict[str, list[str]] = {}

    class _CP:
        returncode = 0
        stdout = "x"
        stderr = ""

    def _spy(args, **k):
        captured["args"] = list(args)
        return _CP()

    monkeypatch.setattr(capture.subprocess, "run", _spy)

    capture._adb_capture(["shell", "ls"], serial="127.0.0.1:7555")
    assert captured["args"][:3] == ["/usr/bin/adb", "-s", "127.0.0.1:7555"]

    capture._adb_capture(["shell", "ls"])
    assert "-s" not in captured["args"]


def test_adb_proxy_reverse_helpers_thread_serial(monkeypatch):
    seen = []
    endpoint = f"tcp:{capture._PROXY_PORT}"
    outputs = iter([f"UsbFfs {endpoint} {endpoint}", ""])
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: seen.append((extra, serial)) or True)
    monkeypatch.setattr(
        capture, "_adb_capture",
        lambda extra, serial=None: next(outputs) if extra[0] == "reverse" else (
            f"{capture._PROXY_HOST}:{capture._PROXY_PORT}"
        ),
    )
    assert capture._adb_set_proxy("emulator-5554")
    assert capture._adb_reverse("emulator-5554")
    assert capture._adb_remove_reverse("emulator-5554") == "removed"
    assert all(serial == "emulator-5554" for _, serial in seen)
    assert seen[1][0] == ["reverse", "--no-rebind", endpoint, endpoint]
    assert seen[2][0] == ["reverse", "--remove", endpoint]


@pytest.mark.parametrize("destination", ["same", "different"])
def test_reverse_existing_mapping_prevents_proxy_mutation(monkeypatch, tmp_path, destination):
    _set_capabilities(monkeypatch)
    calls = _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_adb_reverse", _REAL_ADB_REVERSE)
    endpoint = f"tcp:{capture._PROXY_PORT}"
    original = {endpoint: endpoint if destination == "same" else "tcp:12345"}
    rows = original.copy()

    def fake_adb(extra, serial=None):
        if extra[0] == "reverse":
            calls["adb"].append(extra)
            if extra[1] == "--no-rebind":
                return False
            rows.clear()
        return True

    monkeypatch.setattr(capture, "_adb", fake_adb)
    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert calls["adb"] == [["reverse", "--no-rebind", endpoint, endpoint]]
    assert rows == original


@pytest.mark.parametrize(("raw", "status"), [
    (None, "unverified"), ("unexpected", "unverified"),
    ("UsbFfs tcp:8080 tcp:12345", "external_preserved"), ("", "removed"),
])
def test_reverse_readback_never_removes_nonowned_rule(monkeypatch, raw, status):
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: raw)
    monkeypatch.setattr(capture, "_adb", lambda *a, **k: pytest.fail("unexpected removal"))
    assert capture._adb_remove_reverse("device") == status


def test_reverse_remove_failure_remains_unverified(monkeypatch):
    endpoint = f"tcp:{capture._PROXY_PORT}"
    monkeypatch.setattr(capture, "_adb_capture", lambda *a, **k: f"UsbFfs {endpoint} {endpoint}")
    monkeypatch.setattr(capture, "_adb", lambda *a, **k: False)
    assert capture._adb_remove_reverse("device") == "unverified"


def test_adb_set_proxy_requires_readback_confirmation(monkeypatch):
    """★ P1(#9)：settings put 返回成功但读回未生效 → root 兜底；仍未确认 → 返回 False（明确降级，
    不谎称 MITM 就绪）。读回确认目标值才 True。"""
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: True)  # put 总返回 0
    root_calls: list = []
    monkeypatch.setattr(
        capture.provision, "_adb_root_shell",
        lambda cmd, serial=None: (root_calls.append(cmd), True)[1],
    )
    target = f"{capture._PROXY_HOST}:{capture._PROXY_PORT}"

    # 1) 读回始终 "null"（未生效）→ 走 root 兜底、仍未确认 → False
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: "null")
    assert capture._adb_set_proxy("emulator-5554") is False
    assert any("settings put global http_proxy" in c for c in root_calls)  # root 兜底被调

    # 2) 读回确认目标值 → True（且不需 root 兜底）
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: target + "\n")
    assert capture._adb_set_proxy("emulator-5554") is True


@pytest.mark.parametrize("companion", [None, "proxy.example.test", " "])
def test_adb_set_proxy_does_not_retry_over_unknown_or_external_settings(monkeypatch, companion):
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: True)
    monkeypatch.setattr(
        capture, "_adb_capture",
        lambda extra, serial=None: companion if extra[-1] == "global_http_proxy_host" else "null",
    )
    monkeypatch.setattr(
        capture.provision, "_adb_root_shell", lambda *a, **k: pytest.fail("unsafe repeat write"),
    )
    receipt = capture._ProxyWriteReceipt()
    assert not capture._adb_set_proxy("device", receipt=receipt)
    assert receipt.acknowledged


def test_device_frida_version_uses_dash_s(monkeypatch):
    """_device_frida_version 带 serial → adb argv 含 -s <serial>。"""
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")
    captured: dict[str, list[str]] = {}

    class _CP:
        returncode = 0
        stdout = "16.5.9\n"
        stderr = ""

    monkeypatch.setattr(capture.subprocess, "run", lambda args, **k: (captured.__setitem__("args", list(args)), _CP())[1])
    capture._device_frida_version("emulator-5554")
    assert "-s" in captured["args"] and "emulator-5554" in captured["args"]


def test_start_frida_unpinning_uses_dash_d_when_serial(monkeypatch, tmp_path):
    """_start_frida_unpinning 带 serial → frida 用 -D <serial>（不用 -U）；None → 用 -U。"""
    monkeypatch.setattr(capture.tools, "frida_invocation", lambda tool: ["frida"])
    monkeypatch.setattr(capture.provision, "host_frida_version", lambda: "17.0.0")
    captured: dict[str, list[str]] = {}

    class _FakePopen:
        def __init__(self, args, **kwargs):
            captured["args"] = list(args)

    monkeypatch.setattr(capture.subprocess, "Popen", _FakePopen)

    capture._start_frida_unpinning("com.x.y", tmp_path, serial="emulator-5554")
    assert "-D" in captured["args"]
    assert "emulator-5554" in captured["args"]
    assert "-U" not in captured["args"]

    capture._start_frida_unpinning("com.x.y", tmp_path)  # serial=None → -U（向后兼容）
    assert "-U" in captured["args"]
    assert "-D" not in captured["args"]


def test_start_frida_session_uses_get_device_when_serial(monkeypatch):
    """_start_frida_session 带 serial → 走 frida.get_device(serial)（即 -D 等价）；None → get_usb_device。"""
    import sys
    import types

    seen: dict[str, Any] = {}

    class _FakeScript:
        def __init__(self, source: str) -> None:
            pass

        def on(self, name: str, cb: Any) -> None:
            pass

        def load(self) -> None:
            pass

    class _FakeSession:
        def create_script(self, source: str) -> _FakeScript:
            return _FakeScript(source)

        def detach(self) -> None:
            pass

    class _FakeDevice:
        def spawn(self, argv: Any) -> int:
            return 1

        def attach(self, pid: int) -> _FakeSession:
            return _FakeSession()

        def resume(self, pid: int) -> None:
            pass

        def kill(self, pid: int) -> None:
            pass

    fake_frida = types.SimpleNamespace(
        get_usb_device=lambda timeout=None: (seen.__setitem__("via", "usb"), _FakeDevice())[1],
        get_device=lambda serial, timeout=None: (seen.__setitem__("via", ("device", serial)), _FakeDevice())[1],
    )
    monkeypatch.setitem(sys.modules, "frida", fake_frida)

    capture._start_frida_session("com.x", [], serial="emulator-5554")
    assert seen["via"] == ("device", "emulator-5554")

    seen.clear()
    capture._start_frida_session("com.x", [])  # serial=None → USB（向后兼容）
    assert seen["via"] == "usb"


def test_capture_run_threads_serial_to_adb_and_frida(monkeypatch, tmp_path):
    """端到端：capture.run(serial=...) → 所有 adb 代理/reverse 与 frida 注入收到该 serial。"""
    _set_capabilities(monkeypatch)
    calls = _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    # 覆写为记录 serial 的桩（_stub_orchestration 的 adb 桩不带 serial）。
    seen: dict[str, Any] = {"reverse": None, "proxy": None, "frida_serial": None, "session_serial": "MISSING"}
    monkeypatch.setattr(capture, "_adb_reverse", lambda serial=None: seen.__setitem__("reverse", serial) or True)
    monkeypatch.setattr(capture, "_adb_set_proxy", lambda serial=None, **_kw: seen.__setitem__("proxy", serial) or True)
    monkeypatch.setattr(capture, "_adb_clear_proxy", lambda serial=None: None)
    monkeypatch.setattr(capture, "_adb_remove_reverse", lambda serial=None: None)
    monkeypatch.setattr(
        capture,
        "_start_frida_unpinning",
        lambda package, out_path, serial=None: seen.__setitem__("frida_serial", serial) or _FakeProc(),
    )

    def _fake_session(package, sink, jsbridge_sink=None, api_sink=None, antidetect_sink=None,
                      credential_sink=None, sqlcipher_sink=None, clipboard_sink=None,
                      remote_control_sink=None, serial=None, **_frida_kw):
        seen["session_serial"] = serial
        return None, None  # 回退 subprocess 路径

    monkeypatch.setattr(capture, "_start_frida_session", _fake_session)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda pkg, op, sink, serial=None: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda pkg, op, ev, serial=None, **_k: None)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1, serial="emulator-5554")
    assert result["status"] == STATUS_DONE
    assert seen["reverse"] == "emulator-5554"
    assert seen["proxy"] == "emulator-5554"
    assert seen["session_serial"] == "emulator-5554"
    assert seen["frida_serial"] == "emulator-5554"
    # 默认 calls 桩未被用到（被覆写），仅确保 run 跑通。
    assert calls["waited"] is True


def test_is_noise_host_matching():
    pats = (".pool.ntp.org", "connectivitycheck.gstatic.com", ".mumu.com")
    assert capture._is_noise_host("a.pool.ntp.org", pats) is True  # 后缀
    assert capture._is_noise_host("pool.ntp.org", pats) is True  # 后缀含自身
    assert capture._is_noise_host("connectivitycheck.gstatic.com", pats) is True  # 精确
    assert capture._is_noise_host("update.mumu.com", pats) is True
    assert capture._is_noise_host("gw.synthetic-c2a.vip", pats) is False  # 真涉诈域名不误杀
    assert capture._is_noise_host("maps.googleapis.com", pats) is False  # app SDK 不误杀
    assert capture._is_noise_host("", pats) is False


def test_mumu_netease_domain_is_noise():
    """MuMu（网易）走 163 域名的自身流量（store-api.mumu.163.com）算噪音；合法 163.com 不误杀。

    回归锁：真机实测中 MuMu 模拟器自身的 store-api.mumu.163.com（及其实连 IP）被误判成被分析
    app 的 C2·实连。读真实 capture_noise.yaml，断言已被过滤、且 mail.163.com 这类合法域名不连坐。
    """
    pats = capture._load_noise_patterns()  # 读真实 rules/capture_noise.yaml
    assert capture._is_noise_host("store-api.mumu.163.com", pats) is True
    assert capture._is_noise_host("update.mumu.163.com", pats) is True
    assert capture._is_noise_host("mail.163.com", pats) is False  # 合法网易域名不误杀
    assert capture._is_noise_host("163.com", pats) is False


def test_cleanup_diag_removes_empty_keeps_nonempty(tmp_path):
    """成功抓包后：.diag/ 下的空 stderr 日志删掉、非空的保留（供排障）。"""
    diag = tmp_path / ".diag"
    diag.mkdir()
    (diag / "mitmdump.stderr.log").write_bytes(b"")  # 空 → 删
    (diag / "frida.stderr.log").write_bytes(b"boom")  # 非空 → 留
    capture._cleanup_diag(tmp_path)
    assert not (diag / "mitmdump.stderr.log").exists()
    assert (diag / "frida.stderr.log").exists()


def test_cleanup_diag_removes_empty_dir(tmp_path):
    """.diag/ 全空 → 连目录一起删（不在主输出目录留杂物）。"""
    diag = tmp_path / ".diag"
    diag.mkdir()
    (diag / "mitmdump.stderr.log").write_bytes(b"")
    capture._cleanup_diag(tmp_path)
    assert not diag.exists()


def test_cleanup_diag_no_diag_is_noop(tmp_path):
    """无 .diag 目录 → no-op，不抛。"""
    capture._cleanup_diag(tmp_path)  # 不抛即通过


def test_parse_flows_filters_emulator_noise(monkeypatch, tmp_path):
    """模拟器/系统自身流量（连通性检测/授时/模拟器遥测）→ 整条跳过，不入运行时端点。"""
    monkeypatch.setattr(capture, "_NOISE_PATTERNS_CACHE", None)  # 重置进程内缓存
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    flows = [
        _FakeFlowWithConn(  # 噪音：连通性检测
            _FakeRequest("http://connectivitycheck.gstatic.com/generate_204", "connectivitycheck.gstatic.com", "http"),
            _FakeServerConn(("198.51.100.15", 80)),
        ),
        _FakeFlowWithConn(  # 噪音：MuMu 遥测
            _FakeRequest("https://log.mumu.com/report", "log.mumu.com", "https"),
            _FakeServerConn(("1.2.3.4", 443)),
        ),
        _FakeFlowWithConn(  # 真涉诈端点
            _FakeRequest("https://gw.synthetic-c2a.vip/cfg", "gw.synthetic-c2a.vip", "https"),
            _FakeServerConn(("203.0.113.9", 443)),
        ),
    ]
    fake_io = type("io", (), {"FlowReader": staticmethod(lambda fh: type("R", (), {"stream": lambda self: iter(flows)})())})
    fake_http = type("http", (), {"HTTPFlow": _FakeFlowWithConn})

    import sys

    monkeypatch.setitem(sys.modules, "mitmproxy", type("m", (), {}))
    monkeypatch.setitem(sys.modules, "mitmproxy.io", fake_io)
    monkeypatch.setitem(sys.modules, "mitmproxy.http", fake_http)

    values = {ep.value for ep in capture._parse_flows(flows_file)}
    # 真涉诈域名 + 其实连 IP 保留
    assert "gw.synthetic-c2a.vip" in values
    assert "203.0.113.9" in values
    # 噪音 host / url / 其 IP 全被滤掉
    assert "connectivitycheck.gstatic.com" not in values
    assert "log.mumu.com" not in values
    assert "198.51.100.15" not in values  # 噪音流的实连 IP 也不入
    assert "1.2.3.4" not in values


def test_load_noise_patterns_rule_override(monkeypatch):
    """rules/capture_noise.yaml 给了 noise_hosts 即整体覆盖内置兜底。"""
    monkeypatch.setattr(capture, "_NOISE_PATTERNS_CACHE", None)
    from fxapk.core import registry

    monkeypatch.setattr(registry, "load_rules", lambda name: {"noise_hosts": ["evil-noise.test"]})
    pats = capture._load_noise_patterns()
    assert "evil-noise.test" in pats
    assert ".mumu.com" not in pats  # 规则覆盖了兜底


def test_load_noise_patterns_fallback_on_bad_rules(monkeypatch):
    monkeypatch.setattr(capture, "_NOISE_PATTERNS_CACHE", None)
    from fxapk.core import registry

    monkeypatch.setattr(registry, "load_rules", lambda name: "garbage")
    pats = capture._load_noise_patterns()
    assert ".mumu.com" in pats  # 坏规则 → 用内置兜底


# ---------------------------------------------------------------------------
# Dead-Drop：明文配置响应保留通道（_message_from_flow 白名单 + 限大小 + 剔噪声）
#
# 二段式 dead-drop：app 先打伪装的「命令域名」，回包**明文 JSON 配置**里才带真实交易/后台
# 域名（rest.apizza.net→acedealex.xyz 模式）。现有 _parse_messages 只留 {data,timestamp}
# 加密信封，明文配置回包会被丢弃 → merge 无米下锅。本节锁定新增的明文响应保留通道。
# ---------------------------------------------------------------------------


class _DDReq:
    """带 pretty_host/pretty_url 的请求替身（dead-drop 用，需 host 做"新域名"判定）。"""

    def __init__(self, url: str, host: str, body: str = "") -> None:
        self.pretty_url = url
        self.url = url
        self.pretty_host = host
        self.host = host
        self.text = body
        self.content = body.encode("utf-8")


def _dd_flow(req: _DDReq, resp_body: str) -> _FakeFullFlow:
    return _FakeFullFlow(req, _FakeMessage(resp_body))


def test_parse_messages_retains_config_path_plaintext(monkeypatch, tmp_path):
    """请求 URL 命中 config 类路径（webConfig）→ 即便回包是明文（非信封）也保留响应体。"""
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    req = _DDReq("https://rest.apizza.net/api/webConfig", "rest.apizza.net")
    resp = '{"home":"https://acedealex.xyz","name":"ACE"}'
    _inject_fake_mitmproxy(monkeypatch, [_dd_flow(req, resp)])

    msgs = capture._parse_messages(flows_file)
    assert len(msgs) == 1
    assert msgs[0]["url"] == "https://rest.apizza.net/api/webConfig"
    assert "acedealex.xyz" in msgs[0]["response_body"]
    assert msgs[0].get("kind") == "config"  # 标为明文配置保留通道


def test_parse_messages_retains_response_with_new_domain(monkeypatch, tmp_path):
    """回包 JSON 里出现与请求 host 不同的新域名 → 即便路径不命中白名单也保留（dead-drop 浮出）。"""
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    req = _DDReq("https://cmd.example-record.cn/api/profile", "cmd.example-record.cn")
    resp = '{"backend":"https://evil-c2.shop/in","ok":1}'  # 新域名 evil-c2.shop
    _inject_fake_mitmproxy(monkeypatch, [_dd_flow(req, resp)])

    msgs = capture._parse_messages(flows_file)
    assert len(msgs) == 1
    assert "evil-c2.shop" in msgs[0]["response_body"]


def test_parse_messages_skips_plaintext_same_host_no_new_domain(monkeypatch, tmp_path):
    """普通明文回包（路径不命中白名单、且无新域名）→ 不保留（不把全部流量塞进报告）。"""
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    req = _DDReq("https://api.normal-biz.cn/user/list", "api.normal-biz.cn")
    resp = '{"items":[1,2,3],"self":"https://api.normal-biz.cn/x"}'  # 只引用自身 host
    _inject_fake_mitmproxy(monkeypatch, [_dd_flow(req, resp)])

    assert capture._parse_messages(flows_file) == []


def test_parse_messages_config_response_size_capped(monkeypatch, tmp_path):
    """明文配置响应超 _MAX_CONFIG_BODY_BYTES（32KB）→ 不保留（隐私 + 防大段明文落盘）。"""
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    req = _DDReq("https://rest.apizza.net/api/config", "rest.apizza.net")
    # 构造超大明文（含新域名也不留：超限优先）。
    big = '{"home":"https://acedealex.xyz","pad":"' + ("A" * (40 * 1024)) + '"}'
    _inject_fake_mitmproxy(monkeypatch, [_dd_flow(req, big)])

    assert capture._parse_messages(flows_file) == []


def test_parse_messages_skips_cdn_host_response(monkeypatch, tmp_path):
    """命中 config 路径但请求 host 是已知 CDN/基础设施（myqcloud）→ 不保留（剔噪声 host）。"""
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    req = _DDReq("https://res.myqcloud.com/getH5/config", "res.myqcloud.com")
    resp = '{"url":"https://cdn.other-infra.aliyuncs.com/a"}'
    _inject_fake_mitmproxy(monkeypatch, [_dd_flow(req, resp)])

    assert capture._parse_messages(flows_file) == []


def test_parse_messages_config_channel_does_not_break_envelope(monkeypatch, tmp_path):
    """新增明文通道不影响现有信封保留：同时含信封流 + 配置流 → 两条都在，信封无 kind 标记。"""
    flows_file = tmp_path / "flows.mitm"
    flows_file.write_bytes(b"\x00data")

    env_req = _DDReq("https://api.fraud-gw.cn/post", "api.fraud-gw.cn",
                     body='{"data":"abc","timestamp":1}')
    env_flow = _dd_flow(env_req, '{"data":"def","timestamp":2}')

    cfg_req = _DDReq("https://rest.apizza.net/api/webConfig", "rest.apizza.net")
    cfg_flow = _dd_flow(cfg_req, '{"home":"https://acedealex.xyz"}')

    _inject_fake_mitmproxy(monkeypatch, [env_flow, cfg_flow])
    msgs = capture._parse_messages(flows_file)
    assert len(msgs) == 2
    by_url = {m["url"]: m for m in msgs}
    # 信封流仍保留、且不带 config 标记（沿用旧契约）。
    assert by_url["https://api.fraud-gw.cn/post"].get("kind") != "config"
    # 配置流标 config。
    assert by_url["https://rest.apizza.net/api/webConfig"].get("kind") == "config"


# ---------------------------------------------------------------------------
# 组 C：capture 引擎闭环——消费 CaptureDecision 驱动行为
# （liveness / 秒退熔断 / 时间盒预算 / floor 自动化 / 事件通道表）
# 全 mock，禁止依赖真机；真机点需另行验证（见模块 TODO(real-device)）。
# ---------------------------------------------------------------------------

# --- 消费 decide_capture：capture.run(report=...) 让决策真正驱动引擎 ----------


def test_run_consumes_decide_capture_from_report(monkeypatch, tmp_path):
    """capture.run(report=...) → _capture 收到由 decide_capture(report) 产出的决策。"""
    _set_capabilities(monkeypatch)
    seen: dict[str, Any] = {}

    def _spy_capture(package, out_path, duration, serial=None, *, decision=None, mitm=True, floor=True, frida=True, capabilities_plan=None, **_kw):
        seen["decision"] = decision
        return capture.empty_result(STATUS_DONE, "ok")

    monkeypatch.setattr(capture, "_capture", _spy_capture)

    # 加固样本 → decide_capture 应把秒退阈值降到 2。
    report = {"findings": [{"id": "PACK-DETECTED", "category": "packing"}]}
    capture.run("com.test.app", out_dir=str(tmp_path), duration=1, report=report)

    assert isinstance(seen["decision"], CaptureDecision)
    assert seen["decision"].frida_retreat_threshold == 2
    assert seen["decision"].floor_first is True


def test_run_defaults_decision_when_no_report(monkeypatch, tmp_path):
    """capture.run 不带 report → _capture 仍拿到默认决策（floor 优先、阈值 3、预算 3600）。"""
    _set_capabilities(monkeypatch)
    seen: dict[str, Any] = {}

    def _spy_capture(package, out_path, duration, serial=None, *, decision=None, mitm=True, floor=True, frida=True, capabilities_plan=None, **_kw):
        seen["decision"] = decision
        return capture.empty_result(STATUS_DONE, "ok")

    monkeypatch.setattr(capture, "_capture", _spy_capture)
    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    d = seen["decision"]
    assert isinstance(d, CaptureDecision)
    assert d.floor_first is True
    assert d.frida_retreat_threshold == 3
    assert d.total_budget_sec == 3600


# --- frida-core liveness：死进程降级、不假成功 -------------------------------


def test_session_liveness_dead_degrades_no_fake_success(monkeypatch, tmp_path):
    """frida-core 会话 resume 后检测到进程已死 → 像 subprocess 秒退一样降级：
    reason 点明 HTTPS 可能仅密文、不假成功（不静默当成功抓包）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)

    # 会话建立成功，但 liveness 检测判定进程已死。
    monkeypatch.setattr(
        capture, "_start_frida_session",
        lambda *a, **k: (object(), object()),
    )
    monkeypatch.setattr(capture, "_frida_session_alive", lambda session: False)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    # 抓包不被阻断（HTTP 仍可抓），但 reason 必须诚实降级。
    assert result["status"] == STATUS_DONE
    assert "密文" in result["reason"]
    pb = "\n".join(result["playbook"])
    assert "秒退" in pb or "注入失败" in pb or "会话已死" in pb


def test_session_liveness_alive_no_warning(monkeypatch, tmp_path):
    """frida-core 会话存活 → 无降级告警（正常完成文案）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(
        capture, "_start_frida_session", lambda *a, **k: (object(), object())
    )
    monkeypatch.setattr(capture, "_frida_session_alive", lambda session: True)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert result["status"] == STATUS_DONE
    assert "密文" not in result["reason"]
    assert "抓包完成" in result["reason"]


# --- 秒退熔断：秒退累计达阈值 → 弃 frida、退 floor -----------------------------


def test_frida_retreat_threshold_reached_falls_to_floor(monkeypatch, tmp_path):
    """frida 反复秒退累计达 decision.frida_retreat_threshold → 弃 frida、退 floor 保底。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)

    attempts = {"n": 0}

    def _always_dead_session(*a, **k):
        attempts["n"] += 1
        return object(), object()

    monkeypatch.setattr(capture, "_start_frida_session", _always_dead_session)
    monkeypatch.setattr(capture, "_frida_session_alive", lambda session: False)

    floor = {"started": False}
    monkeypatch.setattr(
        capture, "_start_floor_pcap",
        lambda package, out_path, serial=None, **_kw: floor.__setitem__("started", True) or object(),
    )
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda handle, out_path: None)

    # 加固样本阈值=2 → 秒退累计 2 次即退 floor。
    report = {"findings": [{"id": "PACK-DETECTED"}]}
    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1, report=report)

    assert result["status"] == STATUS_DONE
    # 秒退累计恰好到阈值（2 次），不无限重试。
    assert attempts["n"] == 2
    # 退 floor：带外 pcap 保底被启动。
    assert floor["started"] is True
    pb = "\n".join(result["playbook"])
    assert "floor" in pb.lower() or "带外" in pb or "保底" in pb
    # ★P0-c：秒退事实必须落盘——编排层据它判「第一遍是不是被反 frida 顶回来了、要不要跑旁路轮」。
    #   只断言默认值不够（硬编码 False/0 也能过），这里验真实秒退后的 True/次数。
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert payload["capture_signals"]["frida_retreated"] is True
    assert payload["capture_signals"]["frida_retreat_count"] == 2


def test_retreat_does_not_retry_subprocess_frida(monkeypatch, tmp_path):
    """★ 回归（codex review P2）：秒退达阈值退 floor 后，不得再起 subprocess frida
    （_start_frida_unpinning）——否则反检测样本上又多磕一次 frida，重复失败 + 拖时间。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_start_frida_session", lambda *a, **k: (object(), object()))
    monkeypatch.setattr(capture, "_frida_session_alive", lambda session: False)  # 每次都秒退
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())  # floor 真起来了
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: None)

    unpin_calls = {"n": 0}

    def _spy_unpin(package, out_path, serial=None):
        unpin_calls["n"] += 1
        return None

    monkeypatch.setattr(capture, "_start_frida_unpinning", _spy_unpin)

    report = {"findings": [{"id": "PACK-DETECTED"}]}  # 阈值=2
    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1, report=report)

    assert result["status"] == STATUS_DONE
    assert unpin_calls["n"] == 0  # ★floor 真起来 → 退 floor 后不回退 subprocess frida


def test_retreat_with_floor_unavailable_keeps_subprocess_frida(monkeypatch, tmp_path):
    """★ 回归（codex review 复核 P2）：秒退退 floor 时若 floor 桩/设备侧不可用（handle=None），
    并没真退成 floor——此时不能连 subprocess frida 兜底也丢掉，否则 pinned HTTPS 只剩密文。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_start_frida_session", lambda *a, **k: (object(), object()))
    monkeypatch.setattr(capture, "_frida_session_alive", lambda session: False)  # 每次都秒退
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: None)  # floor 不可用（生产桩）
    monkeypatch.setattr(capture, "_stop_floor_pcap", lambda *a, **k: None)

    unpin_calls = {"n": 0}

    def _spy_unpin2(package, out_path, serial=None):
        unpin_calls["n"] += 1
        return None

    monkeypatch.setattr(capture, "_start_frida_unpinning", _spy_unpin2)

    report = {"findings": [{"id": "PACK-DETECTED"}]}  # 阈值=2
    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1, report=report)

    assert result["status"] == STATUS_DONE
    # ★floor 没真起来 → subprocess frida 兜底必须保留（不能被 retreated 跳过）。
    assert unpin_calls["n"] == 1


# --- 时间盒/总预算：超时交付已捕获部分 ---------------------------------------


def test_total_budget_exceeded_delivers_partial(monkeypatch, tmp_path):
    """采集总耗时超 decision.total_budget_sec → 交付已捕获部分并标 budget_exceeded。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)

    # 假单调时钟：第一次读=0，之后每次读跳 +10000 秒（远超 3600 预算）。
    ticks = {"t": 0.0}

    def _fake_clock() -> float:
        v = ticks["t"]
        ticks["t"] += 10000.0
        return v

    monkeypatch.setattr(capture, "_monotonic", _fake_clock)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    # 仍交付（不无限磨），但报告标明预算超时。
    assert result["status"] == STATUS_DONE
    pb = "\n".join(result["playbook"])
    assert "预算" in pb or "budget" in pb.lower() or "超时" in pb
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert payload.get("budget_exceeded") is True


def test_within_budget_no_budget_flag(monkeypatch, tmp_path):
    """未超预算 → 报告不标 budget_exceeded（默认 False）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_monotonic", lambda: 0.0)  # 时间不推进

    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert payload.get("budget_exceeded") in (False, None)


# --- floor 自动化：floor_first 决策 → 设备侧起停带外 pcap 保底 -----------------


def test_floor_first_starts_and_stops_pcap(monkeypatch, tmp_path):
    """decision.floor_first=True → 起手先启带外 pcap 保底，收尾停之（真机部分封成可注入 runner）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)

    floor_calls: dict[str, Any] = {"started": False, "stopped": False, "handle": None}
    handle = object()

    def _start_floor(package, out_path, serial=None, **_kw):
        floor_calls["started"] = True
        return handle

    def _stop_floor(h, out_path):
        floor_calls["stopped"] = True
        floor_calls["handle"] = h

    monkeypatch.setattr(capture, "_start_floor_pcap", _start_floor)
    monkeypatch.setattr(capture, "_stop_floor_pcap", _stop_floor)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert result["status"] == STATUS_DONE
    assert floor_calls["started"] is True
    assert floor_calls["stopped"] is True
    assert floor_calls["handle"] is handle  # 起手拿的 handle 收尾被停


def test_floor_pcap_runner_failure_does_not_abort(monkeypatch, tmp_path):
    """floor pcap runner 起不来（返回 None / 抛）→ 不阻断抓包（仍 done）。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: None)
    stopped = {"called": False}
    monkeypatch.setattr(
        capture, "_stop_floor_pcap", lambda h, op: stopped.__setitem__("called", True)
    )

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert result["status"] == STATUS_DONE
    # handle 为 None → 不该调 stop（无可停）。
    assert stopped["called"] is False


# --- 事件通道表驱动：8 路通道用 CHANNELS 表 + 循环注册 ------------------------


def test_frida_session_channels_are_table_driven():
    """CHANNELS 表覆盖全部 8 路运行时事件通道（表驱动，替代 8 段重复 script.on）。"""
    names = {c[0] for c in capture.CHANNELS}
    assert names == {
        "jsbridge", "sensitive_api", "antidetect", "credential",
        "sqlcipher", "clipboard", "remote_control",
    }
    # 每行是 (name, msg_type, normalize) 三元组。
    for name, msg_type, normalize in capture.CHANNELS:
        assert isinstance(name, str) and isinstance(msg_type, str)
        assert callable(normalize)


def test_frida_session_registers_all_channels_via_table(monkeypatch):
    """会话路径按 CHANNELS 表逐路注册 on_message（crypto 主通道另计）。"""
    import sys
    import types

    on_calls: list[Any] = []

    class _FakeScript:
        def __init__(self, source: str) -> None:
            pass

        def on(self, name: str, cb: Any) -> None:
            on_calls.append(cb)

        def load(self) -> None:
            pass

    class _FakeSession:
        def create_script(self, source: str) -> _FakeScript:
            return _FakeScript(source)

        def detach(self) -> None:
            pass

    class _FakeDevice:
        def spawn(self, argv: Any) -> int:
            return 1

        def attach(self, pid: int) -> _FakeSession:
            return _FakeSession()

        def resume(self, pid: int) -> None:
            pass

        def kill(self, pid: int) -> None:
            pass

    monkeypatch.setitem(
        sys.modules, "frida",
        types.SimpleNamespace(get_usb_device=lambda timeout=None: _FakeDevice()),
    )
    # 8 个 sink 全给非 None → crypto 主通道 + 7 路表通道。
    sinks = [[] for _ in range(8)]
    capture._start_frida_session("com.x", *sinks)
    # 通道表之外还有两个固定处理器，逐个列明（别再用一个不透明的字面量数）：
    #   ① Frida 17+ 的 Java bridge 应答器（必须先于 script.load 注册）
    #   ② crypto 主通道
    _FIXED_HANDLERS = 2
    assert len(on_calls) == _FIXED_HANDLERS + len(capture.CHANNELS)


# ---------------------------------------------------------------------------
# ① floor 带外 pcap runner（设备侧 tcpdump 起停 + adb pull）——真机依赖全 mock，
#    root/su 复用 provision 的健壮处理；禁止依赖真机；真机点见模块 TODO(real-device)。
# ---------------------------------------------------------------------------


def test_find_device_tcpdump_command_v(monkeypatch):
    # command -v 命中 → 用 PATH 里的 "tcpdump"（经 provision._adb_root_shell 判定）。
    monkeypatch.setattr(
        capture.provision, "_adb_root_shell",
        lambda cmd, serial=None: "command -v tcpdump" in cmd,
    )
    assert capture._find_device_tcpdump(None) == "tcpdump"


def test_find_device_tcpdump_known_path(monkeypatch):
    monkeypatch.setattr(
        capture.provision, "_adb_root_shell",
        lambda cmd, serial=None: "test -x /system/xbin/tcpdump" in cmd,
    )
    assert capture._find_device_tcpdump(None) == "/system/xbin/tcpdump"


def test_find_device_tcpdump_absent(monkeypatch):
    monkeypatch.setattr(capture.provision, "_adb_root_shell", lambda cmd, serial=None: False)
    assert capture._find_device_tcpdump(None) is None


def test_push_tcpdump_from_env(monkeypatch, tmp_path):
    binf = tmp_path / "tcpdump"
    binf.write_bytes(b"\x7fELF-fake")
    monkeypatch.setenv(capture._TCPDUMP_ENV, str(binf))
    pushed: dict = {}

    def fake_adb(extra, serial=None):
        pushed["extra"] = extra
        return True

    monkeypatch.setattr(capture, "_adb", fake_adb)
    monkeypatch.setattr(capture.provision, "_adb_root_shell", lambda cmd, serial=None: True)
    assert capture._push_tcpdump(None) == capture._TCPDUMP_REMOTE
    assert pushed["extra"][0] == "push" and str(binf) in pushed["extra"]


def test_push_tcpdump_none_without_env(monkeypatch):
    monkeypatch.delenv(capture._TCPDUMP_ENV, raising=False)
    assert capture._push_tcpdump(None) is None


def test_start_floor_pcap_launches_detached_tcpdump(monkeypatch, tmp_path):
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(capture, "_find_device_tcpdump", lambda serial: "/system/xbin/tcpdump")
    launched: dict = {}

    def fake_root_shell(cmd, serial=None):
        launched["cmd"] = cmd
        return True

    monkeypatch.setattr(capture.provision, "_adb_root_shell", fake_root_shell)

    handle = capture._start_floor_pcap("com.x", tmp_path, serial="dev1")
    assert handle is not None
    assert handle.remote_path == capture._FLOOR_REMOTE_PCAP
    assert handle.pid_path == capture._FLOOR_PID_PATH and handle.serial == "dev1"
    # 后台起 tcpdump（nohup + &）+ PID 写文件；root 由 provision._adb_root_shell 兜底。
    cmd = launched["cmd"]
    assert "nohup" in cmd and "tcpdump" in cmd and capture._FLOOR_REMOTE_PCAP in cmd
    assert f"echo $! > {capture._FLOOR_PID_PATH}" in cmd
    # ★ codex review P1:强制真 root（非 root 退出，逼 _adb_root_shell 走 su）+ 起后验活（tcpdump 秒退→失败）。
    assert 'id -u' in cmd and "|| exit 1" in cmd
    assert "kill -0" in cmd


def test_start_floor_pcap_pass_tag_isolates_device_paths(monkeypatch, tmp_path):
    """★★证据防丢（P0-c）：pass_tag 必须让**设备侧** pcap/pid 路径按 pass 区分。

    _stop_floor_pcap 承诺「pull 失败时保留远端那份供手动重拉」；若两遍共用固定远端路径，
    第二遍起手的 rm -f 会删掉第一遍特意保留的原始证据（不可恢复）。
    把 capture 里加后缀的那两行还原成裸常量，本测试必红。
    """
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(capture, "_find_device_tcpdump", lambda serial: "/system/xbin/tcpdump")
    launched: dict = {}
    monkeypatch.setattr(
        capture.provision, "_adb_root_shell",
        lambda cmd, serial=None: (launched.__setitem__("cmd", cmd), True)[1],
    )

    h1 = capture._start_floor_pcap("com.x", tmp_path, pass_tag="pass1")
    cmd1 = launched["cmd"]
    h2 = capture._start_floor_pcap("com.x", tmp_path, pass_tag="pass2")
    cmd2 = launched["cmd"]

    assert h1 is not None and h2 is not None
    # 两遍的设备侧 pcap / pid 路径都必须不同——否则第二遍的 rm -f 会删掉第一遍保留的证据
    assert h1.remote_path != h2.remote_path, "设备侧 pcap 路径必须按 pass 区分"
    assert h1.pid_path != h2.pid_path, "设备侧 pid 路径必须按 pass 区分"
    assert h1.remote_path.endswith(".pass1") and h2.remote_path.endswith(".pass2")
    # 起手的 rm -f 只能清自己那份，绝不能碰另一遍的
    assert h1.remote_path not in cmd2, "第二遍的启动命令不得触及第一遍的设备侧 pcap"
    assert h2.remote_path in cmd2 and h1.remote_path in cmd1
    # 不传 pass_tag 时沿用原路径（向后兼容：单遍调用/既有测试）
    h0 = capture._start_floor_pcap("com.x", tmp_path)
    assert h0 is not None and h0.remote_path == capture._FLOOR_REMOTE_PCAP


def test_start_floor_pcap_none_when_no_root(monkeypatch, tmp_path):
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(capture, "_find_device_tcpdump", lambda serial: "tcpdump")
    # 起后台 tcpdump 失败（无可用 root）→ None。
    monkeypatch.setattr(capture.provision, "_adb_root_shell", lambda cmd, serial=None: False)
    assert capture._start_floor_pcap("com.x", tmp_path) is None


def test_start_floor_pcap_pushes_when_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(capture, "_find_device_tcpdump", lambda serial: None)  # 设备无 tcpdump
    monkeypatch.setattr(capture, "_push_tcpdump", lambda serial: capture._TCPDUMP_REMOTE)  # push 成功
    launched: dict = {}
    monkeypatch.setattr(
        capture.provision, "_adb_root_shell",
        lambda cmd, serial=None: (launched.__setitem__("cmd", cmd), True)[1],
    )
    handle = capture._start_floor_pcap("com.x", tmp_path)
    assert handle is not None
    assert capture._TCPDUMP_REMOTE in launched["cmd"]  # 用 push 上去的 tcpdump


def test_start_floor_pcap_none_without_tcpdump_or_push(monkeypatch, tmp_path):
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(capture, "_find_device_tcpdump", lambda serial: None)
    monkeypatch.setattr(capture, "_push_tcpdump", lambda serial: None)
    assert capture._start_floor_pcap("com.x", tmp_path) is None


def test_start_floor_pcap_never_raises(monkeypatch, tmp_path):
    def boom():
        raise RuntimeError("boom")

    monkeypatch.setattr(capture.tools, "adb_path", boom)
    assert capture._start_floor_pcap("com.x", tmp_path) is None  # 降级，不炸主流程


def test_stop_floor_pcap_kills_by_pid_pulls_and_cleans(monkeypatch, tmp_path):
    monkeypatch.setattr(capture, "_wait", lambda *a, **k: None)
    root_cmds: list = []

    def fake_root_shell(cmd, serial=None):
        root_cmds.append(cmd)
        return True

    monkeypatch.setattr(capture.provision, "_adb_root_shell", fake_root_shell)

    def fake_adb(extra, serial=None):
        if extra and extra[0] == "pull":
            Path(extra[2]).write_bytes(b"\xa1\xb2\xc3\xd4" + b"\x00" * 40)  # 落个最小 pcap
        return True

    monkeypatch.setattr(capture, "_adb", fake_adb)

    handle = capture._FloorPcap(
        remote_path="/data/local/tmp/x.pcap", pid_path="/data/local/tmp/x.pid", serial=None
    )
    out = capture._stop_floor_pcap(handle, tmp_path)

    assert out is not None
    assert out == tmp_path / capture._FLOOR_LOCAL_NAME
    assert out.is_file()
    # 按 PID 精确 SIGINT（root）、pkill 兜底；收尾清 pcap + pidfile。
    assert any("kill -INT $(cat /data/local/tmp/x.pid" in c for c in root_cmds)
    assert any("rm -f /data/local/tmp/x.pcap /data/local/tmp/x.pid" in c for c in root_cmds)
    # ★ codex 复测:kill 命令前置 root 守卫,非 root adb shell 直接退出(不打印 pkill Operation not permitted)。
    kill_cmd = next(c for c in root_cmds if "kill -INT" in c)
    assert 'id -u' in kill_cmd and "|| exit 1" in kill_cmd


def test_stop_floor_pcap_none_on_pull_fail(monkeypatch, tmp_path):
    monkeypatch.setattr(capture, "_wait", lambda *a, **k: None)
    monkeypatch.setattr(capture.provision, "_adb_root_shell", lambda cmd, serial=None: True)
    # pull 失败（返回 False）→ 无本地文件 → None，且不抛。
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: extra[0] != "pull")
    handle = capture._FloorPcap(
        remote_path="/data/local/tmp/x.pcap", pid_path="/data/local/tmp/x.pid", serial=None
    )
    assert capture._stop_floor_pcap(handle, tmp_path) is None


def test_stop_floor_pcap_pull_failure_preserves_remote_evidence(monkeypatch, tmp_path):
    """★ P0-3 证据防丢：pull 失败/本地无效时【绝不删除远端 pcap】——保留供手动重拉，只清 pidfile。"""
    monkeypatch.setattr(capture, "_wait", lambda *a, **k: None)
    root_cmds: list = []
    monkeypatch.setattr(
        capture.provision, "_adb_root_shell",
        lambda cmd, serial=None: (root_cmds.append(cmd), True)[1],
    )
    # pull 始终失败（不写本地文件）。
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: extra[0] != "pull")
    handle = capture._FloorPcap(
        remote_path="/data/local/tmp/x.pcap", pid_path="/data/local/tmp/x.pid", serial=None
    )
    assert capture._stop_floor_pcap(handle, tmp_path) is None
    rm_cmds = [c for c in root_cmds if c.startswith("rm -f")]
    assert not any("x.pcap" in c for c in rm_cmds)  # 远端 pcap 未被删除
    assert any("x.pid" in c for c in rm_cmds)  # 仅清 pidfile


def test_stop_floor_pcap_empty_local_not_deleted(monkeypatch, tmp_path):
    """★ P0-3：pull 返回成功但落地 0 字节/坏 magic（MITM 空/半截）→ 视为无效、保留远端、返回 None。"""
    monkeypatch.setattr(capture, "_wait", lambda *a, **k: None)
    root_cmds: list = []
    monkeypatch.setattr(
        capture.provision, "_adb_root_shell",
        lambda cmd, serial=None: (root_cmds.append(cmd), True)[1],
    )

    def fake_adb(extra, serial=None):
        if extra and extra[0] == "pull":
            Path(extra[2]).write_bytes(b"")  # 0 字节
        return True

    monkeypatch.setattr(capture, "_adb", fake_adb)
    handle = capture._FloorPcap(
        remote_path="/data/local/tmp/x.pcap", pid_path="/data/local/tmp/x.pid", serial=None
    )
    assert capture._stop_floor_pcap(handle, tmp_path) is None
    assert not any("x.pcap" in c for c in root_cmds if c.startswith("rm -f"))


def test_stop_floor_pcap_stale_local_not_treated_as_success(monkeypatch, tmp_path):
    """★ 复审#4：本地已有上一轮有效 floor.pcap，本轮 adb pull 失败（不覆盖）→ 不当本轮成功、
    绝不删远端证据（改前：拉到固定 floor.pcap，旧文件校验通过被误判成功并删远端）。"""
    monkeypatch.setattr(capture, "_wait", lambda *a, **k: None)
    root_cmds: list = []
    monkeypatch.setattr(
        capture.provision, "_adb_root_shell",
        lambda cmd, serial=None: (root_cmds.append(cmd), True)[1],
    )
    # 预置上一轮有效 floor.pcap（真 magic）。
    (tmp_path / capture._FLOOR_LOCAL_NAME).write_bytes(b"\xa1\xb2\xc3\xd4" + b"\x00" * 40)
    # 本轮 pull 全失败（不写 tmp 文件）。
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: extra[0] != "pull")
    handle = capture._FloorPcap(
        remote_path="/data/local/tmp/x.pcap", pid_path="/data/local/tmp/x.pid", serial=None
    )
    assert capture._stop_floor_pcap(handle, tmp_path) is None
    assert not any("x.pcap" in c for c in root_cmds if c.startswith("rm -f"))  # 远端未删


def test_floor_starts_before_proxy(monkeypatch, tmp_path):
    """★ 回归（codex review P2）：floor tcpdump 必须在设全局代理【之前】起手——否则遵守代理的
    app 连 127.0.0.1:8080，设备侧 tcpdump 只抓到 loopback 代理腿、拿不到真实后端 IP。"""
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    order: list = []
    monkeypatch.setattr(
        capture, "_start_floor_pcap", lambda *a, **k: (order.append("floor"), None)[1]
    )
    monkeypatch.setattr(
        capture, "_adb_set_proxy", lambda serial=None, **_kw: (order.append("proxy"), True)[1]
    )

    capture.run("com.x", out_dir=str(tmp_path), duration=1)

    assert "floor" in order and "proxy" in order
    assert order.index("floor") < order.index("proxy")  # floor 先于代理起手


def test_floor_pcap_auto_ingested_into_endpoints(monkeypatch, tmp_path):
    """★ floor.pcap 接入节点自动并入 runtime endpoints（mitm 0 端点时兜底）；域名侧 GMS/连通性
    噪音按名单折叠，IP 侧交下游 asn/infra 分级（此处验并入 + 域名噪音折叠）。"""
    from fxapk.core.models import Endpoint, Evidence

    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])  # mitm 0 端点（零产出）
    monkeypatch.setattr(capture, "_parse_messages", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_start_floor_pcap", lambda *a, **k: object())

    def fake_stop(handle, out_path):
        p = out_path / "floor.pcap"
        p.write_bytes(b"\xa1\xb2\xc3\xd4" + b"\x00" * 40)  # 存在即可（to_runtime_endpoints 被 mock）
        return p

    monkeypatch.setattr(capture, "_stop_floor_pcap", fake_stop)

    def _ev():
        return [Evidence(source="runtime-pcap", location="pcap", snippet="x")]

    floor_eps = [
        Endpoint(value="8.8.4.4", kind="ip", evidences=_ev()),
        Endpoint(value="evil-c2.example.com", kind="domain", evidences=_ev()),
        Endpoint(value="connectivitycheck.gstatic.com", kind="domain", evidences=_ev()),  # 噪音
    ]
    monkeypatch.setattr(capture.pcap_ingest, "parse_pcap", lambda p: object())
    def _fake_ingest(s, *, stats=None):
        # ★如实模拟生产签名：capture 会传 stats 收集「被排除的拦截节点」，
        #   替身若不接这个 kwarg，本测试就只是在验一个不存在的调用形态。
        if stats is not None:
            stats["intercept_excluded"] = ["203.0.113.77"]
            stats["no_payload_dropped"] = 0
        return floor_eps

    monkeypatch.setattr(capture.pcap_ingest, "to_runtime_endpoints", _fake_ingest)

    result = capture.run("com.x", out_dir=str(tmp_path), duration=1)

    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    vals = {e["value"] for e in payload["endpoints"]}
    assert "8.8.4.4" in vals  # IP 接入节点并入（噪音判定交下游 asn）
    assert "evil-c2.example.com" in vals  # 真 SNI 域名并入
    assert "connectivitycheck.gstatic.com" not in vals  # GMS/连通性噪音域名被折叠

    # ★接线锁：被当作反诈拦截节点排除的对端必须写进 playbook。那条排除直接判「无需调证」，
    #   是全仓降噪里唯一的例外通道，且命中与否取决于一份人工维护的常量名单——静默丢弃会让
    #   「名单收错、真后端被吞」永远发现不了。删掉 capture 里那段 playbook.append 即变红。
    playbook_text = "\n".join(str(x) for x in (result.get("playbook") or []))
    assert "203.0.113.77" in playbook_text, (
        f"被排除的拦截节点没有出现在 playbook 里：{playbook_text}"
    )
    assert "拦截" in playbook_text and "复核" in playbook_text
    # ★更要紧的是落进**持久产物**：playbook 只在 run() 的返回值里，转交 / 离线复审
    #   runtime_report.json 的人看不到。名单误收导致的端点消失必须能从产物里审计。
    #   第一版只断言了 playbook，恰好漏掉这一层（复审实跑指出）。
    exclusions = (payload.get("capture_signals") or {}).get("endpoint_exclusions") or {}
    assert exclusions.get("known_intercept_ips") == ["203.0.113.77"], (
        f"拦截节点排除没有落进 runtime_report.json 的 capture_signals：{exclusions}"
    )


# ---------------------------------------------------------------------------
# ★codex 真机 BUG3：Windows 中文/OneDrive 路径 adb pull 失败 → _adb_pull_to 经 ASCII 暂存中转
# ---------------------------------------------------------------------------
def test_path_is_ascii() -> None:
    assert capture._path_is_ascii(Path("C:/Users/sxl/out/floor.pcap")) is True
    assert capture._path_is_ascii(Path("C:/Users/sxl/样本案件/floor.pcap")) is False


def test_adb_pull_to_ascii_dest_direct(monkeypatch, tmp_path) -> None:
    """dest 纯 ASCII → 直接 pull 到 dest，不经暂存。"""
    calls: list[list[str]] = []

    def _fake_adb(extra, serial=None):
        calls.append(extra)
        Path(extra[2]).write_bytes(b"\xd4\xc3\xb2\xa1PCAP")
        return True

    monkeypatch.setattr(capture, "_adb", _fake_adb)
    dest = tmp_path / "floor.pcap"
    assert capture._adb_pull_to("/data/local/tmp/x.pcap", dest, "serial1") is True
    assert dest.read_bytes() == b"\xd4\xc3\xb2\xa1PCAP"
    assert calls == [["pull", "/data/local/tmp/x.pcap", str(dest)]]  # 直连 dest、无暂存


def test_adb_pull_to_non_ascii_dest_stages(monkeypatch, tmp_path) -> None:
    """dest 含非 ASCII（中文/OneDrive）→ adb 只拉到 ASCII 暂存路径，再 move 到最终 dest。"""
    targeted: list[str] = []

    def _fake_adb(extra, serial=None):
        targeted.append(extra[2])
        Path(extra[2]).write_bytes(b"PCAP")
        return True

    monkeypatch.setattr(capture, "_adb", _fake_adb)
    dest = tmp_path / "样本_案件" / "floor.pcap"  # 非 ASCII 目标目录
    assert capture._adb_pull_to("/data/local/tmp/x.pcap", dest, None) is True
    assert dest.read_bytes() == b"PCAP"  # 最终落在中文 dest
    # ★核心保证：adb 拉取的目标不是非 ASCII 的 dest，而是 ASCII 占位暂存路径
    assert targeted and targeted[0] != str(dest)
    assert Path(targeted[0]).name == "pulled.bin"


def test_adb_pull_to_failure_returns_false(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: False)
    dest = tmp_path / "样本案件" / "floor.pcap"
    assert capture._adb_pull_to("/data/local/tmp/x.pcap", dest, None) is False
    assert not dest.exists()  # 失败不污染/创建 dest


def test_ascii_staging_dir_uses_short_path_when_temp_non_ascii(monkeypatch, tmp_path) -> None:
    """★复审加固：%TEMP% 非 ASCII（中文 Windows 账户名）→ 用 8.3 短路径兜底取 ASCII 暂存目录。"""
    non_ascii = tmp_path / "用户临时"
    non_ascii.mkdir()
    ascii_short = tmp_path / "YHLS~1"
    ascii_short.mkdir()
    monkeypatch.setattr(capture.tempfile, "mkdtemp", lambda prefix="": str(non_ascii))
    monkeypatch.setattr(capture, "_short_path_if_ascii", lambda p: ascii_short)
    got = capture._ascii_staging_dir()
    assert got == ascii_short and capture._path_is_ascii(got)


def test_ascii_staging_dir_falls_back_with_warning_when_no_short_path(monkeypatch, tmp_path, caplog) -> None:
    """8.3 短路径不可得（卷禁用 8.3）→ 记一次告警后优雅回落原路径，不抛。"""
    non_ascii = tmp_path / "用户临时2"
    non_ascii.mkdir()
    monkeypatch.setattr(capture.tempfile, "mkdtemp", lambda prefix="": str(non_ascii))
    monkeypatch.setattr(capture, "_short_path_if_ascii", lambda p: None)
    with caplog.at_level(logging.WARNING, logger="fxapk.dynamic.capture"):
        got = capture._ascii_staging_dir()
    assert got == non_ascii  # 优雅回落、不抛
    assert any("无 8.3 短路径" in r.getMessage() for r in caplog.records)


def test_ascii_staging_dir_ascii_temp_passthrough(monkeypatch, tmp_path) -> None:
    """%TEMP% 本就 ASCII（主流场景）→ 直接用 mkdtemp 结果，不触发短路径逻辑。"""
    ascii_dir = tmp_path / "fxapk_pull_x"
    ascii_dir.mkdir()

    def _no_short(_p):  # 若被调用即失败——ASCII 路径不应触发短路径兜底
        raise AssertionError("ASCII 暂存不应调用 _short_path_if_ascii")

    monkeypatch.setattr(capture.tempfile, "mkdtemp", lambda prefix="": str(ascii_dir))
    monkeypatch.setattr(capture, "_short_path_if_ascii", _no_short)
    assert capture._ascii_staging_dir() == ascii_dir


def test_runtime_path_categories_classifies_business_and_login() -> None:
    """P0-2：运行时请求路径分类器——业务/登录段命中（含嵌套段），无关路径/前缀伪命中不采。"""
    f = capture._runtime_path_categories
    assert f("https://1.2.3.4/api/user/login") == ("/api/user/login", "/api/user/login")
    assert f("https://x/login") == (None, "/login")
    assert f("https://x/v1/pay/order") == ("/v1/pay/order", None)
    assert f("https://x/static/img.png") == (None, None)   # 无关路径不采
    assert f("https://x/myapi/x") == (None, None)           # /myapi 不误命中 api
    assert f("https://x/loginhelper") == (None, None)       # /loginhelper 不误命中 login
    assert f(None) == (None, None) and f("") == (None, None)


def test_runtime_path_categories_rejects_static_assets() -> None:
    """★复审 P1：静态资源文件名（app.js/login.png/app.apk/register.html）不得当业务/登录 API——
    否则落地页拉 SPA 包就把防红/共享前端误判成 origin_candidate 源站。"""
    f = capture._runtime_path_categories
    for u in ["https://x/app.js", "https://x/static/js/app.min.js", "https://x/css/app.css",
              "https://x/js/auth.min.js", "https://x/sso.css", "https://x/img/login.png",
              "https://x/download/app.apk", "https://x/assets/user.svg", "https://x/register.html",
              "https://x/pay.png"]:
        assert f(u) == (None, None), u
    # 动态脚本后缀仍认（.do/.php）
    assert f("https://x/login.do")[1] == "/login.do"
    assert f("https://x/api.php")[0] == "/api.php"


def test_runtime_path_categories_covers_common_forms() -> None:
    """★复审 P2：REST 复数 / 登录别名 / ;jsessinid 等常见真实形态不漏。"""
    f = capture._runtime_path_categories
    assert f("https://x/v2/orders/create")[0]     # REST 复数 orders
    assert f("https://x/users/sign_in")[1]        # Devise 复数+下划线
    assert f("https://x/signup")[1]               # signup 别名
    assert f("https://x/oauth2/token")[1]         # oauth2
    assert f("https://x/login;jsessionid=ABC")[1] == "/login;jsessionid=ABC"[:80] or f("https://x/login;jsessionid=ABC")[1]
    # 无 scheme（host 混入 path）不采
    assert f("1.2.3.4/login") == (None, None)


def test_collect_flow_endpoints_bare_ip_host_makes_ip_endpoint() -> None:
    """★复审 P1：app 直连裸 IP（host=IP）时须建 kind='ip' 端点承载路径，别被 host 分支收成 domain 丢弃。"""
    flow = SimpleNamespace(
        request=SimpleNamespace(pretty_url="https://198.51.100.32/api/user/login", url="https://198.51.100.32/api/user/login",
                                pretty_host="198.51.100.32", host="198.51.100.32", scheme="https"),
        server_conn=SimpleNamespace(peername=("198.51.100.32", 443)),
    )
    collector: dict = {}
    capture._collect_flow_endpoints(flow, "loc", collector)
    ep = collector["198.51.100.32"]
    assert ep.kind == "ip"  # 不是 domain
    assert "/api/user/login" in ep.enrichment["runtime"]["login_paths"]


def test_collect_flow_endpoints_records_response_and_peer_port() -> None:
    """★接线锁：闭环门控要的两项证据必须由这里写入，否则判据永远拿不到、桥接恒不成立。

    退回 _collect_flow_endpoints 的记录，`_mitm_has_response`/`_mitm_ip_ports` 读到的就是空——
    表现为「所有采集都判 partial」，而不是报错；单测门控层的用例自造 enrichment，挡不住这种死信号。
    """
    def _flow(*, response: object) -> SimpleNamespace:
        return SimpleNamespace(
            request=SimpleNamespace(pretty_url="https://api.x.com/v1/pay", url="https://api.x.com/v1/pay",
                                    pretty_host="api.x.com", host="api.x.com", scheme="https"),
            server_conn=SimpleNamespace(peername=("198.51.100.32", 8443)),
            response=response,
        )

    collector: dict = {}
    capture._collect_flow_endpoints(_flow(response=SimpleNamespace(status_code=200)), "loc", collector)
    ip_rt = collector["198.51.100.32"].enrichment["runtime"]
    assert ip_rt["mitm_response_seen"] is True
    assert ip_rt["mitm_peers"] == ["198.51.100.32:8443"], "端口必须留下：同 IP 不同服务不是同一端点"
    assert collector["api.x.com"].enrichment["runtime"]["mitm_response_seen"] is True

    # 请求发出去、后端没应 → 不得标成见过响应
    silent: dict = {}
    capture._collect_flow_endpoints(_flow(response=None), "loc", silent)
    assert "mitm_response_seen" not in silent["198.51.100.32"].enrichment["runtime"]
    assert silent["198.51.100.32"].enrichment["runtime"]["mitm_peers"] == ["198.51.100.32:8443"]
    assert not silent["api.x.com"].enrichment.get("runtime", {}).get("mitm_response_seen")

    # 同一端点跨多条流：只要有一条完成往返，就算见过响应
    mixed: dict = {}
    capture._collect_flow_endpoints(_flow(response=None), "loc", mixed)
    capture._collect_flow_endpoints(_flow(response=SimpleNamespace(status_code=200)), "loc", mixed)
    assert mixed["198.51.100.32"].enrichment["runtime"]["mitm_response_seen"] is True


def test_collect_flow_endpoints_accumulates_biz_login_paths_per_ip() -> None:
    """P0-2：同一实连 IP 跨多条流累积业务/登录路径进 runtime enrichment（供 origin_candidate）。"""
    def _flow(url, ip):
        return SimpleNamespace(
            request=SimpleNamespace(pretty_url=url, url=url, pretty_host="pay.x.com", host="pay.x.com", scheme="https"),
            server_conn=SimpleNamespace(peername=(ip, 443)),
        )
    collector: dict = {}
    capture._collect_flow_endpoints(_flow("https://pay.x.com/api/user/login", "1.2.3.4"), "loc", collector)
    capture._collect_flow_endpoints(_flow("https://pay.x.com/v1/pay/order", "1.2.3.4"), "loc", collector)
    rt = collector["1.2.3.4"].enrichment["runtime"]
    assert "/api/user/login" in rt["login_paths"]
    assert set(rt["business_api_paths"]) == {"/api/user/login", "/v1/pay/order"}  # 跨流累积去重


class _FakeHeaders:
    def __init__(self, single=None, multi=None) -> None:
        self._single = {k.lower(): v for k, v in (single or {}).items()}
        self._multi = {k.lower(): v for k, v in (multi or {}).items()}

    def get(self, name):  # noqa: ANN001, ANN201
        return self._single.get(name.lower())

    def get_all(self, name):  # noqa: ANN001, ANN201
        return self._multi.get(name.lower(), [])


def _resp(status, location=None, cookies=None):
    single = {"location": location} if location else {}
    multi = {"set-cookie": cookies} if cookies else {}
    return SimpleNamespace(response=SimpleNamespace(status_code=status, headers=_FakeHeaders(single, multi)))


def test_response_edge_signals_redirect_and_challenge_cookie() -> None:
    """P0-3：跨 host 3xx + 挑战/清算 cookie 命中；同 host/同注册域重定向、常设 cookie、普通 cookie 不命中。"""
    f = capture._response_edge_signals
    assert f(_resp(302, "https://other.com/x", ["cf_clearance=abc; Path=/"]), "pay.x.com") == (True, True)
    assert f(_resp(302, "https://pay.x.com/login"), "pay.x.com") == (False, False)   # 同 host 不算
    assert f(_resp(200, cookies=["sessionid=xyz"]), "pay.x.com") == (False, False)   # 普通 cookie 非挑战
    assert f(SimpleNamespace(response=None), "x") == (False, False)                  # 无响应


def test_response_edge_signals_no_false_positive_on_benign_infra() -> None:
    """★复审 P0/P1：合法基础设施不误报——acw_tc(阿里 WAF 常设)非挑战；www↔apex/m. 规范化重定向非跨站。"""
    f = capture._response_edge_signals
    # acw_tc / aliyungf_tc / srv_id 是每会话常设 cookie（非挑战）→ 不命中 COOKIE_CHALLENGE
    for name in ("acw_tc=x", "aliyungf_tc=x", "srv_id=s1", "__cf_bm=x"):
        assert f(_resp(200, cookies=[name]), "foo.com")[1] is False, name
    # www↔apex / m. 移动版 = 同注册域良性规范化 → 非跨 host REDIRECT
    assert f(_resp(301, "https://foo.com/"), "www.foo.com")[0] is False
    assert f(_resp(302, "https://m.x.com/"), "x.com")[0] is False
    assert f(_resp(301, "https://www.foo.com/"), "foo.com")[0] is False
    # 真跨站（'-'边界非'.'边界）仍命中
    assert f(_resp(302, "https://evil-foo.com/"), "foo.com")[0] is True


def test_capture_signals_expose_frida_retreat(monkeypatch, tmp_path):
    """★producer 接线锁：秒退熔断必须落进 capture_signals，否则编排层判不出「第一遍被反 frida 顶回来了」。

    删掉 capture 里写 frida_retreated / frida_retreat_count 的那两行，本测试必红。
    """
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=None)
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])

    capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    payload = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    signals = payload["capture_signals"]
    # 字段必须存在（值为默认的未秒退态）——编排层据它判是否建议旁路
    assert signals["frida_retreated"] is False
    assert signals["frida_retreat_count"] == 0


# ---------------------------------------------------------------------------
# 设备全局代理：绝不把设备打断网
# ---------------------------------------------------------------------------
def test_reverse_failure_must_not_set_device_proxy(monkeypatch, tmp_path):
    """★真机事故的根因锁：adb reverse 没建起来时**不得**设全局代理。

    代理值是 loopback，设备侧无人监听该端口；一设下去整机 HTTP(S) 立刻全断，
    既抓不到东西，样本也会走进网络异常分支。宁可放弃 MITM（floor 兜底）。
    """
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_adb_reverse", lambda serial=None: False)  # reverse 失败
    set_calls = {"n": 0}
    monkeypatch.setattr(
        capture, "_adb_set_proxy",
        lambda serial=None, **_kw: (set_calls.__setitem__("n", set_calls["n"] + 1), True)[1],
    )

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    assert set_calls["n"] == 0, "reverse 失败后仍设了设备全局代理——会把设备打断网"
    data = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    assert data["capture_signals"]["mitm_channel_ok"] is False
    # 降级原因必须讲清，不能静默跳过（playbook 在 run() 返回值里）
    trail = str(result.get("reason", "")) + " ".join(result.get("playbook", []))
    assert "断网" in trail or "跳过" in trail


@pytest.mark.parametrize("key", ["http_proxy", "global_proxy_pac_url"])
def test_capture_preserves_already_configured_proxy(monkeypatch, tmp_path, key):
    _set_capabilities(monkeypatch)
    calls = _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    settings = {key: f"{capture._PROXY_HOST}:{capture._PROXY_PORT}"}
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (True, settings.copy()))
    monkeypatch.setattr(capture, "_proxy_startup_notice", _REAL_PROXY_STARTUP_NOTICE)

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)
    assert not {"reverse", "proxy", "clear_proxy"}.intersection(calls["adb"])
    assert "保留" in " ".join(result["playbook"])


@pytest.mark.parametrize(("known", "settings", "expected"), [
    (False, {}, "unverified"),
    (True, {"global_proxy_pac_url": "https://example.invalid/proxy.pac"}, "external_preserved"),
    (True, {"http_proxy": "127.0.0.1:8080", "global_proxy_pac_url": "https://example.invalid/proxy.pac"}, "unverified"),
])
def test_proxy_restore_does_not_touch_unknown_or_external_changes(monkeypatch, known, settings, expected):
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (known, settings))
    monkeypatch.setattr(capture, "_adb", lambda *a, **k: pytest.fail("unexpected proxy mutation"))
    assert _REAL_RESTORE_PROXY("device", {}, True) == expected


def test_proxy_restore_keeps_disabled_defaults_exact(monkeypatch):
    baseline = {"global_http_proxy_host": "", "global_http_proxy_port": "0"}
    captured = {"http_proxy": "127.0.0.1:8080", "global_http_proxy_host": "127.0.0.1",
                "global_http_proxy_port": "8080"}
    current = captured.copy()
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (True, current.copy()))

    def fake_adb(extra, serial=None):
        assert serial == "device"
        assert extra[0] == "shell" and extra[1] == "settings"
        if extra[2] == "delete":
            current.pop(extra[-1], None)
        elif extra[2] == "put":
            current[extra[4]] = extra[5].strip("'")
        else:
            raise AssertionError(f"unexpected adb args: {extra!r}")
        return True

    monkeypatch.setattr(capture, "_adb", fake_adb)
    assert _REAL_RESTORE_PROXY("device", baseline, True) == "restored"
    assert current == baseline


def test_adb_clear_proxy_requires_whole_group_readback(monkeypatch):
    """★真机根因：delete 退出 0、http_proxy 读回为 null，但整组里仍有残留 → 必须返回 False。"""
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: True)
    monkeypatch.setattr(
        capture, "_proxy_settings_residue",
        lambda serial=None: (True, {"global_http_proxy_host": "127.0.0.1", "global_http_proxy_port": "8080"}),
    )
    assert _REAL_ADB_CLEAR_PROXY() is False, "整组仍有残留却报告清干净"

    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (True, {}))
    assert _REAL_ADB_CLEAR_PROXY() is True

    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: False)
    assert _REAL_ADB_CLEAR_PROXY() is False


# ---------------------------------------------------------------------------
# 真机根因：全局代理是一组键，不是一个键
# ---------------------------------------------------------------------------
def test_clear_proxy_deletes_every_proxy_key(monkeypatch):
    """★只删 http_proxy 不够：ConnectivityService 读的是 global_http_proxy_host/port。

    真机实证过：只删 http_proxy 后 `settings get global http_proxy` 返回 null，
    但系统组件仍往 127.0.0.1:8080 发，走系统网络栈的应用因此没网。
    """
    deleted: list[str] = []

    def _fake_adb(extra, serial=None):
        if extra[:4] == ["shell", "settings", "delete", "global"]:
            deleted.append(extra[4])
        return True

    monkeypatch.setattr(capture, "_adb", _fake_adb)
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (True, {}))

    assert _REAL_ADB_CLEAR_PROXY() is True
    assert "http_proxy" in deleted
    assert "global_http_proxy_host" in deleted, "漏删 global_http_proxy_host —— 真机断网根因"
    assert "global_http_proxy_port" in deleted, "漏删 global_http_proxy_port —— 真机断网根因"
    assert "global_http_proxy_exclusion_list" in deleted
    assert "global_proxy_pac_url" in deleted


@pytest.mark.parametrize(("known", "settings", "notice"), [
    (True, {"global_http_proxy_host": "127.0.0.1", "global_http_proxy_port": "8080"}, "归属未确认"),
    (True, {"global_http_proxy_host": "10.0.0.9", "global_http_proxy_port": "3128"}, ""),
    (False, {}, "无法核验"),
])
def test_proxy_startup_notice_is_read_only(monkeypatch, known, settings, notice):
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (known, settings))
    monkeypatch.setattr(capture, "_adb", lambda *a, **k: pytest.fail("unexpected proxy mutation"))
    actual = _REAL_PROXY_STARTUP_NOTICE("device")
    assert notice in actual if notice else actual == ""


def test_prior_loopback_proxy_retry_and_early_exit_warn_without_overwriting(monkeypatch, tmp_path):
    _set_capabilities(monkeypatch)
    calls = _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_proxy_startup_notice", _REAL_PROXY_STARTUP_NOTICE)
    values = {"http_proxy": "127.0.0.1:8080"}
    monkeypatch.setattr(capture, "_proxy_settings_residue", lambda serial=None: (True, values.copy()))
    monkeypatch.setattr(capture, "_reverse_destination", lambda serial: (True, None))
    def _forbid_proxy_adb(extra, serial=None):  # noqa: ANN001, ANN202
        if len(extra) >= 4 and extra[:3] == ["shell", "rm", "-rf"] and capture._EXPORTED_DB_TMP_RE.fullmatch(extra[3]):
            return True
        pytest.fail("must preserve an unknown prior proxy")

    monkeypatch.setattr(capture, "_adb", _forbid_proxy_adb)

    first = capture.run("com.test.app", out_dir=str(tmp_path), duration=1, serial="device")
    monkeypatch.setattr(capture, "_detect_missing", lambda *a, **k: ["mitmproxy 未安装"])
    second = capture.run("com.test.app", out_dir=str(tmp_path), duration=1, serial="device")
    assert second["status"] == "skipped"
    for result in (first, second):
        trail = " ".join(result["playbook"])
        assert "归属未确认" in trail and "无法联网" in trail
        assert "settings get global" in trail
        assert all(key in trail for key in capture._PROXY_SETTING_KEYS)
        assert "settings delete global" not in trail
    assert values == {"http_proxy": "127.0.0.1:8080"}
    assert not {"reverse", "proxy", "clear_proxy"}.intersection(calls["adb"])


def test_residue_readback_failure_is_not_mistaken_for_clean(monkeypatch):
    """★_adb_capture 用 None 表示命令没跑成；把它和真正的 null 一起当"没值"，
    会让"命令根本没执行"伪装成"设备很干净"。"""
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: None)

    read_ok, residue = capture._proxy_settings_residue()

    assert read_ok is False, "读回失败却报告读取成功"
    assert residue == {}

    # 清理侧据此不得宣称成功
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: True)
    assert _REAL_ADB_CLEAR_PROXY() is False


def test_reverse_and_mitm_are_kept_when_proxy_restore_fails(monkeypatch, tmp_path):
    """★最狠的一条：代理没还原掉时还去拆 reverse / 停 mitmdump，
    等于亲手掐断设备仅存的出网通道，把它打成确定性断网。"""
    _set_capabilities(monkeypatch)
    mitm_proc = _FakeProc()
    _stub_orchestration(monkeypatch, mitm=mitm_proc, frida=_FakeProc())
    monkeypatch.setattr(capture, "_parse_flows", lambda f: [])
    monkeypatch.setattr(capture, "_pull_shared_prefs_credentials", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_pull_exported_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_restore_proxy", lambda serial, original, written: "unverified")  # 还原失败
    removed = {"n": 0}
    monkeypatch.setattr(
        capture, "_adb_remove_reverse",
        lambda serial=None: removed.__setitem__("n", removed["n"] + 1),
    )
    terminated: list[str] = []
    monkeypatch.setattr(capture, "_terminate", lambda proc, name: terminated.append(name))

    result = capture.run("com.test.app", out_dir=str(tmp_path), duration=1)

    assert removed["n"] == 0, "代理未还原却拆掉了 reverse——设备会彻底断网"
    assert "mitmdump" not in terminated, "代理未还原却停了 mitmdump——设备会彻底断网"
    trail = " ".join(result["playbook"])
    assert "保留" in trail and "断网" in trail


def test_body_text_gzip_bomb_stays_bounded() -> None:
    """★zip 炸弹回归（sfind-6a5dd25c）：gzip 压缩体必须在 _MAX_BODY_BYTES 内截断，
    不得先全量解压。"""
    import gzip
    from types import SimpleNamespace

    from fxapk.dynamic import capture

    bomb = gzip.compress(b'{"data":"x","timestamp":1}' + b"0" * (50 * 1024 * 1024))
    msg = SimpleNamespace(
        raw_content=bomb,
        headers={"content-encoding": "gzip"},
        content=None,
        text=None,
    )
    out = capture._body_text(msg)
    assert len(out) <= capture._MAX_BODY_BYTES
    assert out.startswith('{"data"')


def test_body_text_brotli_bomb_stays_bounded() -> None:
    """★zip 炸弹回归（sfind-6a5dd25c 残留）：brotli 压缩体同样必须在
    _MAX_BODY_BYTES 内截断，且单次 process 产出受 output_buffer_limit 封顶。"""
    brotli = pytest.importorskip("brotli")
    from types import SimpleNamespace

    from fxapk.dynamic import capture

    bomb = brotli.compress(b'{"data":"x","timestamp":1}' + b"0" * (50 * 1024 * 1024))
    msg = SimpleNamespace(
        raw_content=bomb,
        headers={"content-encoding": "br"},
        content=None,
        text=None,
    )
    out = capture._body_text(msg)
    assert len(out) <= capture._MAX_BODY_BYTES
    assert out.startswith('{"data"')


def test_brotli_bounded_passes_output_buffer_limit(monkeypatch) -> None:
    """★brotli≥1.2 路径必须真的把 output_buffer_limit 传给 process——
    替身记录实参，防"探测支持却走旧调用"的静默回退。"""
    brotli = pytest.importorskip("brotli")
    from fxapk.dynamic import capture

    calls: list[int | None] = []

    class _FakeDecompressor:
        def process(self, data: bytes, output_buffer_limit: int | None = None) -> bytes:
            calls.append(output_buffer_limit)
            return b""

        def is_finished(self) -> bool:
            return True

    monkeypatch.setattr(brotli, "Decompressor", _FakeDecompressor)
    monkeypatch.setattr(capture, "_brotli_output_cap_supported", lambda: True)
    assert capture._brotli_body_bounded(b"x" * 100, 10) == b""
    assert calls and all(c is not None and c > 0 for c in calls)


def test_brotli_unsupported_cap_returns_none(monkeypatch) -> None:
    """★旧版 brotli 无 output_buffer_limit：单次 process 可吐出 GB 级——
    宁可不解码（退回原始字节）也不解压。"""
    pytest.importorskip("brotli")
    from fxapk.dynamic import capture

    monkeypatch.setattr(capture, "_brotli_output_cap_supported", lambda: False)
    assert capture._brotli_body_bounded(b"x" * 100, 10) is None


def test_body_text_zstd_bomb_stays_bounded() -> None:
    """★zip 炸弹回归（sfind-6a5dd25c 残留）：zstd 压缩体在 max_length 封顶内截断，
    与帧头声明的内容大小无关。"""
    zstd = pytest.importorskip("backports.zstd")
    from types import SimpleNamespace

    from fxapk.dynamic import capture

    bomb = zstd.compress(b'{"data":"x","timestamp":1}' + b"0" * (50 * 1024 * 1024))
    msg = SimpleNamespace(
        raw_content=bomb,
        headers={"content-encoding": "zstd"},
        content=None,
        text=None,
    )
    out = capture._body_text(msg)
    assert len(out) <= capture._MAX_BODY_BYTES
    assert out.startswith('{"data"')


def test_body_text_unknown_encoding_treated_opaque() -> None:
    from types import SimpleNamespace

    from fxapk.dynamic import capture

    msg = SimpleNamespace(
        raw_content=b"\x00\x01binary" * 100,
        headers={"content-encoding": "x-weird"},
        content=None,
        text=None,
    )
    out = capture._body_text(msg)
    assert out == (b"\x00\x01binary" * 100)[: capture._MAX_BODY_BYTES].decode(
        "utf-8", errors="ignore"
    )


def test_pull_exported_databases_rejects_untrusted_plain_paths_and_cleans_up(
    monkeypatch, tmp_path: Path
) -> None:  # noqa: ANN001
    """仅允许回拉当次隔离目录直接子级的 .plain.db，越界路径拒拉并清空，且收尾清理远端目录。"""
    remote = "/data/local/tmp/fxapk_db_0123456789abcdef"
    pulled: list[str] = []
    adb_calls: list[list[str]] = []

    def _fake_pull(dev_path: str, dump_dir: Path, serial=None) -> Path:  # noqa: ANN001
        pulled.append(dev_path)
        dump_dir.mkdir(parents=True, exist_ok=True)
        local = dump_dir / dev_path.rsplit("/", 1)[-1]
        local.write_bytes(b"sqlite")
        return local

    monkeypatch.setattr(capture, "_adb_pull_db", _fake_pull)
    monkeypatch.setattr(capture, "_pull_plain_sqlite_databases", lambda *a, **k: None)
    monkeypatch.setattr(capture, "_adb_capture", lambda *a, **k: "")
    monkeypatch.setattr(capture, "_adb", lambda extra, serial=None: adb_calls.append(list(extra)) or True)

    events = [
        {"plain_path": "/etc/passwd.plain.db"},
        {"plain_path": "/data/local/tmp/apkscan_db/stale.plain.db"},
        {"plain_path": f"{remote}/../other/escape.plain.db"},
        {"plain_path": f"{remote}/nested/sub.plain.db"},
        {"plain_path": f"{remote}/a..b.plain.db"},
        {"plain_path": None},
        {"plain_path": False},
        {"plain_path": f"{remote}/ok.plain.db"},
    ]
    capture._pull_exported_databases("com.example.app", tmp_path, events, "dev-1", remote_tmp_dir=remote)
    assert pulled == [f"{remote}/ok.plain.db"]
    for idx in range(7):
        assert events[idx]["plain_path"] == ""
    assert events[7]["plain_path"].endswith("ok.plain.db")
    assert ["shell", "rm", "-rf", remote] in adb_calls


def test_pull_exported_tmp_dir_ignores_stale_and_invalid_dirs(monkeypatch, tmp_path: Path) -> None:  # noqa: ANN001
    """旧共享目录或非法目录不触发 ls/pull，隔离目录仅拉取安全 .plain.db 文件名。"""
    pulled: list[str] = []
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: "good.plain.db\n../bad.plain.db\na..b.plain.db\nnotes.txt\n")
    monkeypatch.setattr(capture, "_adb_pull_db", lambda p, d, s=None: pulled.append(p) or (d / "x"))

    for bad in (None, "", "/data/local/tmp/apkscan_db", "/data/local/tmp/fxapk_db_short", "/data/local/tmp/fxapk_db_0123456789abcdef/sub"):
        capture._pull_exported_tmp_dir(tmp_path, "dev-1", bad)
    assert pulled == []

    remote = "/data/local/tmp/fxapk_db_fedcba9876543210"
    capture._pull_exported_tmp_dir(tmp_path, "dev-1", remote)
    assert pulled == [f"{remote}/good.plain.db"]


def test_capture_cleans_isolated_exported_db_tmp_before_and_after_frida(
    monkeypatch, tmp_path: Path
) -> None:  # noqa: ANN001
    """启用 Frida 时采集前后均清理同一隔离远端目录，绝不读取旧共享目录。"""
    remote = "/data/local/tmp/fxapk_db_0011223344556677"
    events_order: list[tuple[str, str]] = []
    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_new_exported_db_tmp", lambda: remote)
    monkeypatch.setattr(
        capture,
        "_cleanup_exported_db_tmp",
        lambda path, serial=None: (events_order.append(("cleanup", str(path))), True)[1],
    )

    def _fake_start(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        events_order.append(("start_frida", ""))
        return None, None

    monkeypatch.setattr(capture, "_start_frida_session", _fake_start)
    monkeypatch.setattr(
        capture,
        "_pull_exported_databases",
        lambda pkg, op, ev, serial=None, *, remote_tmp_dir=None: events_order.append(("pull", str(remote_tmp_dir))),
    )
    monkeypatch.setattr(
        capture,
        "_teardown_frida_session",
        lambda *a, **k: events_order.append(("teardown_frida", "")),
    )
    capture.run("com.example.app", out_dir=str(tmp_path), duration=1, serial="dev-1")
    assert ("cleanup", remote) in events_order
    first_cleanup = events_order.index(("cleanup", remote))
    start_idx = events_order.index(("start_frida", ""))
    pull_idx = events_order.index(("pull", remote))
    teardown_idx = events_order.index(("teardown_frida", ""))
    last_cleanup = len(events_order) - 1 - events_order[::-1].index(("cleanup", remote))
    assert first_cleanup < start_idx < pull_idx < teardown_idx < last_cleanup


def test_app_data_roots_derive_user_id_from_uid(monkeypatch) -> None:  # noqa: ANN001
    """uid // 100000 推导多用户数据根：主用户先 /data/data，工作资料/双开走 /data/user{,_de}/<n>。"""
    assert capture._app_data_roots("com.test.app", uid=10234) == [
        (0, "ce", "/data/data/com.test.app"),
        (0, "de", "/data/user_de/0/com.test.app"),
    ]
    assert capture._app_data_roots("com.test.app", uid=1010234) == [
        (10, "ce", "/data/user/10/com.test.app"),
        (10, "de", "/data/user_de/10/com.test.app"),
    ]
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ())
    assert capture._app_data_roots("com.test.app")[0] == (0, "ce", "/data/data/com.test.app")


def test_pull_plain_sqlite_databases_multi_user_and_bind_plain_event(monkeypatch, tmp_path: Path) -> None:  # noqa: ANN001
    """工作资料 user 10 的 databases/*.db 被回拉（本地加前缀防覆盖），并回填明文 SQLiteDatabase 事件。"""
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("1010234",))
    user_db_dir = "/data/user/10/com.test.app/databases"

    def _fake_capture(extra, serial=None):  # noqa: ANN001, ANN202
        return "im.db\n" if extra[-1] == user_db_dir else None

    pulled: list[tuple[str, str | None]] = []

    def _fake_pull(device_path, dump_dir, serial=None, *, local_name=None):  # noqa: ANN001, ANN202
        pulled.append((device_path, local_name))
        dump_dir.mkdir(parents=True, exist_ok=True)
        local = dump_dir / (local_name or device_path.rsplit("/", 1)[-1])
        local.write_bytes(b"SQLite format 3\x00")
        return local

    monkeypatch.setattr(capture, "_adb_capture", _fake_capture)
    monkeypatch.setattr(capture, "_adb_root_capture", lambda command, serial=None: None)
    monkeypatch.setattr(capture, "_adb_pull_db", _fake_pull)
    dump_dir = tmp_path / "dump_db"
    mapping = capture._pull_plain_sqlite_databases("com.test.app", dump_dir, "dev-1")
    assert pulled == [(f"{user_db_dir}/im.db", "u10_im.db")]
    assert mapping == {f"{user_db_dir}/im.db": dump_dir / "u10_im.db"}

    events = [
        {"event": "key_only", "db_path": f"{user_db_dir}/im.db", "plain_path": None,
         "where": "android.database.sqlite.SQLiteDatabase.openOrCreateDatabase"},
        {"event": "key_only", "db_path": f"{user_db_dir}/im.db", "plain_path": None, "key": "k",
         "where": "net.sqlcipher.database.SQLiteDatabase.openOrCreateDatabase"},
    ]
    capture._bind_plain_sqlite_events(events, mapping)
    assert events[0]["plain_path"] == str(dump_dir / "u10_im.db")
    assert events[1]["plain_path"] is None


def test_pull_shared_prefs_reads_work_profile_user_root(monkeypatch, tmp_path: Path) -> None:  # noqa: ANN001
    """目标仅装在 user 10 时，从 /data/user/10/<pkg>/shared_prefs 抠凭据。"""
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("1010234",))
    prefs_dir = "/data/user/10/com.test.app/shared_prefs"
    prefs_xml = "<?xml version='1.0'?><map><string name=\"token\">Abc123Xyz789Def456Ghi012</string></map>"

    def _fake_capture(extra, serial=None):  # noqa: ANN001, ANN202
        if extra[-2:] == ["ls", prefs_dir]:
            return "user_prefs.xml\n"
        if extra[-2:] == ["cat", f"{prefs_dir}/user_prefs.xml"]:
            return prefs_xml
        return None

    monkeypatch.setattr(capture, "_adb_capture", _fake_capture)
    monkeypatch.setattr(capture, "_adb_root_capture", lambda command, serial=None: None)
    sink: list[dict[str, Any]] = []
    capture._pull_shared_prefs_credentials("com.test.app", tmp_path, sink)
    assert {c["name"] for c in sink} == {"token"}


def test_pull_plain_sqlite_databases_never_overwrites_on_local_name_collision(monkeypatch, tmp_path: Path) -> None:  # noqa: ANN001
    """主用户普通存储的 de0_chat.db 与 DE 存储 chat.db 映射同名：后者跳过，不覆盖已回拉物证。"""
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10234",))
    listings = {
        "/data/data/com.test.app/databases": "de0_chat.db\n",
        "/data/user_de/0/com.test.app/databases": "chat.db\n",
    }
    monkeypatch.setattr(capture, "_adb_capture", lambda extra, serial=None: listings.get(extra[-1]))
    monkeypatch.setattr(capture, "_adb_root_capture", lambda command, serial=None: None)
    pulled: list[str] = []

    def _fake_pull(device_path, dump_dir, serial=None, *, local_name=None):  # noqa: ANN001, ANN202
        pulled.append(device_path)
        dump_dir.mkdir(parents=True, exist_ok=True)
        local = dump_dir / (local_name or device_path.rsplit("/", 1)[-1])
        local.write_bytes(b"x")
        return local

    monkeypatch.setattr(capture, "_adb_pull_db", _fake_pull)
    mapping = capture._pull_plain_sqlite_databases("com.test.app", tmp_path / "dump_db")
    assert pulled == ["/data/data/com.test.app/databases/de0_chat.db"]
    assert "/data/user_de/0/com.test.app/databases/chat.db" not in mapping


def test_preexisting_local_db_marks_plain_event_unbound(monkeypatch, tmp_path: Path) -> None:  # noqa: ANN001
    """dump_db/chat.db 已预先存在时跳过回拉，明文库事件显式标注 plain_bound=False。"""
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10234",))
    db_dir = "/data/data/com.test.app/databases"
    monkeypatch.setattr(
        capture, "_adb_capture", lambda extra, serial=None: "chat.db\n" if extra[-1] == db_dir else None
    )
    monkeypatch.setattr(capture, "_adb_root_capture", lambda command, serial=None: None)

    def _unexpected(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("pre-existing local file must not be overwritten")

    monkeypatch.setattr(capture, "_adb_pull_db", _unexpected)
    dump_dir = tmp_path / "dump_db"
    dump_dir.mkdir()
    (dump_dir / "chat.db").write_bytes(b"unrelated")
    mapping = capture._pull_plain_sqlite_databases("com.test.app", dump_dir)
    assert mapping == {}
    events = [{"event": "key_only", "db_path": f"{db_dir}/chat.db", "plain_path": None,
               "where": "android.database.sqlite.SQLiteDatabase.openDatabase"}]
    capture._bind_plain_sqlite_events(events, mapping)
    assert events[0]["plain_bound"] is False
    assert events[0]["plain_path"] is None


def test_relative_out_dir_binds_absolute_plain_path_and_merge_carves(monkeypatch, tmp_path: Path) -> None:  # noqa: ANN001
    """--out 为相对路径时，回填的 plain_path 为绝对路径，合并阶段能抠出库内数据而不是误报未回拉。"""
    from fxapk.core.models import LeadCategory
    from fxapk.dynamic import merge
    from tests import test_victim_db

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(capture, "_resolve_target_uids", lambda pkg, serial=None, pid=None: ("10234",))
    db_dir = "/data/data/com.test.app/databases"
    monkeypatch.setattr(
        capture, "_adb_capture", lambda extra, serial=None: "chat.db\n" if extra[-1] == db_dir else None
    )
    monkeypatch.setattr(capture, "_adb_root_capture", lambda command, serial=None: None)
    monkeypatch.setattr(capture, "_adb", lambda *a, **k: True)

    def _fake_pull(device_path, dump_dir, serial=None, *, local_name=None):  # noqa: ANN001, ANN202
        dump_dir.mkdir(parents=True, exist_ok=True)
        local = dump_dir / (local_name or device_path.rsplit("/", 1)[-1])
        test_victim_db._build_plain_db(local)
        return local

    monkeypatch.setattr(capture, "_adb_pull_db", _fake_pull)
    events = [{"event": "key_only", "db_path": f"{db_dir}/chat.db", "plain_path": None,
               "where": "android.database.sqlite.SQLiteDatabase.openDatabase"}]
    capture._pull_exported_databases("com.test.app", Path("rel_out"), events, "dev-1")
    assert events[0]["plain_bound"] is True
    assert Path(events[0]["plain_path"]).is_absolute()
    assert Path(events[0]["plain_path"]).resolve() == (tmp_path / "rel_out" / "dump_db" / "chat.db").resolve()

    runtime_report = test_victim_db._write_runtime_report(Path("rel_out"), sqlcipher_events=events)
    report = test_victim_db._make_report()
    merge.merge_runtime_databases(report, runtime_report)
    values = [lead.value for lead in report.leads if lead.category == LeadCategory.VICTIM_DATA]
    assert any(v.startswith("DB:chat.db/") for v in values)
    assert "DB(明文库未回拉):chat.db" not in values


def test_adb_pull_db_rejects_unsafe_local_name(monkeypatch, tmp_path: Path) -> None:  # noqa: ANN001
    """本地文件名须独立通过白名单，越界名在任何设备操作前即拒绝。"""
    def _unexpected(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("unsafe local_name must be rejected before device access")

    monkeypatch.setattr(capture, "_adb_db_size", _unexpected)
    for bad in ("../x.db", "a/b.db", "x.txt", "..db.db"):
        assert capture._adb_pull_db(
            "/data/data/com.test.app/databases/a.db", tmp_path, local_name=bad
        ) is None


@pytest.mark.parametrize("incomplete", [False, True])
def test_isolated_mitm_session_reaches_report(monkeypatch, tmp_path, incomplete):
    import base64
    import gzip

    from fxapk.core import proctree

    _set_capabilities(monkeypatch)
    _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    (tmp_path / "flows.mitm").write_bytes(b"synthetic")
    reader = str(tmp_path / "python")
    monkeypatch.setattr(capture.tools, "mitm_reader_python", lambda: reader)
    monkeypatch.setattr(capture, "_parse_flows", lambda f: pytest.fail("wrong interpreter"))
    monkeypatch.setattr(capture, "_parse_messages", lambda f: pytest.fail("wrong interpreter"))
    body = b'{"next":"https://other.example.org/"}'
    payload = base64.b64encode(gzip.compress(body)).decode("ascii")
    row = ["f1", "https://api.example.org/config", "api.example.org", "https", 1700000000,
           ["192.0.2.1", 443], "tcp", ["", ""], ["gzip", payload]]

    def run_owned(command, **kwargs):
        assert command[:3] == [reader, "-I", "-B"]
        assert Path(command[-1]) == tmp_path / "flows.mitm"
        assert kwargs["timeout"] > 0 and kwargs["max_stdout_bytes"] > 0
        data = json.dumps(row) + "\n"
        data += "{" if incomplete else json.dumps({"http_flows": 1, "truncated": 0})
        return proctree.OwnedRun(int(incomplete), data, "private diagnostic", False, True, True, False, ())

    monkeypatch.setattr(proctree, "run_owned", run_owned)
    result = capture.run("org.example.app", out_dir=str(tmp_path), duration=5)
    assert result["status"] == (STATUS_DEGRADED if incomplete else STATUS_DONE)
    report = json.loads((tmp_path / "runtime_report.json").read_text(encoding="utf-8"))
    receipt = report["capture_signals"]["mitm_reader"]
    assert receipt["status"] == ("partial" if incomplete else "ok")
    assert receipt["http_flows"] == 1 and receipt["returncode"] == int(incomplete)
    assert "private diagnostic" not in json.dumps(report)
    endpoints = {ep["value"]: ep for ep in report["endpoints"]}
    assert set(endpoints) == {row[1], row[2], "192.0.2.1"}
    assert endpoints["192.0.2.1"]["enrichment"]["runtime"]["mitm_response_seen"]
    assert report["messages"][0]["response_body"] == body.decode()
    assert report["messages"][0]["flow_id"] == "f1"
    assert report["messages"][0]["ts"] == 1700000000


@pytest.mark.parametrize(("out", "rc", "status"), [
    ('{"http_flows": 0, "truncated": 0}', 0, "empty"),
    ("", 0, "failed"), ("", 1, "failed"), ("[]", 0, "failed"),
    ('{"http_flows": 1, "truncated": 0}', 0, "failed"),
])
def test_isolated_mitm_reader_requires_complete_output(monkeypatch, tmp_path, out, rc, status):
    from fxapk.core import proctree

    monkeypatch.setattr(capture.tools, "mitm_reader_python", lambda: "selected")
    f = tmp_path / "flows.mitm"
    f.touch()
    proc = proctree.OwnedRun(rc, out, "", False, True, True, False, ())
    monkeypatch.setattr(proctree, "run_owned", lambda *a, **kw: proc)
    eps, messages, receipt = capture._read_mitm_session(f, channel_ok=True)
    assert not eps and not messages and receipt["status"] == status


def test_mitm_reader_roundtrip_preserves_body_limits_and_channel_gate(monkeypatch, tmp_path):
    from contextlib import redirect_stdout
    from io import StringIO

    from fxapk.core import proctree
    from fxapk.dynamic import _mitm_reader as reader

    path = tmp_path / "flows.mitm"
    path.write_bytes(b"synthetic")
    body = b'{"next":"https://other.example.org/"}'

    class Flow:
        def __init__(self, host):
            self.id = host
            self.request = SimpleNamespace(
                pretty_host=host, pretty_url=f"https://{host}/config", scheme="https",
                timestamp_start=1700000000.25, headers={}, raw_content=b"x" * 96,
            )
            self.response = SimpleNamespace(headers={}, raw_content=body)
            self.server_conn = SimpleNamespace(peername=("192.0.2.3", 443), transport_protocol="tcp")

    class Reader:
        def __init__(self, stream):
            assert stream.read() == b"synthetic"

        def stream(self):
            yield object()
            yield Flow("noise.example.org")
            yield Flow("api.example.org")

    modules = {".http": SimpleNamespace(HTTPFlow=Flow), ".io": SimpleNamespace(FlowReader=Reader)}
    monkeypatch.setattr(reader, "importlib", SimpleNamespace(import_module=lambda name, package: modules[name]))
    monkeypatch.setattr(reader, "_RAW_LIMIT", 64)
    monkeypatch.setattr(capture.tools, "mitm_reader_python", lambda: "selected")
    monkeypatch.setattr(capture, "_load_noise_patterns", lambda: ("noise.example.org",))
    calls = []

    def run_owned(command, **kwargs):
        calls.append(command)
        assert Path(command[3]) == Path(reader.__file__)
        out = StringIO()
        with redirect_stdout(out):
            reader._emit(Path(command[-1]))
        return proctree.OwnedRun(0, out.getvalue(), "", False, True, True, False, ())

    monkeypatch.setattr(proctree, "run_owned", run_owned)
    assert capture._read_mitm_session(path, channel_ok=False) == ([], [], None)
    assert not calls
    eps, messages, receipt = capture._read_mitm_session(path, channel_ok=True)
    assert len(calls) == 1
    assert receipt == {
        "status": "partial", "http_flows": 2, "returncode": 0,
        "truncated": 2, "reason_codes": ["body_limit"],
    }
    assert {ep.value for ep in eps} == {"api.example.org", "https://api.example.org/config", "192.0.2.3"}
    assert len(messages) == 1 and messages[0]["request_body"] == "x" * 64
    assert messages[0]["response_body"] == body.decode()
