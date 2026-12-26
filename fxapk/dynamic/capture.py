"""fxapk.dynamic.capture — 真·抓包：mitmproxy + frida SSL unpinning + adb 代理。

取证用途：对取证样本自身在分析机上做运行时观测，产出端点/密钥/独特串等线索，不面向任何第三方基础设施。

目标：在**有真机 + frida + mitmproxy** 时，对运行中的样本自身做真实流量抓取，
解除样本自身的证书绑定（cert pinning，SSL unpinning）以观测其加密流量，从流量里提取运行时
网络端点（source="runtime"），汇总写出 ``out/runtime_report.json``；缺任一前置条件时返回
status="skipped" + 手册（playbook，给出可手动复现的完整取证步骤），reason 写明缺什么。

编排流程（前置满足时）::

    1. 起 mitmdump 子进程：mitmdump -w <out>/flows.mitm（监听 8080）。
    2. adb 设全局代理 + adb reverse（让设备流量回流到主机 mitmproxy）。
    3. frida 注入内置通用 SSL unpinning 脚本并 spawn 目标 app。
    4. 抓 duration 秒后停止，清理代理 / frida / mitmdump 子进程。
    5. 解析 flows.mitm（mitmproxy python 包可用则读出 host/url，否则只记原始路径），
       命中的 → Endpoint(source="runtime")，写 out/runtime_report.json。

设计铁律（与 dynamic.__init__ / device 一致）：
- 设备/工具探测一律走 fxapk.core.device（纯 subprocess、不抛）。
- try/except 必须 logging，不裸 pass、不静默吞错；finally 清理所有子进程。
- 返回值严格遵守 DynamicResult 契约；任何失败 → status="error"，不抛给 CLI。
- 全程 type hints。
"""

from __future__ import annotations

import copy
import functools
import inspect
import hashlib
import ipaddress
import json
import uuid
import logging
import math
import os
import posixpath
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import threading
import socket
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from typing import Any

from fxapk.core import device, infra, tools
from fxapk.core.closure import evaluate_capture_quality
from fxapk.core.models import OBSERVED_CONTACT_SOURCES, SNI_MASQUERADE_KEY, Endpoint, Evidence
from fxapk.dynamic import (
    STATUS_DEGRADED,
    STATUS_DONE,
    STATUS_ERROR,
    STATUS_SKIPPED,
    DynamicResult,
    empty_result,
)
from fxapk.dynamic import (
    capabilities,
    capability_probe,
    cryptohook,
    pcap_ingest,
    provision,
    probe_coverage,
    runtime_evidence,
    socket_attr,
)
from fxapk.dynamic.capture_plan import CaptureDecision, decide_capture
from fxapk.dynamic._capture_procs import _path_is_ascii as _path_is_ascii
from fxapk.dynamic._capture_quality import _build_capture_quality as _build_capture_quality_base
from fxapk.report import json as report_json

from fxapk.core.redact import redact_url

logger = logging.getLogger(__name__)

# 抓包用的本机代理监听端口（mitmproxy 默认 8080）。
_PROXY_HOST = "127.0.0.1"
_PROXY_PORT = 8080

#: 等主机代理端口就绪的上限（秒）。mitmdump 拉起到绑定端口通常远小于此。
_MITM_PORT_READY_TIMEOUT = 5.0

#: ★Android 的全局代理**不是一个键，是一组键**（AOSP Settings.Global）。
#  真机实证：只 `settings delete global http_proxy` 之后，`settings get global http_proxy`
#  确实返回 null，但 ConnectivityService 读的是 global_http_proxy_host/port——它们还在，
#  系统组件与 WebView 于是继续往 127.0.0.1:8080 发，设备表现为"部分应用没网"
#  （自带网络栈直连的 App 不受影响，所以现象是"个别 APK 有问题"而非整机断网）。
#  故读回与清理都必须覆盖整组，只看 http_proxy 会得出"已清干净"的假结论。
_PROXY_SETTING_KEYS: tuple[str, ...] = (
    "http_proxy",
    "global_http_proxy_host",
    "global_http_proxy_port",
    "global_http_proxy_exclusion_list",
    "global_proxy_pac_url",
)

# mitmdump 子进程在 duration 到点后额外等待的缓冲（秒），给落盘 flow 文件留时间。
_STOP_BUFFER = 10.0

# 子进程优雅退出的等待上限（秒），超时则强杀。
_TERMINATE_TIMEOUT = 5.0

# 子进程 stderr 尾部保留字符数（记日志 / reason，防刷屏）。
_STDERR_TAIL = 2000

# frida 注入后短暂等待，用于检测进程是否秒退（版本不匹配/包名不存在/spawn 失败）。
# 用 _wait 走同一计时入口，测试可 monkeypatch 避免真睡。
_FRIDA_GRACE = 2

# ① floor 带外 pcap（设备侧 tcpdump）保底相关常量。
_FLOOR_FLUSH_GRACE = 1.5  # SIGINT tcpdump 后给它 flush + 落盘的等待秒数（走 _wait，测试可 patch）。
_FLOOR_REMOTE_PCAP = "/data/local/tmp/fxapk_floor.pcap"  # 设备上 tcpdump 落盘路径。
_FLOOR_PID_PATH = "/data/local/tmp/fxapk_floor.pid"  # 记录 tcpdump PID 的文件（收尾按 PID 精确 SIGINT）。
_FLOOR_LOCAL_NAME = "floor.pcap"  # adb pull 回本地 out/ 的文件名。
_TCPDUMP_REMOTE = "/data/local/tmp/tcpdump"  # 设备无 tcpdump 时 push 上去的目标路径。
_TCPDUMP_ENV = "FXAPK_TCPDUMP_BIN"  # 用户提供的、与设备 ABI 匹配的 tcpdump 二进制路径（可 push）。
# tcpdump 常见路径（command -v 找不到时逐个探）：多数生产机型无自带 tcpdump。
_TCPDUMP_KNOWN_PATHS = ("/system/xbin/tcpdump", "/system/bin/tcpdump", _TCPDUMP_REMOTE)

# Root 真机 eCapture 内核级零注入 TLS/QUIC 明文后端常量（ARM64 Root）。
_ECAPTURE_REMOTE = "/data/local/tmp/ecapture"
_ECAPTURE_ENV = "FXAPK_ECAPTURE_BIN"
_ECAPTURE_SHA256_ENV = "FXAPK_ECAPTURE_SHA256"
_ECAPTURE_REMOTE_PCAPNG = "/data/local/tmp/fxapk_ecapture.pcapng"
_ECAPTURE_PID_PATH = "/data/local/tmp/fxapk_ecapture.pid"
_ECAPTURE_LOCAL_NAME = "ecapture.pcapng"
_ECAPTURE_FLUSH_GRACE = 1.5
_ECAPTURE_ARM64_ABIS = frozenset({"arm64-v8a", "arm64", "aarch64"})
_ECAPTURE_LIBSSL_RE = re.compile(r"^/[A-Za-z0-9._/+:@=~-]{1,512}\.so$")
_ECAPTURE_APP_DIR_RE = re.compile(r"^/[A-Za-z0-9._/+:@=~-]{1,400}$")
_ECAPTURE_ALLOWED_APP_ROOTS = ("/data/app/", "/system/", "/product/", "/vendor/", "/apex/")
_PASS_TAG_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_TLS_KEYLOG_MAX_BYTES = 4 * 1024 * 1024

# 抓包窗口内按 UID 周期采样 socket，补窗口末单次快照会漏掉的短连接。
_SOCKET_SAMPLE_INTERVAL = 0.25
_TLS_KEYLOG_NAME = "tls.keys"  # P2：授权插桩落下的 NSS TLS Key Log 约定路径（out/tls.keys）→ 解密 floor.pcap。
_SOCKET_MAX_OBSERVATIONS = 20_000
_SOCKET_TIMELINE_NAME = "socket_timeline.jsonl"


class _MitmStartupError(RuntimeError):
    """mitmdump 启动后立即退出（端口占用/证书目录不可写/参数不支持等）。"""

# 内置通用 frida SSL unpinning 脚本：覆盖 OkHttp3 CertificatePinner、
# javax.net.ssl.X509TrustManager（自定义 TrustManager 全放行）、TrustManagerImpl
# （Android N+ 系统校验入口）。best-effort：单个 hook 失败不影响其它。
FRIDA_UNPINNING_JS: str = r"""
// fxapk 内置通用 SSL unpinning（best-effort，覆盖最常见的 pinning 路径）。
if (typeof Java !== "undefined" && Java && Java.available) {
Java.perform(function () {
    // 1) 自定义 TrustManager：替换为全放行的 X509TrustManager。
    try {
        var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        var TrustManager = Java.registerClass({
            name: 'org.apkscan.TrustAllManager',
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function (chain, authType) {},
                checkServerTrusted: function (chain, authType) {},
                getAcceptedIssuers: function () { return []; }
            }
        });
        var TrustManagers = [TrustManager.$new()];
        var SSLContextInit = SSLContext.init.overload(
            '[Ljavax.net.ssl.KeyManager;',
            '[Ljavax.net.ssl.TrustManager;',
            'java.security.SecureRandom'
        );
        SSLContextInit.implementation = function (km, tm, sr) {
            SSLContextInit.call(this, km, TrustManagers, sr);
        };
        console.log('[apkscan] SSLContext TrustManager hooked');
    } catch (e) {
        console.log('[apkscan] SSLContext hook skip: ' + e);
    }

    // 2) OkHttp3 CertificatePinner.check：直接返回（放行）。
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List')
            .implementation = function (host, peerCertificates) {
                console.log('[apkscan] OkHttp3 CertificatePinner.check bypass: ' + host);
                return;
            };
        console.log('[apkscan] OkHttp3 CertificatePinner hooked');
    } catch (e) {
        console.log('[apkscan] OkHttp3 hook skip: ' + e);
    }

    // 3) Android N+ TrustManagerImpl.verifyChain：返回原始链（跳过 pin 校验）。
    try {
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TrustManagerImpl.verifyChain.implementation = function (
            untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData
        ) {
            console.log('[apkscan] TrustManagerImpl.verifyChain bypass: ' + host);
            return untrustedChain;
        };
        console.log('[apkscan] TrustManagerImpl hooked');
    } catch (e) {
        console.log('[apkscan] TrustManagerImpl hook skip: ' + e);
    }
});
}
"""

# ★#8 合法抓包模式（both=mitm+floor；floor-only/no-proxy=不设代理只带外抓；mitm-only=不起 floor）。
_CAPTURE_MODES = frozenset(capabilities.CAPTURE_MODES)
_ANTIDETECT_MODES = frozenset(capabilities.ANTIDETECT_MODES)
_TLS_BACKENDS = frozenset(capabilities.TLS_BACKENDS)

#: P0-a：行为修改 shim 注入轮（modified-runtime）的 observed-contact 证据降钉令牌。仍以 "runtime" 开头
#: → ``is_runtime_seen`` 保持 True（该值确实在运行时出现过）；但**不在**
#: :data:`fxapk.core.models.OBSERVED_CONTACT_SOURCES` → ``is_runtime_contact`` 自动为 False，
#: 关闭"确认接触/C2"徽标与网络角色信任门。
#: ★绝不可把本令牌加进 OBSERVED_CONTACT_SOURCES 或任何既有 allowlist——加了本降档即自毁。
RUNTIME_MODIFIED_SOURCE = "runtime-modified"


def _ev_capture_source(evidence: Evidence) -> str:
    prov = evidence.provenance
    if isinstance(prov, dict):
        val = prov.get("capture_source")
        if isinstance(val, str) and val:
            return val
    return ""


def _tag_pcap_evidence_source(endpoints: Sequence[Endpoint], source_label: str) -> None:
    """为尚未标注来源的 PCAP 证据写入 ``provenance['capture_source']``（如 ``floor`` / ``ecapture``）。"""
    if not source_label:
        return
    for ep in endpoints:
        for ev in ep.evidences:
            if ev.location == "pcap":
                prov = dict(ev.provenance) if isinstance(ev.provenance, dict) else {}
                prov.setdefault("capture_source", source_label)
                ev.provenance = prov


def _annotate_runtime_endpoints(
    endpoints: list[Endpoint],
    floor_summary: pcap_ingest.PcapSummary | None,
    pcap_app_attr: dict[str, Any],
    *,
    source_summaries: Sequence[tuple[str, Any]] | None = None,
    source_attrs: Mapping[str, Mapping[str, Any]] | None = None,
) -> None:
    """Attach per-endpoint PCAP payload and UID attribution for five-layer closure."""
    source_remotes: list[tuple[str, list[pcap_ingest.RemoteEndpoint]]] = []
    try:
        if source_summaries is not None:
            for label, src_summary in source_summaries:
                if src_summary is not None:
                    source_remotes.append((label, pcap_ingest.remote_endpoints(src_summary)))
        elif floor_summary is not None:
            source_remotes.append(("", pcap_ingest.remote_endpoints(floor_summary)))
    except Exception:  # noqa: BLE001 - annotation is evidence metadata, never a capture blocker
        logger.exception("[capture] 无法把 floor UID 归因写回运行时端点")
        return
    if not source_remotes:
        return

    for endpoint in endpoints:
        matched_by_source: list[tuple[str, list[pcap_ingest.RemoteEndpoint], Mapping[str, Any]]] = []
        matched: list[pcap_ingest.RemoteEndpoint] = []
        if endpoint.kind == "ip":
            for label, remotes in source_remotes:
                hits = [remote for remote in remotes if remote.ip == endpoint.value]
                if hits:
                    s_attr = source_attrs[label] if (source_attrs is not None and label in source_attrs) else pcap_app_attr
                    matched_by_source.append((label, hits, s_attr))
                    matched.extend(hits)
        elif endpoint.kind == "domain":
            value = endpoint.value.lower().rstrip(".")
            for label, remotes in source_remotes:
                hits = [
                    remote
                    for remote in remotes
                    if value in {str(sni).lower().rstrip(".") for sni in getattr(remote, "sni", set())}
                ]
                if hits:
                    s_attr = source_attrs[label] if (source_attrs is not None and label in source_attrs) else pcap_app_attr
                    matched_by_source.append((label, hits, s_attr))
                    matched.extend(hits)
        else:
            continue
        if not matched:
            continue

        # 按来源隔离 carrier 归因：避免 floor 的被否定 SNI 借 eCapture 同 IP:port 的 TARGET 结论升位。
        obs_keys: list[str] = []
        per_obs_attr: dict[str, dict[str, Any]] = {}
        attributed: list[dict[str, Any]] = []
        for label, hits, s_attr in matched_by_source:
            for remote in hits:
                ckey = f"{remote.proto}/{remote.ip}:{remote.port}"
                okey = f"{label}|{ckey}" if label else ckey
                obs_keys.append(okey)
                item = s_attr.get(ckey)
                if isinstance(item, dict):
                    per_obs_attr[okey] = item
                    attributed.append(item)
        endpoint_keys = sorted({infra.format_hostport(remote.ip, remote.port) for remote in matched})
        # A2 时序穿透（供 network_attribution 的 SUBSEQUENT_OVERSEAS 时序关联）：该端点最早被接触的时刻。
        #   0.0 视作未知（pcap_ingest first_ts 默认 0.0）→ 过滤；只收有限正值（防 NaN/inf 让下游 max() 顺序敏感
        #   或垃圾值恒产信号）；全未知则 None。不改 remote_endpoints 契约。
        _contact_ts = [
            remote.first_ts for remote in matched
            if isinstance(getattr(remote, "first_ts", None), (int, float))
            and math.isfinite(remote.first_ts) and remote.first_ts > 0
        ]
        runtime = endpoint.enrichment.setdefault("runtime", {})
        if not isinstance(runtime, dict):
            runtime = {}
            endpoint.enrichment["runtime"] = runtime
        runtime.update(
            {
                "has_payload": any(bool(getattr(remote, "has_payload", False)) for remote in matched),
                # ★这里**不能**换成 verdict_for_carriers(...) is TARGET——两个量词不同：
                #     本字段： ∃ 已归因 carrier : is_target_app is True
                #     聚合判定：全部 carrier 已归因 ∧ ∃ carrier : is_target_app is True
                #   曾经改成聚合判定，结果"一个端点确认属目标、另一个端点没归因"时
                #   本字段从 True 变 False——把已确证的归属抹掉了。它问的是
                #   "有没有端点确认属目标"，不该因为**别的**端点缺信息而被否定。
                #   （降档判据用聚合是对的：那里问的是"能不能确证都不属目标"，
                #     缺信息必须阻止降档。同一组输入、两个问题、两个量词。）
                "target_attributed": any(
                    item.get("is_target_app") is True for item in attributed
                ),
                "remote_endpoints": endpoint_keys,
                "first_contact_ts": min(_contact_ts) if _contact_ts else None,
                "sni": sorted(
                    {
                        str(sni)
                        for remote in matched
                        for sni in getattr(remote, "sni", set())
                        if str(sni)
                    }
                ),
            }
        )
        if attributed:
            runtime["attribution"] = sorted(
                {str(item.get("attribution", "unknown")) for item in attributed}
            )
            # A2：某流 confirmed 到非目标 UID 但"目标 app 也连过该远端"时，透出提示——避免这条目标线索
            #   在 target_attributed（仅按 is_target_app）里被当背景噪音整段丢掉（供人工/报告复核）。
            if any(item.get("target_uid_among_candidates") is True for item in attributed):
                runtime["target_among_candidates"] = True

        # ★证据来源必须跟着归因结论走，不能只更新 enrichment。这些 Endpoint 在归因产出**之前**
        #   就已由 to_runtime_endpoints 建好并钉了 runtime-pcap（见 run() 里的时序：端点先建、
        #   UID 归因后出），本函数是归因结果唯一能回写到它们身上的时机。此前只写 enrichment，
        #   于是判否的端点其证据仍在 OBSERVED_CONTACT_SOURCES 里，下游照样渲染成"已抓到通信"。
        #
        # ★判据**必须**取自 runtime_evidence，不得在此另写一份。这里原来是手写的
        #   `len(attributed) == len(attr_keys) and not target_attributed` 三态量词，
        #   与 pcap_ingest 的实现靠注释同步——架构评审判为 P0：任一侧改了聚合量词、
        #   另一侧不动，同一份 floor pcap 经 capture 主路径与经 pcap-leads --into
        #   就会对同一端点给出相反的 observed-contact 结论（历史上已复发两次）。
        if endpoint.kind == "ip" and (pcap_app_attr or any(bool(sa) for _, _, sa in matched_by_source)):
            _prune_denied_pcap_tls_fingerprints(
                endpoint, matched, pcap_app_attr, matched_by_source=matched_by_source,
            )
        src_denied: dict[str, bool] = {}
        for label, hits, s_attr in matched_by_source:
            if not label or not s_attr:
                continue
            s_keys = [f"{remote.proto}/{remote.ip}:{remote.port}" for remote in hits]
            s_dict = s_attr if isinstance(s_attr, dict) else dict(s_attr)
            src_denied[label] = runtime_evidence.is_denied(
                runtime_evidence.verdict_for_carriers(s_dict, s_keys)
            )
        all_denied = runtime_evidence.is_denied(
            runtime_evidence.verdict_for_carriers(per_obs_attr if per_obs_attr else None, obs_keys)
        )
        for evidence in endpoint.evidences:
            if evidence.source != pcap_ingest.RUNTIME_PCAP_SOURCE:
                continue
            ev_src = _ev_capture_source(evidence)
            if ev_src and ev_src in src_denied:
                if src_denied[ev_src]:
                    evidence.source = pcap_ingest.RUNTIME_UNATTRIBUTED_SOURCE
            elif all_denied:
                evidence.source = pcap_ingest.RUNTIME_UNATTRIBUTED_SOURCE


def _prune_denied_pcap_tls_fingerprints(
    endpoint: Endpoint,
    matched: list[pcap_ingest.RemoteEndpoint],
    pcap_app_attr: dict[str, Any],
    *,
    matched_by_source: Sequence[tuple[str, list[pcap_ingest.RemoteEndpoint], Mapping[str, Any]]] | None = None,
) -> None:
    """按来源独立剔除被 UID 归因显式否定的 ja4s/ja4x：端点富化保留允许并集，单条证据仅对自身记录做交集过滤。"""
    groups = (
        list(matched_by_source)
        if matched_by_source is not None
        else [("", matched, pcap_app_attr)]
    )
    any_denied = False
    allowed_ja4s: set[str] = set()
    allowed_ja4x: set[str] = set()
    allowed_by_source: dict[str, tuple[set[str], set[str]]] = {}
    has_labeled_sources = any(bool(label) for label, _, _ in groups)
    for label, remotes, attr_map in groups:
        attr_dict = attr_map if isinstance(attr_map, dict) else dict(attr_map)
        src_s, src_x = allowed_by_source.setdefault(label, (set(), set()))
        for r in remotes:
            denied = runtime_evidence.is_denied(
                runtime_evidence.verdict_for_endpoint(attr_dict, r.proto, r.ip, r.port)
            )
            if denied:
                any_denied = True
                continue
            if r.ip in pcap_ingest._KNOWN_FANZHA or not r.has_payload:
                continue
            src_s.update(r.ja4s)
            src_x.update(r.ja4x)
            allowed_ja4s.update(r.ja4s)
            allowed_ja4x.update(r.ja4x)
    if not any_denied:
        return
    tls_enr = endpoint.enrichment.get("tls")
    if isinstance(tls_enr, dict) and tls_enr.get("tls_verified") is not True:
        for key in ("ja4s", "ja4s_values", "ja4x", "ja4x_values"):
            tls_enr.pop(key, None)
        tls_enr.update(pcap_ingest._pcap_tls_enrichment(allowed_ja4s, allowed_ja4x))
        if not tls_enr:
            endpoint.enrichment.pop("tls", None)
    for evidence in endpoint.evidences:
        if evidence.location != "pcap" or not isinstance(evidence.provenance, dict):
            continue
        ev_src = _ev_capture_source(evidence)
        if has_labeled_sources and ev_src:
            allow_s, allow_x = allowed_by_source.get(ev_src, (set(), set()))
        else:
            allow_s, allow_x = allowed_ja4s, allowed_ja4x
        for pkey, allow_set in (("passive_ja4s", allow_s), ("passive_ja4x", allow_x)):
            raw_vals = evidence.provenance.get(pkey)
            if not isinstance(raw_vals, list):
                evidence.provenance.pop(pkey, None)
                continue
            kept = sorted({str(v) for v in raw_vals if isinstance(v, str) and v in allow_set})[:16]
            if kept:
                evidence.provenance[pkey] = kept
            else:
                evidence.provenance.pop(pkey, None)


def _report_sample_sha256(report: object) -> str | None:
    """只接受报告里已经写明的 64 位样本哈希。没有就不编。"""
    meta = getattr(report, "meta", None)
    if not isinstance(meta, Mapping) and isinstance(report, Mapping):
        meta = report.get("meta")
    if not isinstance(meta, Mapping):
        return None
    sha = meta.get("sample_sha256")
    if not isinstance(sha, str) or len(sha) != 64:
        return None
    lowered = sha.lower()
    if any(character not in "0123456789abcdef" for character in lowered):
        return None
    return lowered


def _discover_android_ui_interaction(
    package: str,
    out_path: Path,
    serial: str | None,
    *,
    mode: str,
    sample_sha256: str | None,
    explicit_plugin: Any | None = None,
) -> Callable[..., object] | None:
    """Lazily load ``fxapk-android-ui`` during live device capture (zero offline cold-start impact)."""
    plugin = explicit_plugin
    if plugin is None:
        try:
            from fxapk.plugins.registry import discover_plugins

            plugins, _statuses = discover_plugins(("android_ui",))
            plugin = next(
                (item for item in plugins if callable(getattr(item, "run_round", None))),
                None,
            )
        except Exception:  # noqa: BLE001 - optional UI plugin discovery must never break capture
            logger.debug("[capture] 惰性发现 android_ui 插件失败（已忽略）", exc_info=True)
            return None
    if plugin is None:
        return None
    target_serial = serial or device.select_target_serial()
    if not target_serial:
        return None
    from fxapk.plugins.contracts import CaptureRoundContext

    def _run_ui(*, deadline_monotonic: float | None = None) -> object:
        return plugin.run_round(CaptureRoundContext(
            serial=target_serial,
            package_name=package,
            round_id="capture",
            round_kind="capture",
            out_dir=out_path,
            sample_sha256=sample_sha256,
            capture_mode=mode,
            deadline_monotonic=deadline_monotonic,
        ))

    return _run_ui


def _capture_webview_cdp(
    package: str,
    out_path: Path,
    serial: str | None,
    *,
    pid: int | None = None,
    report: Any = None,
) -> dict[str, Any] | None:
    """Best-effort Root target-UID WebView CDP DOM capture -> #341 dual-plane correlation."""
    try:
        from fxapk.dynamic.webview_devtools import capture_target_webview_dom

        res = capture_target_webview_dom(package, serial=serial, out_dir=out_path, pid=pid)
    except Exception:  # noqa: BLE001 - WebView CDP is best-effort and must never fail capture
        logger.debug("[capture] WebView CDP 采集异常（已忽略）", exc_info=True)
        return None
    if not isinstance(res, dict) or res.get("status") != "ok":
        return None
    verified = res.get("verified")
    if isinstance(verified, dict) and report is not None and isinstance(getattr(report, "meta", None), dict):
        try:
            from fxapk.core.web_supplement_runtime import apply_verified

            apply_verified(
                report,
                verified,
                publish_dir=str(out_path),
                material_dir=str(out_path / "webview_cdp"),
                live_cdp=True,
                capture_started=True,
            )
        except Exception:  # noqa: BLE001 - dual-plane apply is best-effort
            logger.debug("[capture] WebView CDP 写入双平面评估异常（已忽略）", exc_info=True)
    return {
        "status": "ok",
        "provider": str(res.get("provider") or "fxapk-webview-cdp"),
        "raw_sha256": str(res.get("raw_sha256") or ""),
        "page_count": len(res.get("pages") or []),
        "pages": [
            {
                "url": p.get("url", ""),
                "relative_path": p.get("relative_path", ""),
                "sha256": p.get("sha256", ""),
                "size_bytes": p.get("size_bytes", 0),
                "pid": p.get("pid"),
                "uid": p.get("uid"),
            }
            for p in (res.get("pages") or [])
            if isinstance(p, dict)
        ],
    }


def run(
    package: str,
    out_dir: str = "out",
    duration: int = 60,
    *,
    out: str | None = None,
    serial: str | None = None,
    report: Any = None,
    mode: str = "both",
    allow_behavior_modification: bool = False,
    antidetect: str = "off",
    tls_backend: str = "auto",
    pass_tag: str = "",
    selected_hooks: tuple[str, ...] | None = None,
    interaction: Callable[..., object] | None = None,
    web_observer: Any | None = None,
    android_ui: bool = True,
    android_ui_plugin: Any | None = None,
    webview_cdp: bool = True,
) -> DynamicResult:
    """对运行中的目标应用做真机抓包，提取运行时端点。

    Args:
        package: 目标应用包名（设备上运行/抓包）。
        out_dir: 产物 / 报告输出目录。
        duration: 抓包时长（秒）。
        out: ``out_dir`` 的关键字别名（CLI 以 ``out=`` 调用，与 unpack.run 一致；
             二者取其一，out 优先）。
        serial: 目标设备 serial（多设备/一机多 transport 下钉定那台，由 auto 选定后传入）。
                所有 adb 命令带 ``-s <serial>``、frida 用 ``-D <serial>``；None 时不带 -s、
                frida 用 ``-U``（向后兼容无设备选择的旧路径/测试）。
        report: 静态分析报告（dict / Report / None）。据其规避信号经
                ``capture_plan.decide_capture`` 产出 :class:`CaptureDecision`，
                四条铁律（floor 优先 / 秒退熔断阈值 / 总预算时间盒 / native 预判）真正
                驱动本引擎的行为——治『几小时零产出』。None → 用默认决策（floor 优先、
                秒退阈值 3、预算 60min），向后兼容无 report 的旧路径/测试。

    Returns:
        DynamicResult 契约 dict。前置不满足 → status="skipped" + playbook；
        满足并完成 → status="done"（artifacts/report_paths 填充）；
        过程异常 → status="error"。绝不抛异常给调用方。
        allow_behavior_modification: 第二道行为修改授权门；默认 False（关）。与上层 ``analyze`` / ``auto``
            的网络模式 ``--mode authorized-active`` 正交——二者不合并、互不隐含。未取得该授权时，任何行为修改 shim
            （反检测/root 隐藏）绝不注入。
        antidetect: 行为修改 shim 档位；仅允许 off（默认，不注入）/ java（注入 shim）。java 仅在
            allow_behavior_modification 同时为 True 时才实际注入；native 主仓暂无落点、取该值返回 error。
    """
    if out is not None:
        out_dir = out

    if selected_hooks is not None and (
        not isinstance(selected_hooks, tuple) or not selected_hooks
        or any(not isinstance(name, str) or name not in _SELECTABLE_HOOKS for name in selected_hooks)
    ):
        return empty_result(STATUS_ERROR, "invalid requested hook profile")
    if selected_hooks and "config_consumer" in selected_hooks and "config_body" not in selected_hooks:
        return empty_result(STATUS_ERROR, "config_consumer_requires_config_body")

    # 消费 decide_capture：把静态报告的规避信号落成引擎可读决策（绝不抛，坏 report→默认决策）。
    decision = decide_capture(report)

    # ★#8 抓包模式 → mitm/floor 门控（both=默认；floor-only/no-proxy=不设代理只带外抓；mitm-only=不起
    #    floor）。★须在能力探测之前算：floor-only 不该因缺 mitmproxy 被判缺前置。
    if mode not in _CAPTURE_MODES:
        logger.error("[capture] mode 取值非法：%r（可选 %s）", mode, "/".join(sorted(_CAPTURE_MODES)))
        return empty_result(STATUS_ERROR, f"mode 取值非法：{mode!r}（可选 {'/'.join(sorted(_CAPTURE_MODES))}）")
    # ★行为修改档位校验（第二道授权门在 antidetect 之外，见 allow_behavior_modification）：只允许 off/java/native/both。
    if antidetect not in _ANTIDETECT_MODES:
        logger.error(
            "[capture] antidetect 取值非法：%r（可选 %s）",
            antidetect, "/".join(capabilities.ANTIDETECT_MODES),
        )
        return empty_result(
            STATUS_ERROR,
            f"antidetect 取值非法：{antidetect!r}（可选 {'/'.join(capabilities.ANTIDETECT_MODES)}）",
        )
    if tls_backend not in _TLS_BACKENDS:
        logger.error(
            "[capture] tls_backend 取值非法：%r（可选 %s）",
            tls_backend, "/".join(capabilities.TLS_BACKENDS),
        )
        return empty_result(
            STATUS_ERROR,
            f"tls_backend 取值非法：{tls_backend!r}（可选 {'/'.join(capabilities.TLS_BACKENDS)}）",
        )
    if _validate_pass_tag(pass_tag) is None:
        logger.error("[capture] pass_tag 取值非法：%r", pass_tag)
        return empty_result(STATUS_ERROR, f"pass_tag 取值非法：{pass_tag!r}")
    use_ecapture = (tls_backend != "frida") and (mode != "mitm-only")
    if tls_backend == "ecapture":
        # eCapture 显式模式：零 Frida TLS hook 注入，默认不启 MITM 代理（避免代理腿干扰直连 TLS/QUIC）；
        # 若显式授权行为修改且指定 antidetect（如 Pass-2 旁路轮），仍允许 Frida 注入反检测 shim（不启 TLS unpinning）。
        use_mitm = mode == "mitm-only"
        use_floor = mode != "mitm-only"
        use_frida = bool(allow_behavior_modification and antidetect != "off")
    else:
        use_mitm = mode not in ("floor-only", "no-proxy")
        use_floor = mode != "mitm-only"
        # ★floor-only=纯带外 pcap（反 frida/加固场景）→ 不需要也不注入 frida；其余模式靠 frida 做 SSL unpinning +
        #   运行时 hook。据此条件化前置：floor-only 只要 adb+设备+tcpdump 就能跑，不因缺 frida 被判缺前置而跳过。
        use_frida = mode != "floor-only"

    # 防御：包名源自样本 manifest（不可信）。畸形包名直接拒绝，不下发到 frida/adb。
    if not device.is_valid_package(package):
        logger.error("[capture] 包名形态非法，拒绝抓包：%r", package)
        return empty_result(STATUS_ERROR, f"包名形态非法，拒绝抓包：{package!r}")

    out_path = Path(out_dir)
    try:
        out_path.mkdir(parents=True, exist_ok=True)
    except Exception:
        logger.exception("创建输出目录失败：%s", out_dir)
        result = empty_result(STATUS_ERROR, f"无法创建输出目录 {out_dir}")
        return result

    # --- A1-3：起手用能力矩阵解析本次抓包的能力计划（机器可读的抓包能力快照）----------------
    # 探本次实际可用能力（主机 adb/frida/mitm/tshark + 设备 root/tcpdump）→ resolve(mode) → CapabilityPlan，
    # 序列化后随 runtime_report.json 落进 report.meta['capture_capabilities']。让"floor 底座就绪没有 /
    # 明文最强可达层 / 为何没明文（缺哪些增强）"从散落日志变机器可读。★纯可见性：门控降级仍由下面
    # _detect_missing 兜底（保守、不改既有 skip 语义）；能力探测碰 adb IO，best-effort、异常记空计划、绝不挡抓包。
    plan_dict: dict[str, Any] | None = None
    try:
        available = capability_probe.probe_available(serial)
        plan_dict = capabilities.plan_as_dict(capabilities.resolve(mode, available))
    except Exception:
        logger.exception("[capture] 能力计划解析异常（不影响抓包，记为空计划）")

    # --- 前置能力探测：缺任一 → skipped + 手册（floor-only 不要求 mitmproxy）------
    missing = _detect_missing(serial, require_mitm=use_mitm, require_frida=use_frida)
    if missing:
        reason = "缺少前置条件：" + "、".join(missing)
        logger.info("[capture] %s；返回手册（playbook）", reason)
        result = empty_result(STATUS_SKIPPED, reason)
        result["playbook"] = _build_playbook(package, out_dir, duration)
        notice = _proxy_startup_notice(serial)
        if notice:
            result["playbook"].insert(0, notice)
        return result

    # --- 前置满足：真·抓包编排 ------------------------------------------
    sample_sha = _report_sample_sha256(report)
    effective_interaction = interaction
    if effective_interaction is None and (android_ui or android_ui_plugin is not None):
        effective_interaction = _discover_android_ui_interaction(
            package,
            out_path,
            serial,
            mode=mode,
            sample_sha256=sample_sha,
            explicit_plugin=android_ui_plugin,
        )
    logger.info(
        "[capture] 前置满足，开始真机抓包：package=%s duration=%ds serial=%s "
        "decision(floor_first=%s, retreat_threshold=%d, budget=%ds)",
        package, duration, serial or "(未指定/-U)",
        decision.floor_first, decision.frida_retreat_threshold, decision.total_budget_sec,
    )
    return _capture(
        package, out_path, duration, serial, decision=decision, mitm=use_mitm, floor=use_floor,
        frida=use_frida, ecapture=use_ecapture, tls_backend=tls_backend,
        capabilities_plan=plan_dict,
        allow_behavior_modification=allow_behavior_modification, antidetect=antidetect,
        pass_tag=pass_tag, interaction=effective_interaction, web_observer=web_observer,
        sample_sha256=sample_sha,
        report=report,
        webview_cdp=webview_cdp,
        **({"selected_hooks": selected_hooks} if selected_hooks is not None else {}),
    )


# ---------------------------------------------------------------------------
# 能力探测
# ---------------------------------------------------------------------------


def _detect_missing(
    serial: str | None = None, require_mitm: bool = True, require_frida: bool = True
) -> list[str]:
    """返回缺失的前置条件名列表（空 = 全部就绪）。

    顺序：设备 / frida / mitmproxy。每项探测均走 device 模块（不抛）。
    serial 非空时 frida-server 运行探测钉定那台（多设备消歧）；None 退回旧行为。
    ★#8：``require_mitm=False``（floor-only/no-proxy）时不把 mitmproxy 计入缺失。
    ★floor-only：``require_frida=False`` 时不把 frida / 设备 frida-server 计入缺失——floor-only 是纯带外
    tcpdump（反 frida/加固场景），只要 adb+设备+tcpdump 就能跑，不该因缺 frida 被判缺前置而整体跳过。
    """
    missing: list[str] = []
    try:
        if not device.has_device():
            missing.append("在线 adb 设备")
    except Exception:
        logger.exception("[capture] 设备探测异常，视为无设备")
        missing.append("在线 adb 设备")

    try:
        if require_frida and not device.has_frida():
            missing.append("frida")
    except Exception:
        logger.exception("[capture] frida 探测异常，视为缺失")
        if require_frida:
            missing.append("frida")

    try:
        if require_mitm and not device.has_mitmproxy():
            missing.append("mitmproxy")
    except Exception:
        logger.exception("[capture] mitmproxy 探测异常，视为缺失")
        if require_mitm:
            missing.append("mitmproxy")

    # 设备上 frida-server 是否在跑（与 unpack 口径一致）：host 有 frida CLI 但设备
    # frida-server 没起来时，注入会失败、抓包绕不过证书绑定，应提前判为缺失。floor-only 不注入 frida → 不查。
    if require_frida:
        try:
            if device.has_device() and not device.frida_server_running(serial):
                missing.append("设备上运行中的 frida-server")
        except Exception:
            logger.exception("[capture] frida-server 运行状态探测异常")
            missing.append("设备上运行中的 frida-server")

    return missing


# ---------------------------------------------------------------------------
# 手册（skipped 时给出可手动复现的完整取证步骤）
# ---------------------------------------------------------------------------


def _build_playbook(package: str, out_dir: str, duration: int) -> list[str]:
    """生成手动抓包 playbook（缺前置条件时给操作员照做即可复现）。"""
    flows = str(Path(out_dir) / "flows.mitm")
    return [
        "# 前置：连接已 root 真机/模拟器，安装 frida-server 并启动，主机装 mitmproxy + frida-tools。",
        f"1. 启动抓包代理：mitmdump -w {flows}（监听 {_PROXY_HOST}:{_PROXY_PORT}）。",
        f"2. 让设备走主机代理：adb shell settings put global http_proxy {_PROXY_HOST}:{_PROXY_PORT}",
        f"   （或 USB 反向端口：adb reverse --no-rebind tcp:{_PROXY_PORT} tcp:{_PROXY_PORT}，再把设备代理设为 {_PROXY_HOST}:{_PROXY_PORT}）。",
        "3. 信任 mitmproxy CA：浏览器访问 http://mitm.it 下载 CA，"
        "推为系统级信任证书（Android 7+ 用户证书默认不被 app 信任，需 root 推到 /system/etc/security/cacerts/ "
        "并 chmod 644，按 subject_hash_old 命名 <hash>.0）。",
        "4. 解除证书绑定（cert pinning）：frida 注入通用 SSL unpinning 脚本并启动 app："
        f"frida -U -f {package} -l unpinning.js -q  （老版 frida-tools<14 才加 --no-pause）"
        "（unpinning.js 内容见本模块 FRIDA_UNPINNING_JS：覆盖 OkHttp3 CertificatePinner / "
        "X509TrustManager / TrustManagerImpl）。",
        f"5. 操作 app（登录/支付/拉配置等触发网络），持续约 {duration} 秒采集流量。",
        f"6. 停止 mitmdump，得到 {flows}；用 mitmproxy python 包读取流提取 host/url，"
        "归为运行时端点（source=runtime）写入 runtime_report.json。",
        "7. 还原设备：按抓包前的全局代理记录逐项核对；只移除本次创建的转发。",
    ]


# ---------------------------------------------------------------------------
# 真·抓包编排
# ---------------------------------------------------------------------------


def _record_ui_interaction(
    interaction: Callable[..., object],
    deadline: float,
    pass_tag: str,
    ui_observations: list[dict[str, Any]],
    playbook: list[str],
    warnings: list[str],
) -> None:
    try:
        interaction_result = _invoke_interaction(interaction, deadline_monotonic=deadline)
        if isinstance(interaction_result, dict):
            observation = dict(interaction_result)
            observation.setdefault("round_id", pass_tag or "capture")
            observation.setdefault("observed_at", time.time())
            observation.setdefault("status", "complete")
            try:
                json.dumps(observation, ensure_ascii=False)
                ui_observations.append(observation)
            except (TypeError, ValueError):
                logger.exception("[capture] UI interaction result is not JSON serializable")
                warnings.append("UI interaction result not serializable")
        playbook.append(f"UI interaction completed: {type(interaction_result).__name__}")
    except Exception as exc:  # noqa: BLE001 - UI failure must not skip capture cleanup
        logger.exception("[capture] UI interaction failed")
        playbook.append(f"UI interaction failed: {type(exc).__name__}")
        warnings.append(f"UI interaction failed: {type(exc).__name__}")


_READY_STARTUP_SEC = 2.0


def overlap_web_observation(
    *,
    interaction: Callable[..., object] | None,
    web_observer: Any,
    deadline: float | None,
    window_seconds: float,
    ui_observations: list[dict[str, Any]] | None = None,
    playbook: list[str] | None = None,
    warnings: list[str] | None = None,
    pass_tag: str = "",
) -> dict[str, Any] | None:
    """Start observation, wait briefly for ready, then run UI inside the same window.

    The window length is ``window_seconds`` measured from this call. Ready and UI
    time is not added on top of that budget. Observer failures stay in the receipt
    and still run the original UI callback. The observer is always finished.
    """
    start = _monotonic()
    end = start + max(0.0, float(window_seconds))
    if deadline is not None:
        end = min(end, deadline)
    ready_end = min(end, start + _READY_STARTUP_SEC)
    receipt: dict[str, Any] | None = None
    ready = "failed"
    try:
        try:
            web_observer.start(end)
        except Exception:
            logger.exception("[capture] web observation start failed")
            ready = "failed"
        else:
            try:
                ready = web_observer.wait_ready(ready_end)
            except Exception:
                logger.exception("[capture] web observation readiness failed")
                ready = "failed"
        if interaction is not None and _monotonic() < end:
            if ui_observations is not None and playbook is not None and warnings is not None:
                _record_ui_interaction(
                    interaction, end, pass_tag, ui_observations, playbook, warnings,
                )
            else:
                try:
                    _invoke_interaction(interaction, deadline_monotonic=end)
                except Exception:
                    logger.exception("[capture] UI interaction during web observation failed")
        leftover = end - _monotonic()
        if leftover > 0:
            _wait(leftover)
    finally:
        try:
            finished = web_observer.finish()
            if isinstance(finished, dict):
                receipt = finished
        except Exception:
            logger.exception("[capture] web observation cleanup failed")
            receipt = {"status": "failed", "reason": "parse_failed", "live_cdp": False}
    if receipt is not None and ready == "timeout" and receipt.get("status") not in {"ok", "executed", "unavailable"}:
        receipt["reason"] = "timeout"
        receipt["status"] = "failed"
    return receipt


def _capture(
    package: str,
    out_path: Path,
    duration: int,
    serial: str | None = None,
    *,
    decision: CaptureDecision | None = None,
    mitm: bool = True,
    floor: bool = True,
    frida: bool = True,
    ecapture: bool = False,
    tls_backend: str = "auto",
    capabilities_plan: dict[str, Any] | None = None,
    allow_behavior_modification: bool = False,
    antidetect: str = "off",
    pass_tag: str = "",
    selected_hooks: tuple[str, ...] | None = None,
    interaction: Callable[..., object] | None = None,
    web_observer: Any | None = None,
    sample_sha256: str | None = None,
    report: Any = None,
    webview_cdp: bool = True,
) -> DynamicResult:
    """编排 mitmdump + adb 代理 + frida unpinning + 启 app，到时停并解析流量。

    ★#8 抓包模式：``mitm``=False（floor-only）跳过 mitmdump+全局代理、只靠带外 pcap（加固 IM /
    反 frida 场景不设代理更稳）；``floor``=False（mitm-only）不起 floor。默认两者都开（both）。

    所有子进程在 finally 中清理（terminate→kill），proxy/reverse 在 finally 还原。
    serial 一路传给所有 adb 调用（reverse/proxy/CA/收尾 pull）与 frida 注入（-D 设备选择）；
    未指定 serial 时为涉及设备状态的操作解析一次 ADB 序列号，不能钉定设备时不写入。

    ``decision``（:class:`CaptureDecision`）把 capture_plan 四律落到引擎行为：
    ① floor_first → 起手先起带外 pcap 保底（``_start_floor_pcap``），收尾停之；
    ② frida_retreat_threshold → frida 秒退累计达阈值即弃 frida、退 floor（不死磕明文）；
    ③ total_budget_sec → 采集总耗时超预算即交付已捕获部分（budget_exceeded 标记）；
    None → 用 ``decide_capture(None)`` 默认决策（floor 优先、阈值 3、预算 60min）。
    """
    # TODO(real-device): 需真机验证后方可依赖——floor pcap 起停、frida 会话 liveness、
    # 秒退熔断、预算超时交付部分，均在真机上才有真实副作用；单测一律 mock 这些接口。
    if decision is None:
        decision = decide_capture(None)
    result = empty_result(STATUS_DONE, "")
    playbook: list[str] = []
    flows_file = out_path / "flows.mitm"
    # ③ 时间盒：采集起点（_monotonic 可 monkeypatch）。超 decision.total_budget_sec 交付部分。
    capture_started_at = _monotonic()
    capture_deadline = capture_started_at + decision.total_budget_sec
    budget_exceeded = False
    # ① floor：带外 pcap 保底 runner 句柄（floor_first 时起手启动，finally 收尾停）。
    floor_handle: Any = None
    floor_pcap: Path | None = None  # 收尾 adb pull 落盘的本地 floor.pcap（供 artifacts / 后续 pcap-leads）。
    ecapture_handle: _EcaptureHandle | None = None
    ecapture_pcapng: Path | None = None
    ecapture_receipt: dict[str, Any] = {}
    uid_snapshot: Path | None = None  # ★P1(#10)：抓包窗口末抓的目标 UID socket 快照（供把 pcap 接入节点绑 app）。
    webview_cdp_summary: dict[str, Any] | None = None
    socket_sampler: _SocketSampler | None = None
    socket_timeline: Path | None = None  # 抓包窗口内持续采样，补 uid_snapshot 漏掉的短连接。

    mitm_proc: subprocess.Popen[bytes] | None = None
    frida_proc: subprocess.Popen[bytes] | None = None
    frida_proc_exited = False
    # 窗口前 frida 就绪投影：未走到投影点（启动阶段异常）即 unobserved，不推断。
    frida_readiness: dict[str, Any] = _frida_readiness_projection(
        frida_requested=bool(frida), version_match_ok=None, session_alive=False,
        subprocess_started=False, subprocess_exited=False, retreated=False, observed=False,
    )
    # P0 运行时密钥 hook：frida-core 会话（带 crypto 回传）+ 其收集到的活体 crypto 事件。
    # frida-core 不可用/注入失败时 frida_session 保持 None、回退 subprocess（无 key 回传）。
    frida_session: Any = None
    frida_script: Any = None
    observed_pid: int | None = None
    # ★P0-a sticky：本轮是否**曾经**把行为修改 shim 注入进目标进程（script.load()+resume() 成功即置位，
    #   **绝不回退**）。不能用 frida_session 代替：会话秒退时它会被清成 None，但 MITM/floor 早在注入前就
    #   已开录、且收尾统一解析同一批文件——秒退前 grace 期内那段流量**已被 shim 诱导**。若按 frida_session
    #   判，就会把这段诱导流量标成 original-runtime（最危险的假标签：放行诱导证据升"实连已观测"/complete）。
    shim_injected_ever = False
    # ★秒退熔断计数：必须在函数顶部初始化——收尾组装 capture_signals 时无条件读它们，而 floor-only /
    #   前置失败等路径根本走不到下面注入段的赋值处（曾因此 UnboundLocalError）。
    retreat_count = 0
    retreated = False
    #: 传给 _start_frida_session 的可变信使：它在 script.load() 成功那一刻即置 injected=True，
    #: 使「已注入」这个事实不依赖函数能否正常返回（load→return 之间抛异常也返回 (None, None)）。
    shim_state: dict[str, bool] = {}
    probe_state = probe_coverage.new_probe_state(
        package=package,
        requested_hooks=selected_hooks,
        frida_requested=frida,
        pass_tag=pass_tag or None,
        sample_sha256=sample_sha256,
    )
    crypto_events: list[dict[str, Any]] = []
    jsbridge_events: list[dict[str, Any]] = []  # P1：运行时 JS-bridge 暴露面/调用
    sensitive_api_events: list[dict[str, Any]] = []  # P1：运行时敏感 API 调用
    antidetect_events: list[dict[str, Any]] = []  # P3：样本自我检测（root/模拟器/frida）
    # P2：运行时凭据（OkHttp 加密前明文 token/手机号 + 收尾 adb pull shared_prefs 落地凭据）。
    credential_events: list[dict[str, Any]] = []
    # P2：运行时落地库导出（SQLCipher hook 导明文 .plain.db + 收尾 adb pull databases 回 dump_db/）。
    sqlcipher_events: list[dict[str, Any]] = []
    exported_db_tmp: str | None = _new_exported_db_tmp() if frida else None
    exported_db_tmp_ready = False
    # 第二波：运行时剪贴板链上地址（受害人复制转账入口）。★ 隐私护栏：normalize 抽地址丢全文，
    # 此 sink 只存抽出的链上地址，剪贴板全文绝不入此 sink/落盘。
    clipboard_events: list[dict[str, Any]] = []
    # 第二波（最后）：无障碍远控（被劫持目标银行/支付包名清单 + 远控手势/全局动作 + 屏幕录制）。
    # ★ launch-only 抓不到，多数需引导式人工动态——多数情况下此 sink 为空，属预期。
    remote_control_events: list[dict[str, Any]] = []
    config_body_artifacts: list[dict[str, Any]] = []
    addressing_sessions: list[Any] = []
    proxy_set = False
    proxy_attempted = False  # 是否尝试过写设备代理（读回未确认也要在 finally 清理，避免遗留死代理）
    reverse_set = False
    original_proxy: dict[str, str] | None = None
    proxy_write = _ProxyWriteReceipt()
    proxy_cleanup = "not_needed"
    reverse_cleanup = "not_needed"
    cleanup_serial = _device_cleanup_serial(serial)
    allow_tls_unpinning = bool(mitm and tls_backend != "ecapture")
    # 抓包加固产生的告警（CA 未装系统库 / frida 版本不一致），收尾并入 reason，
    # 不假成功——但都不阻断抓包（HTTP 仍可抓；frida 不匹配仍尝试注入）。
    warnings: list[str] = []
    ui_observations: list[dict[str, Any]] = []

    try:
        notice = _proxy_startup_notice(cleanup_serial)
        if notice:
            playbook.append(notice)
            warnings.append(notice)

        # 0) HTTPS 命门：把 mitmproxy CA 装入设备系统信任库。失败不中止抓包
        #    （HTTP 仍可抓），但把降级原因写进 playbook + reason，确保不假成功。
        if mitm:  # ★#8：floor-only 不走 mitm，就不该往设备系统信任库装 mitmproxy CA。
            ca = provision.ensure_mitm_ca(serial, on_progress=None)
            if ca.get("ok"):
                playbook.append(f"mitmproxy CA 已就绪（{ca.get('action', '')}）")
            else:
                ca_detail = str(ca.get("detail") or "CA 未装入系统信任库")
                warn = f"CA 未装入系统信任库：{ca_detail}，HTTPS 可能仅密文"
                logger.warning("[capture] %s", warn)
                playbook.append(warn)
                warnings.append(warn)

        # 0.5) frida 主机/设备版本一致性校验。不一致不阻断（仍注入），但写入告警。
        match_ok, match_msg = _check_frida_version_match(serial)
        if not match_ok:
            logger.warning("[capture] %s", match_msg)
            playbook.append(match_msg)
            warnings.append(match_msg)

        # 1) 起 mitmdump（-w flows.mitm）。超时 = duration + 缓冲。★#8：floor-only 模式跳过 mitm+代理，
        #    只靠带外 pcap（加固 IM / 反 frida 场景常用：不设代理、直连流量交 floor 抓）。
        proxy_baseline: dict[str, str] | None = None
        if mitm:
            can_read, baseline = (
                _proxy_settings_residue(cleanup_serial) if cleanup_serial is not None else (False, {})
            )
            if not can_read or not _proxy_inactive(baseline):
                notice = "全局代理已有配置或状态无法核验，跳过写入并保留设备设置"
                warnings.append(notice)
                playbook.append(notice)
            else:
                reverse_set = _adb_reverse(cleanup_serial)
                if not reverse_set:
                    notice = "adb reverse 未确认建立，跳过设置全局代理，以免设备断网"
                    warnings.append(notice)
                    playbook.append(notice)
                elif _reverse_destination(cleanup_serial) != (True, f"tcp:{_PROXY_PORT}"):
                    notice = "adb reverse 已申请但未核验，跳过设置全局代理"
                    playbook.append(notice)
                    warnings.append(notice)
                else:
                    proxy_baseline = baseline
        if proxy_baseline is not None:
            mitm_proc = _start_mitmdump(flows_file)
            playbook.append(f"启动 mitmdump -w {flows_file}（监听 {_PROXY_HOST}:{_PROXY_PORT}）")
            # 存活确认：mitmdump 若因端口被占用 / 证书目录不可写 / 参数不支持而当场退出，
            # Popen 本身不抛——必须主动检测，否则会照常 sleep 满 duration 并以"成功 0 端点"
            # 收尾，把"代理根本没起来"静默成"真的没抓到"。
            if mitm_proc is not None and mitm_proc.poll() is not None:
                err = _read_proc_stderr(mitm_proc)
                msg = (
                    f"mitmdump 启动后立即退出（端口 {_PROXY_PORT} 被占用 / 证书目录不可写 / "
                    f"参数不支持？）stderr 尾部：{err}"
                )
                logger.error("[capture] %s", msg)
                result["status"] = STATUS_ERROR
                result["reason"] = msg
                raise _MitmStartupError(msg)
        elif not mitm:
            playbook.append("floor-only 模式：跳过 mitmdump + 全局代理，仅靠带外 pcap")

        # 2) ① floor 优先（**起手先起，必须在设全局代理之前**）：不碰 App 本体先起带外 pcap 保底。
        #    为何在代理前：设全局代理后，遵守代理的 app 连的是 127.0.0.1:8080（代理腿），设备侧
        #    tcpdump 只会抓到 loopback、抓不到真实后端 IP（pcap-leads 又过滤 loopback → floor 白抓）。
        #    起手先起 → 捕获 app 的**直连**流量（反 frida/pinning/native、绕过代理的 app 正是 floor
        #    的目标场景）。遵守代理的 app 其真实后端 IP 另由 mitm 的 server_conn.peername 在
        #    _parse_flows 取得——两者互补，不重复。真机依赖封成可注入 runner，单测 mock。
        # TODO(real-device): -i any 接口名 / tcpdump AF_PACKET 权限需真机对齐。
        if floor and decision.floor_first:  # ★#8：mitm-only 模式不起 floor
            floor_handle = _start_floor_pcap(package, out_path, serial, pass_tag=pass_tag)
            if floor_handle is not None:
                playbook.append("① floor 保底：已起带外 pcap（代理前起手，抓直连后端 IP；零产出不可接受）")
                logger.info("[capture] floor 带外 pcap 已启动（保底，代理前起手）")
            else:
                logger.info("[capture] floor 带外 pcap 未起（无设备侧 runner），仅靠主抓包链")

        if ecapture:
            ecapture_handle = _maybe_start_ecapture(
                package, out_path, cleanup_serial,
                pass_tag=pass_tag, observed_pid=observed_pid,
                tls_backend=tls_backend, playbook=playbook, warnings=warnings,
                receipt=ecapture_receipt,
            )

        # Start UID sampling before either Frida path can spawn/resume the app.
        # Startup connections may finish before the later UI callback begins.
        if _budget_remaining(capture_started_at, decision.total_budget_sec) > 0:
            try:
                socket_sampler = _SocketSampler(package, out_path, serial)
                socket_sampler.start()
            except Exception:
                logger.exception("[capture] 初始化 socket 时间线采样失败（忽略）")
                socket_sampler = None

        # 3) adb 代理 + reverse，把设备流量回流到主机 mitmproxy。★#8：floor-only 模式跳过（无代理）。
        if proxy_baseline is not None:
            if not _mitm_port_ready():
                notice = "主机抓包代理端口未就绪，跳过设置全局代理，以免设备断网"
                warnings.append(notice)
                playbook.append(notice)
            elif _reverse_destination(cleanup_serial) != (True, f"tcp:{_PROXY_PORT}"):
                notice = "adb reverse 归属无法复核，跳过设置全局代理"
                warnings.append(notice)
                playbook.append(notice)
            elif _proxy_settings_residue(cleanup_serial) != (True, proxy_baseline):
                notice = "设备全局代理已变化或无法核验，保留设备设置"
                warnings.append(notice)
                playbook.append(notice)
            else:
                original_proxy = proxy_baseline
                proxy_attempted = True
                proxy_set = _adb_set_proxy(cleanup_serial, receipt=proxy_write)
                if proxy_set:
                    playbook.append(f"adb 设全局代理 {_PROXY_HOST}:{_PROXY_PORT}")

        # 4) frida 注入：优先 frida-core 通道（SSL unpinning + 运行时密钥 hook，可回传活体 key）；
        #    frida-core 不可用 / attach 失败 → 回退现有 subprocess 路径（仅 unpinning，无 key 回传）。
        #    两路都 best-effort、失败不阻断抓包（HTTP 仍可抓）。
        #    ② 秒退熔断：会话建立后做 liveness（resume 后进程是否秒退）；秒退累计达
        #    decision.frida_retreat_threshold 即弃 frida、退 floor（不死磕明文）。
        # TODO(real-device): 需真机验证后方可依赖——liveness/秒退计数只有真机才有真实副作用。
        if not frida:  # ★floor-only：纯带外 pcap，不注入 frida（契合反 frida/加固场景、不触发样本自检）。
            playbook.append("floor-only 模式：跳过 frida 注入（仅带外 pcap，不触发反 frida 检测）")
        else:
            exported_db_tmp_ready = _cleanup_exported_db_tmp(exported_db_tmp, serial)
        while frida:  # floor-only（frida=False）跳过整段注入；其余模式等价 while True（靠内部 break 退出）
            frida_session, frida_script = _start_frida_session(
                package,
                crypto_events,
                jsbridge_events,
                sensitive_api_events,
                antidetect_events,
                credential_events,
                sqlcipher_events,
                clipboard_events,
                remote_control_events,
                serial=serial,
                allow_behavior_modification=allow_behavior_modification,
                antidetect=antidetect,
                shim_state=shim_state,
                probe_state=probe_state,
                enable_tls_unpinning=allow_tls_unpinning,
                **({"selected_hooks": selected_hooks} if selected_hooks is not None else {}),
                **({"config_body_sink": config_body_artifacts, "config_body_directory": out_path, "addressing_event_sink": addressing_sessions}
                   if selected_hooks and "config_body" in selected_hooks else {}),
            )
            if frida_session is not None:
                raw_pid = getattr(frida_session, "pid", None)
                if isinstance(raw_pid, int) and not isinstance(raw_pid, bool):
                    observed_pid = raw_pid
            # ★sticky OR：以 shim_state 为准，而非返回值。shim 在 script.load() 那一刻就已进入目标进程，
            #   而 load→return 之间任何异常都会让本次调用返回 (None, None)（那段流量却已被诱导）。
            #   只按返回值置位会漏掉这个窗口 → 假 original。OR 语义保证曾注入过就永不回退。
            if shim_state.get("injected"):
                shim_injected_ever = True
            if frida_session is None:
                break  # frida-core 不可用/注入失败 → 回退 subprocess（下方处理）。
            # frida-core liveness（治默认路径假成功）：resume 后短暂等待再验进程存活；
            # 死了就像 subprocess 秒退一样降级，绝不再报假成功。
            _wait(_FRIDA_GRACE)
            if _frida_session_alive(frida_session):
                playbook.append(
                    f"frida-core 注入{'SSL unpinning + ' if mitm else ''}运行时观察 hook 并启动 {package}"
                    "（hook 就绪与活体 key 回传待收尾按 hook_ready_status 确认）"
                )
                # ★codex 真机 BUG2：此处仅"会话存活"，hook 是否真装上要到收尾 _frida_hook_status 才知；
                #   不预断"hook 生效"，以免日志与最终 hook_ready_status=unconfirmed 自相矛盾、误导使用者。
                logger.info(
                    "[capture] frida-core 会话已建立且存活；运行时密钥 hook 就绪状态待收尾确认"
                    "（见 capture_signals.hook_ready_status）"
                )
                break
            # 会话秒退：清理这次的死会话，计一次秒退。
            _teardown_frida_session(frida_session, frida_script, serial)
            frida_session, frida_script = None, None
            retreat_count += 1
            warn = (
                f"frida-core 会话秒退（第 {retreat_count}/{decision.frida_retreat_threshold} 次，"
                "版本不匹配 / 样本自我检测 / spawn 失败？）；HTTPS 可能仅密文"
            )
            logger.warning("[capture] %s", warn)
            playbook.append(warn)
            warnings.append(warn)
            if retreat_count >= decision.frida_retreat_threshold:
                # ② 达秒退阈值：弃 frida，退 floor（带外 pcap 已保底，别再死磕明文）。
                fell = (
                    "② 秒退熔断：frida 秒退累计达阈值，弃 frida、退 floor 带外 pcap 保底"
                    "（接入节点已够调证，明文是上限不是底线）"
                )
                logger.warning("[capture] %s", fell)
                playbook.append(fell)
                warnings.append(fell)
                retreated = True
                break

        # 退 floor 后不回退 subprocess frida——但**仅当 floor 真起来了**(floor_handle 非 None)。
        # floor 是桩 / 设备侧不可用时(handle=None)并没真退成 floor,subprocess frida 仍是唯一的
        # unpinning 兜底,不能连它一起丢,否则 pinned HTTPS 只剩密文(codex review 复核 P2)。
        if allow_tls_unpinning and frida and frida_session is None and not (retreated and floor_handle is not None):
            frida_proc = _start_frida_unpinning(package, out_path, serial)
        if frida and frida_session is None and frida_proc is None:
            # 未起 frida（缺 frida / 写脚本失败 / 秒退熔断退 floor）→ 无 unpinning，HTTPS 可能仅密文。
            # ★floor-only（frida=False）本就不注入 frida、不该刷此告警——已由上方"跳过 frida 注入"说明覆盖。
            warn = (
                "frida 未启动（缺 frida / 脚本写出失败 / 秒退退 floor），无 SSL unpinning，HTTPS 可能仅密文"
                if mitm else
                "运行时观察探针未启动；不回退 TLS 修改脚本，保留 floor 材料，本轮探针覆盖不可用"
            )
            logger.warning("[capture] %s", warn)
            playbook.append(warn)
            warnings.append(warn)
        elif frida_proc is not None:
            # 存活检测：frida 若因 frida-server 版本不匹配 / 包名不存在 / spawn 失败而
            # 瞬间退出，Popen 不抛——必须主动检测，否则会照常 sleep 满 duration 并以
            # "成功"收尾，把"unpinning 根本没生效（HTTPS 仅密文）"静默成假成功。
            # 与 CA 失败路径一致：不阻断（HTTP 仍可抓），但如实降级写入 reason/playbook。
            playbook.append(f"frida 注入 SSL unpinning 并启动 {package}")
            _wait(_FRIDA_GRACE)
            frida_proc_exited = frida_proc.poll() is not None
            if frida_proc_exited:
                err = _read_proc_stderr(frida_proc)
                warn = (
                    f"frida 注入失败/秒退（frida-server 版本不匹配 / 包名不存在 / "
                    f"spawn 失败？）stderr 尾部：{err}；HTTPS 可能仅密文"
                    f"{device.frida_spawn_hint(err)}"
                )
                logger.warning("[capture] %s", warn)
                playbook.append(warn)
                warnings.append(warn)

        # 窗口前就绪投影：只转述上面已测得的状态（版本校验 / 会话存活 / 秒退 / 子进程存活），不新增探测。
        frida_readiness = _frida_readiness_projection(
            frida_requested=bool(frida),
            version_match_ok=bool(match_ok),
            session_alive=frida_session is not None,
            subprocess_started=frida_proc is not None,
            subprocess_exited=frida_proc_exited,
            retreated=bool(retreated),
            # 只读内存中已有的 probe_state 字典（注册回报），不调 _frida_session_alive / 设备方法、不新增采集。
            pre_window_hook_status=(
                _frida_hook_status(frida_session, probe_state)
                if frida_session is not None and isinstance(probe_state, dict) else None
            ),
            bridge_status=_frida_bridge_status(frida_session),
        )

        # 4) 抓 duration 秒——③ 时间盒：受 decision.total_budget_sec 约束，超预算交付已捕获部分。
        playbook.append(f"采集流量约 {duration} 秒")
        budget_left = _budget_remaining(capture_started_at, decision.total_budget_sec)
        wait_for = 0.0
        if budget_left <= 0:
            budget_exceeded = True
            warn = (
                f"③ 时间盒：抓包总预算 {decision.total_budget_sec}s 已耗尽，"
                "交付已捕获部分（不无限磨）"
            )
            logger.warning("[capture] %s", warn)
            playbook.append(warn)
            warnings.append(warn)
        else:
            wait_for = float(min(duration, budget_left))
            if wait_for < duration:
                budget_exceeded = True
                warn = (
                    f"③ 时间盒：剩余预算 {int(budget_left)}s 不足 {duration}s，"
                    "采集缩短并交付已捕获部分（不无限磨）"
                )
                logger.warning("[capture] %s", warn)
                playbook.append(warn)
                warnings.append(warn)
        if web_observer is None:
            window_end = min(capture_deadline, _monotonic() + wait_for)
            if interaction is not None and _monotonic() < window_end:
                _record_ui_interaction(
                    interaction, window_end, pass_tag, ui_observations, playbook, warnings,
                )
            leftover = window_end - _monotonic()
            if leftover > 0:
                _wait(leftover)
        else:
            web_receipt = overlap_web_observation(
                interaction=interaction,
                web_observer=web_observer,
                deadline=capture_deadline,
                window_seconds=wait_for,
                ui_observations=ui_observations,
                playbook=playbook,
                warnings=warnings,
                pass_tag=pass_tag,
            )
            if isinstance(web_receipt, dict):
                result["web_observation"] = {
                    "status": web_receipt.get("status") if web_receipt.get("status") in {
                        "ok", "skipped", "failed", "unavailable", "executed",
                    } else "failed",
                    "reason": str(web_receipt.get("reason") or "parse_failed"),
                    "live_cdp": bool(web_receipt.get("live_cdp")),
                }
        if socket_sampler is not None:
            socket_timeline = socket_sampler.stop()
            socket_sampler = None
        # ★P1(#10)：抓包窗口末、app 仍活、连接仍在时抓目标 UID 的 socket 快照——供把带外整机
        #   pcap 的接入节点绑定到【本 app】的连接（整机 pcap 未绑 UID 时的锚）。best-effort、不阻断。
        uid_snapshot = _capture_uid_socket_snapshot(package, out_path, serial)
        if webview_cdp:
            webview_cdp_summary = _capture_webview_cdp(
                package, out_path, serial, pid=observed_pid, report=report,
            )

    except _MitmStartupError:
        # status/reason 已在抛出点设好；跳到 finally 清理（mitmdump 已死，其它子进程未起）。
        pass
    except Exception:
        logger.exception("[capture] 抓包编排过程异常")
        result["status"] = STATUS_ERROR
        result["reason"] = "抓包编排过程异常（详见日志）"
    finally:
        # 5) 清理：先停 frida（让 app 网络收尾），再撤代理/reverse，最后停 mitmdump（落盘）。
        # 先停 socket 采样：异常/中断也要交付已经观察到的短连接，且此时 app 仍活。
        if socket_sampler is not None:
            try:
                socket_timeline = socket_sampler.stop()
            except Exception:
                logger.exception("[capture] 清理 socket 时间线采样失败（忽略）")
            socket_sampler = None
        try:
            # P2：收尾在 kill app 前 adb pull shared_prefs（app 活着时 prefs 多已 flush 到磁盘），
            #     抠登录态/凭据进 credential_events（best-effort，失败不影响抓包/其它事件）。
            _pull_shared_prefs_credentials(package, out_path, credential_events, serial)
            # P2：把 SQLCipher hook 导出的 *.plain.db（及普通 SQLite databases/*）adb pull 回
            #     out/dump_db/，并把回拉后的本地路径回填 sqlcipher_events.plain_path（供 merge 只读抠值）。
            _pull_exported_databases(
                package,
                out_path,
                sqlcipher_events,
                serial,
                remote_tmp_dir=(exported_db_tmp if exported_db_tmp_ready else None),
            )
            _terminate(frida_proc, "frida")
            _teardown_frida_session(frida_session, frida_script, serial)
        finally:
            if exported_db_tmp is not None:
                _cleanup_exported_db_tmp(exported_db_tmp, serial)
        # ① floor：收尾停带外 pcap（起手起过才停；handle=None 说明没起、无需停）。
        if floor_handle is not None:
            floor_pcap = _stop_floor_pcap(floor_handle, out_path)
            if floor_pcap is not None:
                playbook.append(f"① floor 保底：带外 pcap 已停并落盘 {floor_pcap.name}")
            else:
                playbook.append("① floor 保底：带外 pcap 收尾未取到（降级，见日志）")
        if ecapture_handle is not None:
            ecapture_pcapng, ecapture_keylog = _stop_ecapture(ecapture_handle, out_path)
            _record_ecapture_stop_warnings(ecapture_handle, playbook, warnings)
            if ecapture_pcapng is not None:
                key_note = f" + DSB 密钥已写入 {ecapture_keylog.name}" if ecapture_keylog else ""
                playbook.append(f"eCapture：内核捕获已停并落盘 {ecapture_pcapng.name}{key_note}")
            else:
                playbook.append("eCapture：内核捕获收尾未取到 pcapng（降级，见日志）")
        proxy_restored = True
        if proxy_attempted and original_proxy is not None:
            proxy_cleanup = _restore_proxy(cleanup_serial, original_proxy, proxy_write.acknowledged or proxy_set)
            proxy_restored = proxy_cleanup in ("restored", "external_preserved")
            if proxy_cleanup == "restored":
                playbook.append("还原：已核对设备全局代理五项设置")
            elif proxy_cleanup == "external_preserved":
                playbook.append("收尾：保留外部更改的全局代理，未覆盖")
            else:
                notice = "收尾：全局代理未确认恢复；保留现状，请核对设备代理设置"
                playbook.append(notice)
                warnings.append(notice)
        if reverse_set and proxy_restored:
            reverse_cleanup = _adb_remove_reverse(cleanup_serial)
            if reverse_cleanup == "removed":
                playbook.append("还原：已读回确认本轮 adb reverse 不存在")
            elif reverse_cleanup == "external_preserved":
                playbook.append("收尾：反向转发已被外部更改，未移除")
            else:
                notice = "收尾：本轮 adb reverse 未确认移除，请核对设备转发表"
                playbook.append(notice)
                warnings.append(notice)
        elif reverse_set:
            reverse_cleanup = "retained_for_connectivity"
            playbook.append("保留本轮 adb reverse：代理恢复未确认，贸然移除可能断网")
        elif mitm:
            reverse_cleanup = "not_confirmed"
        if proxy_restored:
            _terminate(mitm_proc, "mitmdump")
        else:
            playbook.append(
                "保留 mitmdump 进程：设备代理未能还原，停掉它会让设备彻底断网"
                "（清完代理键后请手动结束该进程）"
            )

    # 6) 解析 flows，提运行时端点，写 runtime_report.json。
    mitm_channel_ok = proxy_set and reverse_set
    artifacts: list[str] = []
    if mitm_channel_ok and flows_file.exists():
        artifacts.append(str(flows_file))
    if floor_pcap is not None and floor_pcap.is_file():
        # ① floor 带外 pcap 作产物（mitm 明文之外的接入节点兜底：反 frida/pinning/native 时的穿透锚点）。
        artifacts.append(str(floor_pcap))
    if ecapture_pcapng is not None and ecapture_pcapng.is_file():
        artifacts.append(str(ecapture_pcapng))
    if uid_snapshot is not None and uid_snapshot.is_file():
        # ★P1(#10)：UID socket 快照作产物，供人工把 floor.pcap 接入节点绑定到本 app 的连接。
        artifacts.append(str(uid_snapshot))
        playbook.append(f"UID socket 快照：{uid_snapshot.name}（把带外 pcap 接入节点绑定到 app 连接）")
    if socket_timeline is not None and socket_timeline.is_file():
        artifacts.append(str(socket_timeline))
        playbook.append(
            f"UID socket 时间线：{socket_timeline.name}（周期采样，补窗口末快照漏掉的短连接）"
        )

    endpoints = _parse_flows(flows_file) if mitm_channel_ok else []
    mitm_endpoints = list(endpoints)
    # ① floor 自动并入：带外 pcap 的接入节点作 runtime 端点并进 endpoints（mitm 0 端点时靠它兜底，
    #    治零产出）。IP 侧不在此判噪音——交下游 asn 富化 + infra 归属分级（Google/云 IP 自动判第三方
    #    基础设施并在报告折叠）；域名侧（SNI/DNS）按 OS/GMS/连通性 host 名单折叠明显噪音。绝不因
    #    floor 解析失败影响主报告（pcap 仍作产物留档）。
    floor_summary = None  # 解析一次，供并入端点与 UID 归因复用（复审 #5：避免重复全量解析大 pcap）
    # 被判为「已知反诈拦截节点」而未升为 runtime 端点的对端。★必须活到 capture_signals：
    #   playbook 只在 run() 的返回值里，转交/离线复审 runtime_report.json 的人看不到，而这条
    #   排除直接判「无需调证」、且靠人工维护的名单命中——名单误收导致的端点消失必须能从
    #   持久产物里审计出来。
    intercept_excluded: list[str] = []
    if floor_pcap is not None and floor_pcap.is_file():
        try:
            noise_patterns = _load_noise_patterns()
            floor_summary = pcap_ingest.parse_pcap(str(floor_pcap))
            if getattr(floor_summary, "parse_status", "ok") != "ok":
                # 解析/采集失败：空结果不代表零流量——显式记入 playbook，别让下游把它当"抓到零业务流量"。
                playbook.append(
                    f"① floor：带外 pcap 解析未成功（{floor_summary.parse_status}）——"
                    f"空结果不代表零流量，{floor_pcap.name} 留档待核"
                )
            ingest_stats: dict[str, object] = {}
            floor_eps = pcap_ingest.to_runtime_endpoints(floor_summary, stats=ingest_stats)
            # ★被当作反诈拦截节点排除的对端必须写进 playbook：那条排除直接判「无需调证」，
            #   是全仓降噪里唯一的例外通道，且命中与否取决于一份人工维护的常量名单。此前它
            #   静默丢弃、计数还与「无载荷」混在同一行日志里——名单若收错，读报告的人永远
            #   发现不了「有个真后端被吞了」。
            excluded = ingest_stats.get("intercept_excluded") or []
            if isinstance(excluded, list) and excluded:
                intercept_excluded = [str(v) for v in excluded]
                playbook.append(
                    f"① floor：带外 pcap 排除已知反诈拦截节点 {len(excluded)} 个"
                    f"（{'、'.join(str(v) for v in excluded)}）——非业务接入/落地机，不升为 runtime 端点；"
                    f"若其中有本案真实后端，说明拦截节点名单收录有误，需人工复核"
                )
            seen_vals = {ep.value for ep in endpoints}
            added = [
                ep
                for ep in floor_eps
                if ep.value not in seen_vals
                and not (ep.kind == "domain" and _is_noise_host(ep.value, noise_patterns))
            ]
            if added:
                endpoints.extend(added)
                playbook.append(
                    f"① floor：带外 pcap 自动并入接入节点 {len(added)} 个"
                    f"（走 asn/infra 分级，Google/云 IP 自动折叠为第三方基础设施；原始 {floor_pcap.name} 留档）"
                )
        except Exception:
            logger.exception("[capture] floor：解析/并入 floor.pcap 失败（忽略，pcap 仍作产物）")
    raw_floor_summary = floor_summary
    floor_summary, ec_summary, ecapture_parse_status = _ingest_ecapture_pcapng(
        ecapture_pcapng, endpoints, playbook, warnings, raw_floor_summary,
    )
    # tshark 可选深度后端：明文 HTTP（Host/URL）——pcap_ingest 只抽 IP/SNI/DNS、不解 HTTP，涉诈 App 常用
    # 明文 HTTP 下发配置/上报；tshark 在 PATH 时深抽接入域名并入端点。tshark 缺/失败静默降级、绝不影响主流程。
    pcap_candidates = [p for p in (floor_pcap, ecapture_pcapng) if p is not None and p.is_file()]
    if pcap_candidates:
        try:
            from fxapk.dynamic import tshark_backend

            if tshark_backend.has_tshark():
                http_noise = _load_noise_patterns()  # tshark 路径同样过噪音名单（复审 #1：captive-portal/遥测污染）
                seen_http = {ep.value for ep in endpoints}
                http_added_total = 0
                for cand_pcap in pcap_candidates:
                    http_eps = tshark_backend.to_endpoints(tshark_backend.extract_http(str(cand_pcap)))
                    for ep in http_eps:
                        if ep.value not in seen_http and not _is_noise_host(ep.value, http_noise):
                            seen_http.add(ep.value)
                            endpoints.append(ep)
                            mitm_endpoints.append(ep)
                            http_added_total += 1
                if http_added_total:
                    playbook.append(
                        f"tshark 深度后端：明文 HTTP 抽出接入域名 {http_added_total} 个（pcap_ingest 不解 HTTP）"
                    )
        except Exception:
            logger.exception("[capture] tshark 明文 HTTP 抽取失败（忽略，不影响主流程）")
    # P2：NSS TLS Key Log 解密——若 floor.pcap / ecapture.pcapng 旁存在授权插桩或 eCapture DSB 落下的 tls.keys，
    # 用它解密 TLS 1.2/1.3 与 QUIC，抽出加密应用层 HTTP/1.1+HTTP/2+HTTP/3 端点。★门控：仅当 keylog 文件显式存在
    # 且确是 NSS Key Log 时才解密——密钥出自授权设备/App 插桩或内核 eCapture，其存在即授权信号。缺/失败静默降级。
    if pcap_candidates:
        keylog = out_path / _TLS_KEYLOG_NAME
        if keylog.is_file():
            try:
                from fxapk.dynamic import tshark_backend

                if tshark_backend.has_tshark():
                    by_val = {ep.value: ep for ep in endpoints}
                    dec_noise = _load_noise_patterns()
                    dec_added_total = 0
                    cred_added = 0
                    committed_cred_obs: dict[str, list[tuple[float, tuple[float, float] | None]]] = {}
                    cred_windows: dict[Path, tuple[float, float] | None] = {}
                    if floor_pcap is not None:
                        cred_windows[floor_pcap] = _summary_time_window(raw_floor_summary)
                    if ecapture_pcapng is not None:
                        cred_windows[ecapture_pcapng] = _summary_time_window(ec_summary)
                    for cand_pcap in pcap_candidates:
                        dec_eps = tshark_backend.decrypted_to_endpoints(
                            tshark_backend.extract_decrypted_http(str(cand_pcap), str(keylog))
                        )
                        for ep in dec_eps:
                            if _is_noise_host(ep.value, dec_noise):
                                continue
                            existing = by_val.get(ep.value)
                            if existing is None:
                                by_val[ep.value] = ep
                                endpoints.append(ep)
                                mitm_endpoints.append(ep)
                                dec_added_total += 1
                            elif not any(
                                ev.source == "runtime-tls-decrypted" for ev in existing.evidences
                            ):
                                existing.evidences.extend(ep.evidences)
                                mitm_endpoints.append(ep)
                                dec_added_total += 1
                        # P2 续：抠解密 HTTP 请求的凭据头（Authorization/Cookie=登录态/token）→ credential_events。
                        #   ★脱敏与跨文件去重：每条经 cryptohook.normalize_credential_event（高敏头整值截断），
                        #     仅当采集窗口重叠且具备包级时间/连接关联（epoch+dst_ip+端口）时去除跨文件重复请求；
                        #     无关联元数据或窗口不重叠时保留各自事件，绝不合并不同轮询请求。
                        cred_added += _collect_decrypted_credentials(
                            cand_pcap, keylog, credential_events, committed_cred_obs, tshark_backend,
                            file_window=cred_windows.get(cand_pcap),
                        )
                    if dec_added_total:
                        if str(keylog) not in artifacts:
                            artifacts.append(str(keylog))
                        playbook.append(
                            f"P2 NSS TLS Key Log 解密：还原 TLS 应用层接入域名 {dec_added_total} 个"
                            "（加密流量解密后才可见的真实业务后端）"
                        )
                    if cred_added:
                        if str(keylog) not in artifacts:
                            artifacts.append(str(keylog))
                        playbook.append(
                            f"P2 NSS TLS Key Log 解密：抠出 TLS 请求的登录态/token 头 {cred_added} 条（已脱敏）"
                        )
            except Exception:
                logger.exception("[capture] TLS keylog 解密抽取失败（忽略，不影响主流程）")
    # floor pcap 接入节点【绑定到目标 app】：消费 uid_sockets.txt 快照，按远端 IP:port 关联出该连接属
    # 哪个 UID/进程、是否 == 目标 app——自动区分真后端 vs 背景噪音（此前 uid_sockets.txt 只供人工比对）。
    # best-effort、绝不影响主流程（floor pcap 与 uid 快照都在才做；失败忽略）。
    pcap_app_attr: dict[str, Any] = {}
    per_source_attr: dict[str, dict[str, Any]] = {}
    labeled_pcap_sources = tuple(
        (label, src)
        for label, src in (("floor", raw_floor_summary), ("ecapture", ec_summary))
        if src is not None
    )

    # ★合并【时间线】（_SocketSampler 只采目标 UID、补短连）+【窗口末快照】（含全 UID，
    #   是歧义判定必需的竞争视图）——不能只用 target-only 时间线，否则同远端多 UID 时会
    #   误判 confident（codex 复审 P0）。这段与读文件、合并的逻辑已抽进 socket_attr，
    #   **与 pcap-leads 路径共用同一个入口**：两条路径各写一套是"同一份 pcap 两个结论"的根因。
    #   读一次，同时供 UID 归因与窗口快照状态（unavailable / no_target_match 不塌缩）使用。
    snapshot_table: Any = None
    snapshot_names: list[str] = []
    try:
        snapshot_table, snapshot_names = socket_attr.load_socket_tables(
            [p for p in (socket_timeline, uid_snapshot) if p is not None and p.is_file()]
        )
    except Exception:
        logger.warning("[capture] socket 快照读取失败（按 unavailable 记录，不影响主流程）")
        snapshot_table, snapshot_names = None, []
    attribution_failed = False
    if labeled_pcap_sources and snapshot_table is not None:
        try:
            table, names = snapshot_table, snapshot_names
            attribution_source = "+".join(names)
            # 逐文件独立归因后再按 carrier 汇总：绝不把合并后的 PcapSummary 喂给 remote_endpoints()，
            # 防止 floor 与 eCapture 两个不相交时间窗被 _touch_win() 跨空隙拉宽成单一区间而误撞中段 socket。
            per_source_attr = {
                label: socket_attr.attribute_remote_endpoints(pcap_ingest.remote_endpoints(src), table)
                for label, src in labeled_pcap_sources
            }
            pcap_app_attr = _merge_per_source_attributions(list(per_source_attr.values()))
            if pcap_app_attr:
                c = socket_attr.attribution_counts(pcap_app_attr)
                playbook.append(
                    f"UID 归因（五元组+时间窗）：floor pcap 接入节点绑到 app——{c['total']} 个已归因："
                    f"confirmed {c['confirmed']} / probable {c['probable']} / ambiguous {c['ambiguous']} / "
                    f"unattributed {c['unattributed']}；其中 {c['target_app']} 属目标 app（uid={table.target_uid}）"
                    f"（来源 {attribution_source}）"
                )
        except Exception:
            attribution_failed = True
            logger.exception("[capture] floor：pcap↔app UID 归因失败（忽略，不影响主流程）")
    socket_snapshot = socket_attr.socket_snapshot_status(snapshot_table, snapshot_names, pcap_app_attr)
    _finalize_socket_snapshot_status(
        socket_snapshot,
        raw_floor_summary if raw_floor_summary is not None else ec_summary,
        attribution_failed=attribution_failed,
    )
    playbook.append(f"socket 快照状态：{socket_snapshot['status']}（来源 {'+'.join(snapshot_names) or '无'}）")
    # C5b：额外抽出报文体（请求/响应），供 merge 阶段对 {data,timestamp} 信封解密。
    # 失败/缺 mitmproxy 包 → 空列表（不影响端点提取与报告写出）。
    messages = _parse_messages(flows_file) if mitm_channel_ok else []
    # P0-4：结构化采集信号——判这次抓包哪路成了。没有 error 但也没取到任何可用证据
    # （代理未起 / MITM 0 字节 / floor 未拉回 / 端点 0）时降为 degraded，杜绝"假成功"。
    try:
        mitm_bytes = flows_file.stat().st_size if mitm_channel_ok and flows_file.exists() else 0
    except OSError:
        mitm_bytes = 0
    raw_uid = pcap_app_attr.get("target_uid")
    observed_uid = raw_uid if isinstance(raw_uid, int) and not isinstance(raw_uid, bool) else None
    for family, events in (
        ("crypto", crypto_events),
        ("jsbridge", jsbridge_events),
        ("sensitive_api", sensitive_api_events),
        ("okhttp", credential_events),
        ("sqlcipher", sqlcipher_events),
        ("clipboard", clipboard_events),
        ("accessibility", remote_control_events),
    ):
        probe_coverage.note_sink_drop(probe_state, family, events)
    if observed_pid is None:
        raw_pid = probe_state.get("observed_pid")
        observed_pid = raw_pid if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) else None
    probe_cov = probe_coverage.finalize_probe_state(
        probe_state,
        observed_pid=observed_pid,
        observed_uid=observed_uid,
    )
    hook_status = _frida_hook_status(frida_session, probe_state)
    if hook_status in ("java-unavailable", "unconfirmed"):
        warnings.append(
            f"frida hook 未确认就绪（{hook_status}）——运行时探针安装状态未知或不完整，运行时事件可能不全，靠 floor/pcap 兜底"
        )
    bridge_status = _frida_bridge_status(frida_session)
    if bridge_status.get("eval_failed"):
        warnings.append(
            f"frida bridge 求值失败（{', '.join(bridge_status['eval_failed'])}）——Java hook 将失效，不能视为运行时 API 不可用"
        )
    frida_readiness = _finalize_frida_readiness(
        frida_readiness, hook_status=hook_status, bridge_status=bridge_status,
    )
    if frida_readiness["affected_evidence_layers"] or frida_readiness["pre_window_affected_evidence_layers"]:
        playbook.append(
            f"frida 就绪：{frida_readiness['status']}（窗口前 {frida_readiness['pre_window_status']}，"
            f"窗口前 hook {frida_readiness['pre_window_hook_readiness']}）；"
            f"窗口前受影响证据层：{', '.join(frida_readiness['pre_window_affected_evidence_layers']) or '无'}；"
            f"受影响证据层：{', '.join(frida_readiness['affected_evidence_layers']) or '无'}"
        )
    capture_signals: dict[str, Any] = {
        "proxy_set": bool(proxy_set),
        "reverse_set": bool(reverse_set),
        "floor_started": floor_handle is not None,
        "floor_pulled": floor_pcap is not None,
        "tls_backend": tls_backend,
        "ecapture_started": ecapture_handle is not None,
        "ecapture_pulled": ecapture_pcapng is not None,
        "device_cleanup": {
            "proxy": proxy_cleanup,
            "reverse": reverse_cleanup,
        },
        "frida_instrumentation_requested": bool(frida),
        "hook_ready": hook_status == "confirmed",  # Every requested family must confirm installation.
        "hook_ready_status": hook_status,  # confirmed / java-unavailable / unconfirmed / none
        "probe_coverage": probe_cov,
        # Java bridge readiness is reported separately; unavailable APIs are not anti-Frida evidence.
        "frida_bridges": bridge_status,
        "tls_unpinning_requested": bool(frida and allow_tls_unpinning),
        "tls_policy": "interception_requested" if mitm else "no_tls_modification_requested",
        "mitm_bytes": mitm_bytes,
        "endpoint_total": len(endpoints),
        # ★P0-c：秒退熔断落盘。此前 retreated/retreat_count 只是局部变量、外部读不到，编排层无从判断
        #   「第一遍是不是被样本的反 frida 顶回来了」——那正是决定要不要跑第二遍旁路的核心信号之一。
        "frida_retreated": bool(retreated),
        "frida_retreat_count": int(retreat_count),
        "warnings": list(warnings),
        "socket_snapshot": socket_snapshot,
        "frida_readiness": frida_readiness,
    }
    _attach_ecapture_signals(
        capture_signals, ecapture_handle, ecapture_receipt, parse_status=ecapture_parse_status,
    )
    if pcap_app_attr:  # floor pcap 接入节点→app UID/进程 归因（真后端 vs 背景噪音）
        capture_signals["pcap_app_attribution"] = pcap_app_attr
    if intercept_excluded:
        # ★端点排除必须进**持久产物**，不能只在 run() 返回的 playbook 里：转交 / 离线复审
        #   runtime_report.json 的人否则完全看不出「有个对端被名单吞了」。
        capture_signals["endpoint_exclusions"] = {"known_intercept_ips": intercept_excluded}
    # 降级判定：仅当**没有任何证据路径成立**——代理未起 且 无 floor pcap 且 MITM 0 字节 且 端点 0
    # ——才降为 degraded（总失败组合）。只要代理起了 / floor 拉回了 / 抓到端点，即便 app 安静
    # （0 flows）仍算 done（不阻断，降级细节走 reason/warnings，保持既有契约）。
    # ★P0：MITM 通道需 代理【且】reverse 都成——只 proxy_set 不够（reverse 失败时设备代理
    # 指向死的本机 loopback、MITM 不可用，等价无证据路径）。
    capture_signals["mitm_channel_ok"] = mitm_channel_ok
    _annotate_runtime_endpoints(
        endpoints,
        floor_summary,
        pcap_app_attr,
        source_summaries=labeled_pcap_sources if labeled_pcap_sources else None,
        source_attrs=per_source_attr if per_source_attr else None,
    )
    # ★P0-a variant 判据：本轮**曾经**注入过行为修改 shim 即为 modified-runtime（sticky，见
    #   shim_injected_ever 的声明）。用「曾注入」而非「当前会话存活」：会话秒退会清空 frida_session，
    #   但 MITM/floor 早在注入前开录、收尾统一解析同一批文件——秒退前 grace 期内那段流量已被诱导，
    #   按"当前存活"判会把它标成 original（最危险的假标签）。回退 subprocess 从不注入 shim，
    #   sticky 也不会置位，故不产生假 modified。
    #   位置须在 _annotate_runtime_endpoints 之后：那里先对"归因否定"的端点做另一种 source 降级，
    #   本 remap 只处理仍在 observed-contact allowlist 内的证据，两种语义不相互覆盖。
    runtime_variant = "modified-runtime" if shim_injected_ever else "original-runtime"
    if runtime_variant == "modified-runtime":
        for endpoint in endpoints:
            runtime_enrichment = endpoint.enrichment.setdefault("runtime", {})
            if isinstance(runtime_enrichment, dict):
                runtime_enrichment["variant"] = runtime_variant
            for evidence in endpoint.evidences:
                if evidence.source in OBSERVED_CONTACT_SOURCES:
                    evidence.source = RUNTIME_MODIFIED_SOURCE
    capture_signals["runtime_variant"] = runtime_variant
    quality = _build_capture_quality(
        floor_summary,
        mitm_endpoints,
        pcap_app_attr,
        channel_ready=mitm_channel_ok or floor_handle is not None or ecapture_handle is not None,
        runtime_variant=runtime_variant,
        snapshot_table=snapshot_table,
        floor_parse_status=(
            str(getattr(raw_floor_summary, "parse_status", "ok") or "ok")
            if raw_floor_summary is not None
            else "absent"
        ),
        ecapture_parse_status=ecapture_parse_status,
        source_summaries=tuple(src for _, src in labeled_pcap_sources),
        labeled_sources=labeled_pcap_sources if labeled_pcap_sources else None,
        source_attrs=per_source_attr if per_source_attr else None,
    )
    capture_signals["quality"] = quality
    evidence_path_ok = (
        mitm_channel_ok
        or floor_pcap is not None
        or ecapture_pcapng is not None
        or len(endpoints) > 0
        or mitm_bytes > 0
    )
    if result["status"] == STATUS_DONE and not evidence_path_ok:
        result["status"] = STATUS_DEGRADED
        result["reason"] = "抓包降级：无任何证据路径（MITM 通道未通[代理/reverse]、无 floor pcap、MITM 0 字节、端点 0）"
        capture_signals["degraded"] = True
    # 抓包失败/降级时，产出的 runtime_report 基于不完整/未抓全的流量，必须标明，避免伪装成正常结果。
    capture_ok = result["status"] == STATUS_DONE
    # P0/P1：把活体事件（去掉 sink 上限触发的 _capped 占位）一并写进 runtime_report.json。
    def _clean(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [e for e in events if not e.get("_capped")]

    if selected_hooks is not None:
        capture_signals["requested_hooks"] = list(selected_hooks)

    from fxapk.core.runtime_diagnostics import observation_from_capture

    process_observations = [observation_from_capture(
        pid=observed_pid,
        uid=observed_uid,
        hook_status=hook_status,
        retreated=bool(retreated),
        runtime_variant=runtime_variant,
        pass_tag=pass_tag,
        apk_sha256=sample_sha256,
    )]
    addressing_events = addressing_sessions[-1].snapshot() if addressing_sessions else []
    report_path = _write_runtime_report(
        package,
        out_path,
        endpoints,
        complete=capture_ok,
        messages=messages,
        crypto_events=_clean(crypto_events),
        jsbridge_events=_clean(jsbridge_events),
        sensitive_api_events=_clean(sensitive_api_events),
        antidetect_events=_clean(antidetect_events),
        credential_events=_clean(credential_events),
        sqlcipher_events=_clean(sqlcipher_events),
        clipboard_events=_clean(clipboard_events),
        remote_control_events=_clean(remote_control_events),
        **({"config_body_artifacts": config_body_artifacts, "addressing_events": addressing_events}
           if selected_hooks and "config_body" in selected_hooks else {}),
        budget_exceeded=budget_exceeded,
        capture_signals=capture_signals,
        capture_capabilities=capabilities_plan,
        runtime_variant=runtime_variant,
        ui_observations=ui_observations,
        process_observations=process_observations,
        capture_context={
            "script_sha256": probe_cov.get("script_sha256"),
            "package": probe_cov.get("requested_package"),
            "pid": probe_cov.get("observed_pid"),
            "uid": probe_cov.get("observed_uid"),
            "round": probe_cov.get("round"),
            "pass_tag": probe_cov.get("pass_tag"),
            "sample_sha256": probe_cov.get("sample_sha256"),
        },
    )
    report_paths = [report_path] if report_path else []

    if capture_ok:
        playbook.append(
            f"解析 本轮已验证的采集输入 提取运行时端点 {len(endpoints)} 个 → {Path(report_path).name if report_path else 'runtime_report.json'}"
        )
        result["reason"] = f"抓包完成，提取运行时端点 {len(endpoints)} 个"

    # 把加固告警（CA 降级 / frida 版本不一致）追加进 reason，确保不假成功——
    # 即便抓包 done，调用方也能从 reason 看到 HTTPS/注入可能不可靠。done 与 error
    # 两路都追加（error 时已有 reason，告警作为补充上下文）。
    if warnings:
        suffix = "；".join(warnings)
        result["reason"] = f"{result['reason']}；{suffix}" if result["reason"] else suffix

    result["artifacts"] = artifacts
    result["capture_signals"] = capture_signals
    result["report_paths"] = report_paths
    result["playbook"] = playbook
    if ui_observations:
        result["ui_observations"] = ui_observations
    if webview_cdp_summary is not None:
        result["webview_cdp"] = webview_cdp_summary
    _cleanup_diag(out_path)  # 清掉 .diag/ 下空的 mitmdump/frida stderr 日志（成功时纯杂物）
    return result


def _spawn_logged(args: list[str], log_path: Path) -> subprocess.Popen[bytes]:
    """起长驻子进程：stdout 丢弃、stderr 重定向到 ``log_path`` 文件（**而非 PIPE**）。

    长驻子进程（mitmdump/frida）若用 ``PIPE`` 且在抓包窗口内无人读，输出写满 OS 管道缓冲
    （~64KB）会阻塞其主循环 → 代理停转、后续真·C2 流量静默丢失，而 capture 仍 sleep 满
    duration 并以"成功 N 端点"收尾（"假成功"）。改用文件重定向：既不会阻塞，又把 stderr
    完整留盘供秒退诊断（``_read_proc_stderr`` 优先读该文件）。stdout 用 ``DEVNULL``（flows 已
    落 ``-w`` 文件、frida ``-q`` 本就安静）。日志写进 ``out/.diag/``（不与报告混在主输出目录），
    成功（空文件）由 :func:`_cleanup_diag` 收尾清掉。
    """
    log_path.parent.mkdir(parents=True, exist_ok=True)  # .diag 子目录
    log_f = open(log_path, "wb")  # noqa: SIM115 - 句柄交 subprocess 继承，父进程随即关闭副本
    try:
        proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=log_f)
    finally:
        log_f.close()  # 父进程关副本；子进程已继承自己的 fd，照常写入
    proc._fxapk_stderr_log = log_path  # type: ignore[attr-defined]  # 供 _read_proc_stderr 读取
    return proc


def _cleanup_diag(out_path: Path) -> None:
    """收尾清理 ``out/.diag/`` 下的**空**诊断日志（成功时 stderr 为空、纯杂物，别和报告混在
    主输出目录）；非空的保留供排障。目录清空后连 ``.diag`` 一并删。绝不抛。"""
    diag = out_path / ".diag"
    if not diag.is_dir():
        return
    try:
        for f in diag.iterdir():
            try:
                if f.is_file() and f.stat().st_size == 0:
                    f.unlink()
            except OSError:
                logger.debug("[capture] 清理空诊断日志失败（忽略）：%s", f, exc_info=True)
        if not any(diag.iterdir()):
            diag.rmdir()
    except OSError:
        logger.debug("[capture] 清理 .diag 目录失败（忽略）", exc_info=True)


def _start_mitmdump(flows_file: Path) -> subprocess.Popen[bytes]:
    """启动 mitmdump 子进程（-w flows_file）。失败抛异常由上层 finally 兜底清理。

    frozen 时经 tools.frida_invocation 自调用内置 mitmdump；源码时用 PATH。
    """
    inv = tools.frida_invocation("mitmdump")
    if not inv:  # _detect_missing 已确认存在，此处防御
        raise RuntimeError("mitmdump/mitmproxy 不可用")
    args = [
        *inv,
        "-w",
        str(flows_file),
        "--listen-host",
        _PROXY_HOST,
        "--listen-port",
        str(_PROXY_PORT),
    ]
    logger.info("[capture] 启动 mitmdump：%s", " ".join(args))
    return _spawn_logged(args, flows_file.parent / ".diag" / "mitmdump.stderr.log")


def _start_frida_unpinning(
    package: str, out_path: Path, serial: str | None = None
) -> subprocess.Popen[bytes] | None:
    """写出内置 unpinning 脚本，frida 注入并 spawn 目标 app。

    设备选择：serial 非空时用 ``-D <serial>`` 钉定那台（多设备/一机多 transport 下，
    ``-U`` 会因有多个可达设备而 ambiguous）；serial=None 退回 ``-U``（向后兼容无设备
    选择的旧路径/测试）。

    frida 缺失/启动失败 → 记 warning 返回 None（不抛，抓包仍可在无 unpinning 下进行）。
    frozen 时经 tools.frida_invocation 自调用内置 frida；源码时用 PATH。

    注意：frida-tools ≥14 删除了 ``--no-pause``（不暂停已是默认，传它会
    ``unrecognized arguments`` 让 frida 秒退、unpinning 永不注入）；故只对老版本(<14)
    才补 ``--no-pause``，版本拿不到则按新版处理（不加）。
    """
    inv = tools.frida_invocation("frida")
    if not inv:
        logger.warning("[capture] frida 不可用，跳过 unpinning 注入")
        return None

    js_path = out_path / "unpinning.js"
    try:
        js_path.write_text(FRIDA_UNPINNING_JS, encoding="utf-8")
    except Exception:
        logger.exception("[capture] 写出 frida unpinning 脚本失败，跳过注入")
        return None

    device_flags = ["-D", serial] if serial else ["-U"]
    args = [*inv, *device_flags, "-f", package, "-l", str(js_path), "-q"]
    host_major = re.match(r"(\d+)\.", provision.host_frida_version())
    if host_major is not None and int(host_major.group(1)) < 14:
        args.append("--no-pause")  # 仅老版 frida-tools(<14) 需要；新版默认不暂停
    logger.info("[capture] frida 注入 unpinning 并启动 app：%s", " ".join(args))
    try:
        return _spawn_logged(args, out_path / ".diag" / "frida.stderr.log")
    except Exception:
        logger.exception("[capture] 启动 frida 失败，跳过注入")
        return None


# ---------------------------------------------------------------------------
# P0：frida-core 会话（SSL unpinning + 运行时密钥 hook，可回传活体 key）
# ---------------------------------------------------------------------------

# frida.get_usb_device 连接设备的超时（秒）。_detect_missing 已确认设备+frida-server，
# 此处只是防御性上限，避免无设备时阻塞。
_FRIDA_USB_TIMEOUT = 10


# 表驱动的运行时事件通道：(name, msg_type, normalize)。crypto 主通道单独走
# make_message_handler（含 error 诊断），其余 7 路统一用 make_typed_handler 注册，避免 8 段
# 近乎相同的 script.on 复制粘贴（改一处即全通道生效）。sink 由调用方按 name 顺序传入。
CHANNELS: tuple[tuple[str, str, Any], ...] = (
    ("jsbridge", cryptohook.JSBRIDGE_MSG_TYPE, cryptohook.normalize_jsbridge_event),
    ("sensitive_api", cryptohook.SENSITIVE_API_MSG_TYPE, cryptohook.normalize_sensitive_api_event),
    ("antidetect", cryptohook.ANTIDETECT_MSG_TYPE, cryptohook.normalize_antidetect_event),
    ("credential", cryptohook.CREDENTIAL_MSG_TYPE, cryptohook.normalize_credential_event),
    ("sqlcipher", cryptohook.SQLCIPHER_MSG_TYPE, cryptohook.normalize_sqlcipher_event),
    # ★ 隐私护栏：normalize_clipboard_event 抽地址丢全文，sink 只留链上地址、绝不落剪贴板原文。
    ("clipboard", cryptohook.CLIPBOARD_MSG_TYPE, cryptohook.normalize_clipboard_event),
    # 无障碍远控：多数需引导式人工动态，launch-only 常为空——属预期。
    ("remote_control", cryptohook.ACCESSIBILITY_MSG_TYPE, cryptohook.normalize_remote_control_event),
)

#: Frida 17 起 GumJS 不再内置 Java/ObjC bridge：脚本一引用 ``Java``，运行时就 send 一条
#: ``frida:load-bridge`` 向宿主要源码，宿主回 ``frida:bridge-loaded``。frida-tools 的 REPL/CLI
#: 自带这个应答器，Python API 没有——于是同一份脚本在 CLI 下能跑、用 ``create_script`` 就
#: ``Java is not defined``。实测正是这条：CLI/REPL attach 成功而 Python runner 一个事件都收不到。
_BRIDGE_REQUEST = "frida:load-bridge"
_BRIDGE_RESPONSE = "frida:bridge-loaded"
_BRIDGE_EVAL_ERROR = "fxapk_bridge_eval_error"

#: ★注入端的另一半：Python ``create_script()`` 不会像 frida-tools REPL 那样自动安装语言桥的
#: lazy global，于是脚本里的 ``Java`` 既不存在、也**永远不会发出** ``frida:load-bridge``。
#: 只做宿主应答器是修了一半——实测表现为 bridge_status 恒 ``requested=[]``、
#: 会话建立、进程存活、仍报 ``ReferenceError: 'Java' is not defined``，酷似样本反检测。
#: 这段前导复刻 REPL 的公开协议：首次读取 ``Java`` 时向宿主索取源码，收到后由
#: ``Script.evaluate`` 装成真正的全局值。**必须排在任何 ``Java.perform`` 之前。**
_FRIDA_JAVA_BRIDGE_LOADER_JS = r"""
(() => {
  function defineBridge(name) {
    if (typeof globalThis[name] !== "undefined") return;
    let loaded = false;
    let value;
    function setMissing() {
      value = undefined;
      loaded = true;
      Object.defineProperty(globalThis, name, {
        value: undefined,
        enumerable: true,
        configurable: true,
        writable: true
      });
      return undefined;
    }
    Object.defineProperty(globalThis, name, {
      enumerable: true,
      configurable: true,
      get() {
        if (loaded) return value;
        loaded = true;
        value = undefined;
        let filename = "";
        let source = "";
        send({ type: "frida:load-bridge", name: name });
        recv("frida:bridge-loaded", message => {
          filename = (message && message.filename) ? String(message.filename) : (name.toLowerCase() + ".js");
          source = (message && typeof message.source === "string") ? message.source : "";
        }).wait();
        if (!source) {
          return setMissing();
        }
        try {
          value = Script.evaluate(
            "/frida/bridges/" + filename,
            "(function () { " + [
              source,
              'Object.defineProperty(globalThis, ' + JSON.stringify(name) + ', { value: bridge, enumerable: true, configurable: true });',
              "return bridge;"
            ].join("\n") + " })();"
          );
          return value;
        } catch (err) {
          console.error("[capture] failed to evaluate Frida " + name + " bridge: " + err);
          try {
            send({ type: "fxapk_bridge_eval_error", bridge: name, error: String(err && err.message || err) });
          } catch (_sendErr) {
            console.error("[capture] failed to send bridge eval error: " + _sendErr);
          }
          return setMissing();
        }
      }
    });
  }
  defineBridge("Java");
})();
"""


def _bridge_source(name: str) -> tuple[str, str] | None:
    """取 frida-tools 随包的 bridge 源码 ``(文件名, 源码)``；找不到 → None。绝不抛。

    直接复用 frida-tools 的 ``bridges/*.js``：与 CLI/REPL 用的是同一份，版本随 frida-tools 走，
    不在本仓库另存一份 237KB 的副本去承担版本漂移。
    """
    try:
        import importlib.util
        from pathlib import Path as _Path

        spec = importlib.util.find_spec("frida_tools")
        if spec is None or not spec.submodule_search_locations:
            return None
        root = _Path(next(iter(spec.submodule_search_locations)))
        for cand in (root / "bridges").glob("*.js"):
            if cand.stem.lower() == str(name).lower():
                if not cand.is_file():
                    continue
                text = cand.read_text(encoding="utf-8")
                if not text.strip():
                    logger.warning("[capture] frida bridge 文件 %s 为空，视作缺失", cand.name)
                    return None
                return cand.name, text
    except Exception:  # noqa: BLE001 — 取 bridge 失败不得阻断注入
        logger.debug("[capture] 读取 frida bridge 源码失败", exc_info=True)
    return None


def _make_bridge_loader(script: Any, state: dict[str, Any]) -> Any:
    """应答 GumJS 的 bridge 请求（Frida 17+）。把结果记进 ``state`` 供收尾如实呈现。

    ★不静默失败：拿不到 bridge 就把原因记下来。否则表现是"会话建好了、hook 一个没装上、
      事件全空"——正是本模块反复要避免的假成功。
    """
    def _handler(message: Any, _data: Any) -> None:
        matched_name: str | None = None
        responded = False
        try:
            if not isinstance(message, dict) or message.get("type") != "send":
                return
            payload = message.get("payload")
            if not isinstance(payload, dict):
                return
            msg_type = payload.get("type")
            if msg_type == _BRIDGE_EVAL_ERROR:
                bridge_name = str(payload.get("bridge") or payload.get("name") or "")
                err_text = str(payload.get("error") or "unknown evaluation error")[:1024]
                if bridge_name:
                    failed = state.get("failed")
                    if not isinstance(failed, dict):
                        failed = {}
                        state["failed"] = failed
                    failed[bridge_name] = err_text
                    loaded = state.get("loaded")
                    if isinstance(loaded, list):
                        state["loaded"] = [
                            item for item in loaded if str(item).lower() != bridge_name.lower()
                        ]
                    logger.warning(
                        "[capture] 运行时 %s bridge 求值失败：%s——该语言桥 hook 将失效",
                        bridge_name,
                        err_text,
                    )
                return
            if msg_type != _BRIDGE_REQUEST:
                return
            name = str(payload.get("name") or "")
            matched_name = name
            state.setdefault("requested", []).append(name)
            found = _bridge_source(name)
            if found is None:
                state.setdefault("missing", []).append(name)
                logger.warning(
                    "[capture] 运行时索取 %s bridge 但本机取不到（frida-tools 未安装或版本不带该 bridge）"
                    "——Java hook 将全部失效，事件会是空的",
                    name,
                )
                script.post({"type": _BRIDGE_RESPONSE, "name": name, "source": ""})
                responded = True
                return
            filename, source = found
            script.post({"type": _BRIDGE_RESPONSE, "name": name, "filename": filename, "source": source})
            responded = True
            state.setdefault("loaded", []).append(name)
            logger.info("[capture] 已向运行时提供 %s bridge（%s，Frida 17+ 不再内置）", name, filename)
        except Exception:
            logger.debug("[capture] bridge 应答异常（忽略）", exc_info=True)
            if matched_name is not None and not responded:
                if matched_name not in state.get("missing", []):
                    state.setdefault("missing", []).append(matched_name)
                try:
                    script.post({"type": _BRIDGE_RESPONSE, "name": matched_name, "source": ""})
                except Exception:
                    logger.debug("[capture] bridge 异常兜底空应答失败（忽略）", exc_info=True)

    return _handler


_SELECTABLE_HOOKS = frozenset({
    "crypto", "jsbridge", "sensitive_api", "okhttp", "sqlcipher", "clipboard", "accessibility", "config_body", "config_consumer",
})


def _build_injection_source(
    *,
    allow_behavior_modification: bool = False,
    antidetect: str = "off",
    selected_hooks: tuple[str, ...] | None = None,
    enable_tls_unpinning: bool = True,
) -> str:
    """Use bundled observers only; sample strings are never executable script."""
    hooks = {
        "crypto": cryptohook.FRIDA_CRYPTO_HOOK_JS,
        "jsbridge": cryptohook.FRIDA_JSBRIDGE_HOOK_JS,
        "sensitive_api": cryptohook.FRIDA_SENSITIVE_API_HOOK_JS,
        "okhttp": cryptohook.FRIDA_OKHTTP_HOOK_JS,
        "sqlcipher": cryptohook.FRIDA_SQLCIPHER_HOOK_JS,
        "clipboard": cryptohook.FRIDA_CLIPBOARD_HOOK_JS,
        "accessibility": cryptohook.FRIDA_ACCESSIBILITY_HOOK_JS,
        "config_body": cryptohook._load_frida_js("config_body_hook.js"),
        "config_consumer": cryptohook._load_frida_js("config_consumer_hook.js"),
    }
    if selected_hooks is not None and (
        not isinstance(selected_hooks, tuple) or not selected_hooks
        or any(not isinstance(name, str) or name not in hooks for name in selected_hooks)
    ):
        raise ValueError("invalid requested hook profile")
    selected = set(hooks) - {"config_body", "config_consumer"} if selected_hooks is None else set(selected_hooks)
    if "config_consumer" in selected and "config_body" not in selected:
        raise ValueError("config_consumer_requires_config_body")
    parts: list[str] = []
    if allow_behavior_modification is True and antidetect in ("native", "both"):
        parts.append(cryptohook.FRIDA_NATIVE_ANTIDETECT_JS)
    parts.extend([_FRIDA_JAVA_BRIDGE_LOADER_JS, probe_coverage.load_bootstrap()])
    if enable_tls_unpinning:
        parts.append(FRIDA_UNPINNING_JS)
    for name in ("crypto", "jsbridge", "sensitive_api"):
        if name in selected:
            parts.append(hooks[name])
    if allow_behavior_modification is True and antidetect in ("java", "both"):
        parts.append(cryptohook.FRIDA_ANTIDETECT_JS)
    for name in ("okhttp", "sqlcipher", "clipboard", "accessibility", "config_consumer", "config_body"):
        if name in selected:
            parts.append(hooks[name])
    return "\n".join(parts)


def _frida_device_serial(handle: Any) -> str | None:
    if getattr(handle, "type", None) != "usb":
        return None
    device_id = getattr(handle, "id", None)
    if isinstance(device_id, str) and 0 < len(device_id) <= 128 and re.fullmatch(r"[A-Za-z0-9._:-]+", device_id):
        return device_id
    return None


def _addressing_context(context: dict[str, Any], serial: str | None, *, modified: bool) -> dict[str, Any]:
    scope = {**context, "capture_ref": "observer:" + uuid.uuid4().hex,
             "runtime_variant": "modified-runtime" if modified else "original-runtime",
             "process_start": None, "target_attributed": False}
    if serial and type(context.get("pid")) is int and context["pid"] > 0:
        try:
            from fxapk.dynamic.recovery import _identity

            identity = _identity(serial, context["pid"], context["package"])
            if str(identity["start_ticks"]).isdigit():
                scope.update(process_start=str(identity["start_ticks"]), target_attributed=True)
        except (OSError, ValueError, KeyError, IndexError):
            logger.debug("addressing process identity unavailable", exc_info=True)
    return scope


def _start_frida_session(
    package: str,
    sink: list[dict[str, Any]],
    jsbridge_sink: list[dict[str, Any]] | None = None,
    api_sink: list[dict[str, Any]] | None = None,
    antidetect_sink: list[dict[str, Any]] | None = None,
    credential_sink: list[dict[str, Any]] | None = None,
    sqlcipher_sink: list[dict[str, Any]] | None = None,
    clipboard_sink: list[dict[str, Any]] | None = None,
    remote_control_sink: list[dict[str, Any]] | None = None,
    serial: str | None = None,
    *,
    allow_behavior_modification: bool = False,
    antidetect: str = "off",
    shim_state: dict[str, bool] | None = None,
    probe_state: dict[str, Any] | None = None,
    selected_hooks: tuple[str, ...] | None = None,
    enable_tls_unpinning: bool = True,
    config_body_sink: list[dict[str, Any]] | None = None,
    config_body_directory: Path | None = None,
    addressing_event_sink: list[Any] | None = None,
) -> tuple[Any, Any]:
    """用 frida-core（``import frida``）spawn 目标 app 并注入 unpinning + 运行时 hook 套件。

    与 subprocess 路径（``_start_frida_unpinning``）的关键差异：frida-core 提供
    ``send()``/``on_message`` 双向通道，能把活体 AES key/iv/明文（P0）+ JS-bridge 暴露面/
    敏感 API 调用（P1）**结构化回传** Python，这是 subprocess 单向 console.log 做不到的。

    Args:
        package: 目标应用包名（spawn）。
        sink: 收集 crypto 事件的共享列表（``make_message_handler`` 写入）。
        jsbridge_sink: 收集 JS-bridge 事件（None 则不注册该通道）。
        api_sink: 收集敏感 API 调用事件（None 则不注册该通道）。
        serial: 目标设备 serial。非空时经 ``frida.get_device(serial)`` 钉定那台（多设备/
                一机多 transport 下 ``get_usb_device`` 会因多个可达设备 ambiguous）；
                None 退回 ``get_usb_device``（向后兼容无设备选择的旧路径/测试）。

    Returns:
        ``(session, script)``：成功 → 两者非 None（脚本已 load、app 已 resume）；
        frida-core 不可用 / spawn / attach / load 任一失败 → ``(None, None)`` + warning，
        由调用方回退 subprocess 路径。**绝不抛**：失败必清理已 spawn 的进程，避免回退路径
        二次 spawn 冲突（同包名 already running）。
    """
    try:
        import frida  # type: ignore[import-not-found]  # lazy：缺库时回退 subprocess
    except Exception as exc:  # noqa: BLE001 — 缺 frida-core 不阻断，回退 subprocess
        logger.warning(
            "[capture] frida-core（import frida）不可用，回退 subprocess unpinning"
            "（无运行时密钥回传）：%s",
            exc,
        )
        return None, None

    device_handle: Any = None
    pid: Any = None
    session: Any = None
    try:
        # ★在保护性 try 内构建注入脚本：万一某 JS 片段异常（非 str 等）也降级为 (None, None)，
        #   守住本函数「绝不抛」契约（拼接异常不该穿透给调用方）。
        source = _build_injection_source(
            allow_behavior_modification=allow_behavior_modification,
            antidetect=antidetect,
            enable_tls_unpinning=enable_tls_unpinning,
            **({"selected_hooks": selected_hooks} if selected_hooks is not None else {}),
        )
        script_sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()
        if probe_state is not None:
            probe_state["script_sha256"] = script_sha256
            probe_state["script_sha256_source"] = "assembled_injection_source"
        # serial 钉定那台（-D 等价）；None 退回 USB（向后兼容）。
        if serial:
            device_handle = frida.get_device(serial, timeout=_FRIDA_USB_TIMEOUT)
        else:
            device_handle = frida.get_usb_device(timeout=_FRIDA_USB_TIMEOUT)
        pid = device_handle.spawn([package])
        valid_spawned_pid = isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
        if probe_state is not None and valid_spawned_pid:
            probe_state["observed_pid"] = pid
            probe_state["observed_pid_source"] = "frida_spawn"
        capture_context: dict[str, Any] = {
            "script_sha256": script_sha256,
            "package": package,
            "pid": pid if valid_spawned_pid else None,
            "uid": None,
            "round": None,
            "pass_tag": None,
            "sample_sha256": None,
        }
        if probe_state is not None:
            for name in ("round", "pass_tag", "sample_sha256"):
                value = probe_state.get(name)
                if probe_state.get(f"{name}_source") == "caller_declared" and (
                    type(value) is int or isinstance(value, str) and len(value) <= 512
                ):
                    capture_context[name] = value
        session = device_handle.attach(pid)
        # 在会话上寄存 device 句柄，供 _frida_session_alive 用 enumerate_processes 复验 pid 存活。
        try:
            session._fxapk_device = device_handle  # type: ignore[attr-defined]
        except Exception:
            logger.debug("[capture] 无法在会话上寄存 device 句柄（忽略，liveness 退化为仅看 detached）", exc_info=True)
        script = session.create_script(source)
        if config_body_sink is not None and config_body_directory is not None:
            from fxapk.dynamic.config_artifacts import ConfigBodyCollector

            scope = _addressing_context(capture_context, serial or _frida_device_serial(device_handle),
                                       modified=allow_behavior_modification is True and antidetect != "off")
            collector = ConfigBodyCollector(config_body_directory, scope)

            def _config_body_handler(message: Any, data: Any) -> None:
                collector.on_message(message, data)
                config_body_sink[:] = collector.records()

            script.on("message", _config_body_handler)
            if addressing_event_sink is not None:
                from fxapk.dynamic.addressing_events import AddressingEventCollector

                event_collector = AddressingEventCollector(config_body_directory, scope, sessions=addressing_event_sink)

                def _addressing_event_handler(message: Any, data: Any) -> None:
                    event_collector.on_message(message, data)

                script.on("message", _addressing_event_handler)
        # ★Frida 17+：Java bridge 不再内置，运行时会在 load 期间索取。应答器必须**先于
        #   script.load() 注册**——请求就是 load 过程中发出来的，晚一步就赶不上。
        bridge_state: dict[str, Any] = {}
        script.on("message", _make_bridge_loader(script, bridge_state))
        if probe_state is not None:
            def _probe_status_handler(message: Any, _data: Any) -> None:
                try:
                    if isinstance(message, dict) and message.get("type") == "send":
                        probe_coverage.record_status(probe_state, message.get("payload"))
                except Exception:
                    logger.debug("[capture] probe coverage message failed", exc_info=True)

            script.on("message", _probe_status_handler)
        try:
            session._fxapk_bridge_state = bridge_state  # type: ignore[attr-defined]
        except Exception:
            logger.debug("[capture] 无法在会话寄存 bridge 状态（忽略）", exc_info=True)
        # crypto 主通道（含 error 诊断）单独走 make_message_handler。
        script.on(
            "message",
            cryptohook.make_message_handler(sink, capture_context=capture_context),
        )
        # 其余 7 路运行时事件通道表驱动注册（sink 顺序与 CHANNELS 严格对齐；None 则跳过该通道）。
        channel_sinks = (
            jsbridge_sink,
            api_sink,
            antidetect_sink,
            credential_sink,
            sqlcipher_sink,
            clipboard_sink,
            remote_control_sink,
        )
        for (name, msg_type, normalize), chan_sink in zip(CHANNELS, channel_sinks):
            if chan_sink is None:
                continue
            script.on(
                "message",
                cryptohook.make_typed_handler(
                    chan_sink,
                    msg_type,
                    normalize,
                    capture_context=capture_context,
                ),
            )
        script.load()
        # ★P0-a：shim 一旦 load 进目标进程，样本行为即可能被改写、流量即可能被诱导。此处**立刻**把
        #   事实写进调用方持有的 shim_state（而不是靠返回值）——resume 之后到 return 之间的任何异常都会
        #   让本函数返回 (None, None)，若 sticky 只在调用方按返回值置位，那段已被诱导的流量就会被标成
        #   original-runtime（假 original，放行诱导证据升"实连已观测"/complete）。
        if shim_state is not None and allow_behavior_modification is True and antidetect != "off":
            shim_state["injected"] = True
        device_handle.resume(pid)
        logger.info("[capture] frida-core spawn+attach 成功：pid=%s package=%s", pid, package)
        return session, script
    except Exception as exc:  # noqa: BLE001 — frida-core 任一环节失败 → 回退 subprocess
        logger.warning(
            "[capture] frida-core 注入失败，回退 subprocess unpinning：%s%s",
            exc,
            device.frida_spawn_hint(str(exc)),
        )
        # 清理已 spawn 的进程/会话，避免 subprocess 回退 `-f` 二次 spawn 冲突。
        if session is not None:
            try:
                session.detach()
            except Exception:
                logger.debug("[capture] 清理 frida-core 会话失败（忽略）", exc_info=True)
        if pid is not None and device_handle is not None:
            try:
                device_handle.kill(pid)
            except Exception:
                logger.debug("[capture] 清理 frida-core spawned 进程失败（忽略）", exc_info=True)
        return None, None


def _teardown_frida_session(
    session: Any, script: Any, serial: str | None = None
) -> None:
    """best-effort 收尾 frida-core 会话：unload → detach → kill 目标设备 spawned 进程。

    优先复用会话寄存的 ``_fxapk_device`` 句柄；缺失时仅在提供 ``serial`` 时按目标
    ``serial`` 解析设备，避免多设备环境下误触其他 USB 设备。异常记日志不抛。
    """
    pid = getattr(session, "pid", None) if session is not None else None
    device_handle = getattr(session, "_fxapk_device", None) if session is not None else None
    if script is not None:
        try:
            script.unload()
        except Exception:
            logger.debug("[capture] frida-core script.unload 失败（忽略）", exc_info=True)
    if session is not None:
        try:
            session.detach()
        except Exception:
            logger.debug("[capture] frida-core session.detach 失败（忽略）", exc_info=True)
    # 仅当拿到真实正整数 pid 才 kill（测试替身的 object() 会话无 pid → 跳过，不触真 frida）。
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
        if device_handle is not None:
            try:
                device_handle.kill(pid)
                logger.debug("[capture] 收尾已通过会话设备句柄 kill spawned app：pid=%s", pid)
            except Exception:
                logger.debug(
                    "[capture] 收尾经会话设备句柄 kill spawned app 失败（忽略）：pid=%s",
                    pid,
                    exc_info=True,
                )
        elif serial:
            _kill_spawned_app(pid, serial)
        else:
            _kill_spawned_app(pid)


def _kill_spawned_app(pid: int, serial: str | None = None) -> None:
    """best-effort kill 指定 ``serial`` 设备上 frida spawn 的目标进程。绝不抛。"""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return
    if not serial:
        logger.debug("[capture] 收尾缺少目标设备 serial，跳过 kill spawned app：pid=%s", pid)
        return
    try:
        import frida  # type: ignore[import-not-found]

        frida.get_device(serial, timeout=_FRIDA_USB_TIMEOUT).kill(pid)
        logger.debug("[capture] 收尾已 kill spawned app：serial=%s pid=%s", serial, pid)
    except Exception:
        logger.debug(
            "[capture] 收尾 kill spawned app 失败（忽略）：serial=%s pid=%s",
            serial,
            pid,
            exc_info=True,
        )


# ---------------------------------------------------------------------------
# frida 主机/设备版本一致性校验（best-effort，不阻断）
# ---------------------------------------------------------------------------

# frida-server 在设备上的常驻路径（与 provision 部署口径一致）。
_FRIDA_SERVER_REMOTE = "/data/local/tmp/frida-server"


def _device_frida_version(serial: str | None = None) -> str:
    """best-effort 取设备端 frida-server 版本。

    尝试 ``adb shell <frida-server> --version`` 解析 semver；缺 adb / 设备拿不到
    （非常见，frida-server 路径不定 / 无 root / 不支持 --version）→ ''（不抛）。
    设计为"拿不到只校在跑、不阻断"，故空串由调用方按"无法比对"处理。
    """
    exe = tools.adb_path()
    if not exe:
        logger.debug("[capture] adb 不可用，无法取设备 frida-server 版本")
        return ""
    args = [exe]
    if serial:
        args += ["-s", serial]
    args += ["shell", _FRIDA_SERVER_REMOTE, "--version"]
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=device._DEFAULT_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("[capture] 取设备 frida-server 版本超时")
        return ""
    except Exception:
        logger.exception("[capture] 取设备 frida-server 版本异常")
        return ""

    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    match = re.search(r"(\d+\.\d+\.\d+)", text)
    if match is None:
        logger.debug("[capture] 无法从设备解析 frida-server 版本：%r", text.strip())
        return ""
    return match.group(1)


def _frida_device_reachable(serial: str | None = None) -> bool | None:
    """用 frida-core（``import frida``）连设备并 ``enumerate_processes()`` 实测验收 frida 是否真可用。

    Returns: ``True``=可枚举进程（frida 就绪）/ ``False``=连上设备但枚举失败（frida-server 未起/
    版本不配）/ ``None``=frida-core 不可用或连不上设备（无法判定）。best-effort、绝不抛。
    """
    try:
        import frida  # type: ignore[import-not-found]  # lazy：缺库时无法验收
    except Exception:
        return None
    try:
        dev = (
            frida.get_device(serial, timeout=_FRIDA_USB_TIMEOUT)
            if serial
            else frida.get_usb_device(timeout=_FRIDA_USB_TIMEOUT)
        )
    except Exception:
        logger.debug("[capture] frida 连设备失败，无法枚举验收", exc_info=True)
        return None
    try:
        dev.enumerate_processes()
        return True
    except Exception:
        logger.debug("[capture] frida enumerate_processes 失败（frida-server 未起/版本不配）", exc_info=True)
        return False


def _check_frida_version_match(serial: str | None = None) -> tuple[bool, str]:
    """校验主机 frida 与设备 frida-server 版本是否一致（best-effort，不阻断注入）。

    Returns:
        (ok, msg)。一致 → (True, '')；明确不一致 → (False, 警告文案)。
        ★P1(#6)：任一版本取不到时不再静默按通过（PATH 混用/frida-server 未起会掩盖真不配），
        改用 ``_frida_device_reachable`` 实测 ``enumerate_processes`` 验收：可枚举→静默通过；
        连上但枚举失败→(False, 警告)；无法验收(缺 frida-core/连不上)→不阻断但只 debug。
    """
    host_ver = provision.host_frida_version()
    dev_ver = _device_frida_version(serial)
    # 任一取不到 → 版本不可比对：用 frida 实测枚举验收，而非静默通过。
    if not host_ver or not dev_ver:
        reachable = _frida_device_reachable(serial)
        if reachable is False:
            msg = (
                "frida 版本无法比对，且设备进程枚举验收失败"
                "（frida-server 可能未起或与主机版本不配），注入可能失败"
            )
            logger.warning("[capture] %s", msg)
            return False, msg
        logger.debug(
            "[capture] frida 版本无法比对（主机=%r 设备=%r），枚举验收=%r，不阻断",
            host_ver,
            dev_ver,
            reachable,
        )
        return True, ""
    if host_ver != dev_ver:
        msg = (
            f"主机 frida {host_ver} 与设备 frida-server {dev_ver} 版本不一致，"
            "注入可能失败"
        )
        logger.warning("[capture] %s", msg)
        return False, msg
    return True, ""


# ---------------------------------------------------------------------------
# adb 代理 / reverse（best-effort，单步失败记 warning 不阻断）
# ---------------------------------------------------------------------------


def _proxy_settings_residue(serial: str | None = None) -> tuple[bool, dict[str, str]]:
    """读回**整组**全局代理键。返回 ``(读取是否全部成功, 仍有值的键→值)``。

    ★只读 ``http_proxy`` 会漏：清它之后 ConnectivityService 仍按
    ``global_http_proxy_host``/``global_http_proxy_port`` 走回环代理。

    ★``read_ok`` 必须单独回报：``_adb_capture`` 用 ``None`` 表示超时/非零退出，
    把它和真正的 ``null`` 一起压成"没值"，会让"命令根本没跑成"伪装成"设备很干净"——
    清理后的验证一旦这样误判，就会在设备仍挂着代理时报告清理成功。
    """
    residue: dict[str, str] = {}
    read_ok = True
    for key in _PROXY_SETTING_KEYS:
        out = _adb_capture(["shell", "settings", "get", "global", key], serial)
        if not out:
            read_ok = False  # 读不到 ≠ 没设置
            continue
        value = out.rstrip("\r\n")
        if "\n" in value or "\r" in value:
            read_ok = False
        elif value != "null":
            residue[key] = value
    return read_ok, residue


def _proxy_readback(serial: str | None = None) -> str:
    """读回设备全局 HTTP 代理值（``settings get global http_proxy``，去空白）；取不到/未设返回空串。"""
    out = _adb_capture(["shell", "settings", "get", "global", "http_proxy"], serial)
    val = (out or "").strip()
    return "" if val in ("", "null") else val


@dataclass
class _ProxyWriteReceipt:
    acknowledged: bool = False


def _adb_set_proxy(serial: str | None = None, *, receipt: _ProxyWriteReceipt | None = None) -> bool:
    """Return immediate readback separately from the device's write acknowledgement."""
    target = f"{_PROXY_HOST}:{_PROXY_PORT}"
    acknowledged = _adb(["shell", "settings", "put", "global", "http_proxy", target], serial)
    if receipt is not None:
        receipt.acknowledged = acknowledged
    current = _proxy_readback(serial)
    if current == target:
        return True
    if current not in _INACTIVE_PROXY_VALUES["http_proxy"]:
        # Avoid replaying a write over an observed external change.
        return False
    # Do not replay the write over unreadable or externally configured companion keys.
    known, settings = _proxy_settings_residue(serial)
    if not known or not _proxy_inactive(settings):
        return False
    root_written = provision._adb_root_shell(f"settings put global http_proxy {target}", serial)
    if receipt is not None:
        receipt.acknowledged = acknowledged or root_written
    if _proxy_readback(serial) == target:
        logger.info("[capture] 设备全局代理经 root 兜底设置成功（读回确认 %s）", target)
        return True
    logger.warning("[capture] 设置设备全局代理失败/读回未确认（降级：MITM 可能不可用）")
    return False


def _adb_clear_proxy(serial: str | None = None) -> bool:
    """还原设备全局代理（``settings delete global http_proxy``），**读回确认**后才算成功。

    ★返回值必须可信：调用方据此写审计记录。只看 ``settings delete`` 的退出码不够——
    退出 0 不代表真删掉（同 ``settings put`` 那侧的已知问题：可能被策略拦、需 root）。
    若谎称已清，设备实际仍挂着死代理、持续无网，报告却写"已恢复"。
    """
    failed_keys: list[str] = []
    for key in _PROXY_SETTING_KEYS:
        if not _adb(["shell", "settings", "delete", "global", key], serial):
            failed_keys.append(key)
    if len(failed_keys) == len(_PROXY_SETTING_KEYS):
        # ★adb 层面整个不通（设备掉线/adb 不可用）时，后面的读回同样拿不到真实状态，
        #   空结果会被误读成"已清干净"。这种情况必须直接判失败，不能靠读回背书。
        logger.warning(
            "[capture] 清除设备全局代理失败：adb 命令全部未成功，设备状态未知（请手动还原）"
        )
        return False
    if failed_keys:
        logger.warning("[capture] 清除设备全局代理键失败：%s（请手动还原）", failed_keys)
    # ★读回确认必须查整组：只查 http_proxy 会在 global_http_proxy_host/port 仍在时
    #   给出"已清干净"的假结论，而那正是设备继续走回环代理的原因。
    read_ok, residue = _proxy_settings_residue(serial)
    if residue:
        logger.warning(
            "[capture] 清除后设备仍残留代理键 %r——部分应用/系统组件可能仍无法联网"
            "（请手动执行 settings delete global 逐个清除）",
            residue,
        )
        return False
    if not read_ok:
        # 读回本身没跑成 → 设备当前状态未知，不能宣称已清干净。
        logger.warning("[capture] 清除后读回未全部成功，设备代理状态未知（请手动确认）")
        return False
    return True


def _mitm_port_ready(timeout: float = _MITM_PORT_READY_TIMEOUT) -> bool:
    """确认**主机侧**代理端口真的在监听。进程起来 ≠ 端口就绪。

    ★为什么必须查：``_start_mitmdump`` 只保证进程被拉起，端口绑定要晚一点。
    此刻若把设备全局代理设成 loopback，设备会连到一个还没人听的端口——整机断网，
    而 mitmproxy 随后就绪也救不回来（应用已经失败/退避）。端口被别的进程占着、
    或 mitmdump 启动即退出，同样只有探端口才看得出来。

    只连主机自己的回环，不接触被测设备，也不发任何数据。
    """
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        try:
            with socket.create_connection((_PROXY_HOST, _PROXY_PORT), timeout=0.5):
                return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.2)


_INACTIVE_PROXY_VALUES = {
    "http_proxy": frozenset({"", ":0"}),
    "global_http_proxy_host": frozenset({""}),
    "global_http_proxy_port": frozenset({"", "0"}),
    "global_http_proxy_exclusion_list": frozenset({""}),
    "global_proxy_pac_url": frozenset({""}),
}


def _proxy_inactive(settings: dict[str, str]) -> bool:
    return all(value in _INACTIVE_PROXY_VALUES[key] for key, value in settings.items())


def _is_capture_proxy_value(key: str, value: str) -> bool:
    return (
        (key == "http_proxy" and value == f"{_PROXY_HOST}:{_PROXY_PORT}")
        or (key == "global_http_proxy_host" and value == _PROXY_HOST)
        or (key == "global_http_proxy_port" and value == str(_PROXY_PORT))
    )


def _is_capture_proxy(settings: dict[str, str]) -> bool:
    """Require the legacy target and allow only known Android-derived companion keys."""
    return settings.get("http_proxy") == f"{_PROXY_HOST}:{_PROXY_PORT}" and all(
        value in _INACTIVE_PROXY_VALUES[key] or _is_capture_proxy_value(key, value)
        for key, value in settings.items()
    )


def _references_capture_proxy(settings: dict[str, str]) -> bool:
    return (
        settings.get("http_proxy") == f"{_PROXY_HOST}:{_PROXY_PORT}"
        or (
            settings.get("global_http_proxy_host") == _PROXY_HOST
            and settings.get("global_http_proxy_port") == str(_PROXY_PORT)
        )
    )


def _restore_proxy(
    serial: str | None, original: dict[str, str], write_acknowledged: bool
) -> str:
    """Only remove values proven to belong to this run; unknown is never success."""
    ok, current = _proxy_settings_residue(serial)
    if not ok:
        return "unverified"
    if current == original:
        return "restored"
    if not write_acknowledged or not _is_capture_proxy(current):
        return "unverified" if _references_capture_proxy(current) else "external_preserved"
    # Only known disabled defaults can be replayed; never interpolate arbitrary
    # settings in a device shell command. Re-read after the legacy key, which
    # Android may apply to the companion keys as a group.
    if not _proxy_inactive(original):
        return "unverified"
    for key in _PROXY_SETTING_KEYS:
        ok, current = _proxy_settings_residue(serial)
        if not ok:
            return "unverified"
        if any(
            original.get(k) != value and value not in _INACTIVE_PROXY_VALUES[k]
            and not _is_capture_proxy_value(k, value)
            for k, value in current.items()
        ):
            return "unverified" if _references_capture_proxy(current) else "external_preserved"
        if current.get(key) == original.get(key):
            continue
        if key in original:
            value = original[key]
            _adb(["shell", "settings", "put", "global", key, shlex.quote(value)], serial)
        else:
            _adb(["shell", "settings", "delete", "global", key], serial)
    ok, current = _proxy_settings_residue(serial)
    return "restored" if ok and current == original else "unverified"


def _proxy_startup_notice(serial: str | None) -> str:
    """A matching loopback value is not provenance, including at early exit."""
    ok, settings = _proxy_settings_residue(serial)
    if not ok:
        return "起手：全局代理状态无法核验，未自动改动"
    if _references_capture_proxy(settings):
        if serial is not None and _reverse_destination(serial) == (True, None):
            state = "未见对应 ADB 反向转发，系统代理可能导致设备无法联网"
        else:
            state = "若对应 ADB 反向转发不可用，设备可能无法联网"
        keys = "、".join(_PROXY_SETTING_KEYS)
        return (
            f"起手：发现指向抓包端口的全局代理，归属未确认，保留原样。{state}。"
            f"请在同一设备用 adb reverse --list 核对转发，再用 adb shell settings get global <键>"
            f" 逐项核对 {keys}；只按已知的抓包前配置恢复，勿整组清除。"
        )
    return ""


def _device_cleanup_serial(serial: str | None) -> str | None:
    if serial:
        return serial
    resolved = (_adb_capture(["get-serialno"]) or "").strip()
    return resolved if resolved != "unknown" and len(resolved.split()) == 1 else None


def _adb_reverse(serial: str | None = None) -> bool:
    endpoint = f"tcp:{_PROXY_PORT}"
    # ADB enforces ownership at creation. A list-then-bind check alone races.
    return _adb(["reverse", "--no-rebind", endpoint, endpoint], serial)


def _reverse_destination(serial: str | None) -> tuple[bool, str | None]:
    raw = _adb_capture(["reverse", "--list"], serial)
    if raw is None:
        return False, None
    endpoint = f"tcp:{_PROXY_PORT}"
    remotes: list[str] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 3:
            return False, None
        if parts[1] == endpoint:
            remotes.append(parts[2])
    return (False, None) if len(remotes) > 1 else (True, remotes[0] if remotes else None)


def _adb_remove_reverse(serial: str | None = None) -> str:
    endpoint = f"tcp:{_PROXY_PORT}"
    known, destination = _reverse_destination(serial)
    if not known:
        return "unverified"
    if destination is None:
        return "removed"
    if destination != endpoint:
        return "external_preserved"
    _adb(["reverse", "--remove", endpoint], serial)
    known, destination = _reverse_destination(serial)
    return "removed" if known and destination is None else "unverified"


def _adb(extra: list[str], serial: str | None = None) -> bool:
    """运行 adb 子命令，成功（returncode==0）返回 True。缺 adb / 失败 / 异常 → False。

    serial 非空时插入 ``-s <serial>``（多设备/一机多 transport 下消解 ``more than one
    device`` 歧义）；serial=None 时不带 -s（向后兼容无设备选择的旧路径/测试）。
    """
    exe = tools.adb_path()
    if not exe:
        logger.warning("[capture] adb 不可用，跳过：%s", " ".join(extra))
        return False
    args = [exe, *(["-s", serial] if serial else []), *extra]
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=device._DEFAULT_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("[capture] adb 命令超时：%s", " ".join(extra))
        return False
    except Exception:
        logger.exception("[capture] adb 命令异常：%s", " ".join(extra))
        return False
    if proc.returncode != 0:
        logger.warning("[capture] adb 命令非零退出（%s）：%s", proc.returncode, " ".join(extra))
        return False
    return True


def _short_path_if_ascii(p: Path) -> Path | None:
    """Windows 上取 ``p`` 的 8.3 短路径；短路径纯 ASCII 才返回，否则 None（非 Windows/取不到/仍非 ASCII → None）。

    系统卷默认启用 8.3 短名，中文/非 ASCII 目录段会呈 ``XXXXXX~1`` 纯 ASCII 形式——用它做 adb pull 的
    本地目标即可绕开非 ASCII 路径失败。指向的仍是同一物理目录（清理不受影响）。
    """
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        fn = ctypes.windll.kernel32.GetShortPathNameW  # type: ignore[attr-defined]
        fn.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        fn.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(512)
        if fn(str(p), buf, 512) and buf.value:
            short = Path(buf.value)
            if _path_is_ascii(short):
                return short
    except Exception:
        logger.debug("[capture] GetShortPathNameW 取 8.3 短路径失败（忽略）", exc_info=True)
    return None


def _ascii_staging_dir() -> Path:
    """建一个**尽量 ASCII** 的临时暂存目录（供 _adb_pull_to 中转，规避 adb 对非 ASCII 本地路径失败）。

    ★codex 真机 BUG3 复审加固：``tempfile.mkdtemp`` 跟随 ``%TEMP%``，而中文 Windows 账户下 ``%TEMP%``
    （位于 ``%USERPROFILE%`` 内）本身非 ASCII——只靠它中转对**非 ASCII 用户名**机器仍失败。故 mkdtemp 后
    若路径非 ASCII，用 8.3 短路径兜底（:func:`_short_path_if_ascii`，同一物理目录）；仍不可得（卷禁用 8.3）
    则记一次告警后回落原路径（不抛、不比修复前更差）。
    """
    d = Path(tempfile.mkdtemp(prefix="fxapk_pull_"))
    if _path_is_ascii(d):
        return d
    short = _short_path_if_ascii(d)
    if short is not None:
        return short
    logger.warning(
        "[capture] 临时暂存目录含非 ASCII 且无 8.3 短路径可用，adb pull 中转可能仍失败；"
        "可设环境变量 TMP 指向纯 ASCII 目录规避。路径=%s",
        d,
    )
    return d


def _adb_pull_to(remote: str, dest: Path, serial: str | None = None) -> bool:
    """adb pull 设备文件 ``remote`` → 本地 ``dest``（已含最终文件名）；成功 True，任何失败 → False（不抛）。

    ★codex 真机 BUG3（Windows 中文/OneDrive 路径 adb pull 失败）：adb.exe 在 Windows 上对含非 ASCII
    的本地目标路径 pull 会失败。故 ``dest`` 路径非 ASCII 时，先 pull 到**尽量 ASCII** 的临时暂存目录
    （:func:`_ascii_staging_dir`，用 ASCII 占位文件名规避文件名本身非 ASCII），校验拉到后再 ``shutil.move``
    到 ``dest``（Python 处理 Unicode 路径无碍）；``dest`` 纯 ASCII 时直接 pull。``dest`` 父目录按需创建。
    """
    if _path_is_ascii(dest):
        return _adb(["pull", remote, str(dest)], serial)
    staging = _ascii_staging_dir()
    staged = staging / "pulled.bin"  # ASCII 占位名：暂存目录与文件名全 ASCII，adb 才拉得动
    try:
        if not (_adb(["pull", remote, str(staged)], serial) and staged.exists()):
            return False
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            logger.exception("[capture] adb pull：创建目标目录失败 %s", dest.parent)
            return False
        shutil.move(str(staged), str(dest))
        return True
    except Exception:
        logger.exception("[capture] adb pull 经 ASCII 暂存中转失败：%s → %s", remote, dest)
        return False
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _adb_capture(extra: list[str], serial: str | None = None) -> str | None:
    """运行 adb 子命令并返回 stdout 文本；缺 adb / 非零退出 / 异常 → None（不抛）。

    serial 非空时插入 ``-s <serial>``（同 :func:`_adb`）；None 时不带 -s（向后兼容）。
    """
    exe = tools.adb_path()
    if not exe:
        logger.debug("[capture] adb 不可用，跳过取数：%s", " ".join(extra))
        return None
    args = [exe, *(["-s", serial] if serial else []), *extra]
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=device._DEFAULT_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("[capture] adb 取数超时：%s", " ".join(extra))
        return None
    except Exception:
        logger.exception("[capture] adb 取数异常：%s", " ".join(extra))
        return None
    if proc.returncode != 0:
        logger.debug("[capture] adb 取数非零退出（%s）：%s", proc.returncode, " ".join(extra))
        return None
    return proc.stdout or ""


def _adb_root_capture(command: str, serial: str | None = None) -> str | None:
    """经 ``device.adb_root_shell`` 以统一 root 形态取 stdout；失败返回 None。绝不抛。"""
    try:
        proc = device.adb_root_shell(command, serial, timeout=10.0)
    except Exception:
        logger.debug("[capture] adb_root_shell 执行异常：%s", command, exc_info=True)
        return None
    if proc is None:
        return None
    if proc.returncode != 0 and not (proc.stdout or "").strip():
        return None
    return proc.stdout or ""


def _app_uids(package: str, serial: str | None = None, *, pid: int | None = None) -> tuple[str, ...]:
    """解析目标 app 全部有效 UID（支持 MIUI 双开 user 999 / 工作资料 10+ / 活体 /proc/<pid>/status）。绝不抛。"""
    uids: list[str] = []
    try:
        resolved = device.resolve_package_uids(package, serial, pid=pid)
        for item in resolved:
            if isinstance(item, str) and item.isdigit() and item not in uids:
                uids.append(item)
    except Exception:
        logger.debug("[capture] resolve_package_uids 异常，回退 dumpsys", exc_info=True)
    if not uids:
        out = _adb_capture(["shell", "dumpsys", "package", package], serial) or ""
        for m in re.finditer(r"\b(?:userId|appId)=(\d+)\b", out):
            val = m.group(1)
            if val not in uids:
                uids.append(val)
    return tuple(uids)


def _app_uid(package: str, serial: str | None = None) -> str:
    """取目标 app 主 UID（向后兼容入口）。取不到返回空串。绝不抛。"""
    uids = _app_uids(package, serial)
    return uids[0] if uids else ""


_DEFAULT_APP_UID = _app_uid


def _resolve_target_uids(package: str, serial: str | None = None, *, pid: int | None = None) -> tuple[str, ...]:
    """解析目标 app 全部 UID；若调用方/单测覆写了 ``_app_uid``，则尊重其覆写。"""
    if _app_uid is not _DEFAULT_APP_UID:
        uid = _app_uid(package, serial)
        return (uid,) if isinstance(uid, str) and uid.isdigit() else ()
    return _app_uids(package, serial, pid=pid)


def _capture_uid_socket_snapshot(package: str, out_path: Path, serial: str | None = None) -> Path | None:
    """★P1(#10)：抓目标 app（按全部解析到的 UID）的 socket 快照存 ``out/uid_sockets.txt``——供把带外整机
    pcap 的接入节点【绑定到本 app 的连接】（进程/UID→远端 IP:port），区分真后端 vs 背景噪音。

    抓 ``ss -tunp``（需 root 才显进程/UID）+ ``/proc/net/tcp``、``/proc/net/tcp6``（含 uid 列、
    地址端口十六进制）。任一取到即写文件；全空返回 None。best-effort、绝不抛。
    """
    try:
        uids = _resolve_target_uids(package, serial)
        uid = uids[0] if uids else ""
        uid_header = f"# package={package} uid={uid or '(未取到)'}"
        if len(uids) > 1:
            uid_header += f" uids={','.join(uids)}"
        parts = [uid_header]
        got = False
        ss = _adb_capture(["shell", "ss", "-tunp"], serial)
        if not (ss and ss.strip()):
            ss = _adb_root_capture("ss -tunp", serial)
        if ss and ss.strip():
            parts.append("## ss -tunp（需 root 显进程/UID）\n" + ss.rstrip())
            got = True
        # tcp{,6}=长连后端；udp{,6}=QUIC/HTTP3 的 socket（UDP/443），补上才能给 QUIC 流做 UID 归因。
        for procfs in ("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"):
            raw = _adb_capture(["shell", "cat", procfs], serial)
            if not (raw and raw.strip()):
                raw = _adb_root_capture(f"cat {procfs}", serial)
            if raw and raw.strip():
                parts.append(f"## {procfs}（uid 在第 8 列，地址/端口十六进制）\n" + raw.rstrip())
                got = True
        if not got:
            logger.debug("[capture] UID socket 快照：ss / /proc/net 均未取到（无 root / 无 adb）")
            return None
        dest = out_path / "uid_sockets.txt"
        dest.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
        logger.info("[capture] UID socket 快照已存 %s（uids=%s）", dest, ",".join(uids) or "?")
        return dest
    except Exception:
        logger.exception("[capture] 抓 UID socket 快照失败（忽略）")
        return None


class _SocketSampler:
    """抓包窗口内周期采集目标 UID（含多用户 / MIUI 双开 UID）的 socket，落盘为有界 JSONL 时间线。"""

    def __init__(
        self,
        package: str,
        out_path: Path,
        serial: str | None = None,
        *,
        interval: float = _SOCKET_SAMPLE_INTERVAL,
        max_observations: int = _SOCKET_MAX_OBSERVATIONS,
    ) -> None:
        self.package = package
        self.out_path = out_path
        self.serial = serial
        uid_texts = _resolve_target_uids(package, serial)
        parsed_uids = [int(u) for u in uid_texts if u.isdigit()]
        self.target_uids: set[int] = set(parsed_uids)
        self.target_uid: int | None = parsed_uids[0] if parsed_uids else None
        self.interval = max(0.05, float(interval))
        # 采样轮次计数：靠同五元组是否在**相邻轮**出现来判连续/断裂，比墙钟差更抗 _sample_once 实际耗时与调度抖动
        # （四次 adb 读取顺序执行，慢时墙钟差会超 interval）。缺席≥1 整轮＝端口被新连接复用 → 按新段重置，
        # 不跨空窗延展旧区间（否则伪造连续存续期，让空窗里的 pcap 流误过时间窗匹配）。
        self._round = 0
        self.max_observations = max(1, int(max_observations))
        self._observations: list[dict[str, Any]] = []
        # 键=5 元组(proto,uid,本地,远端)，值=该 socket 当前连续存续段的观测 dict（含就地更新的 last_ts / state /
        # 内部 last_round）——稳定态长连接跨相邻轮扩成时间区间，而非只留首次观测的点；缺席整轮后再现按新段重置。
        self._seen: dict[tuple[Any, ...], dict[str, Any]] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._written: Path | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        """同步抓首帧后起 daemon 线程；取不到 UID 时静默降级。"""
        if not self.target_uids or self._thread is not None:
            return
        try:
            self._sample_once()
            self._thread = threading.Thread(
                target=self._run,
                name="fxapk-socket-sampler",
                daemon=True,
            )
            self._thread.start()
        except Exception:
            logger.exception("[capture] 启动 socket 时间线采样失败（忽略）")

    def _run(self) -> None:
        while not self._stop_event.wait(self.interval):
            try:
                self._sample_once()
            except Exception:
                logger.exception("[capture] socket 时间线单次采样失败（忽略）")
            if len(self._observations) >= self.max_observations:
                logger.warning(
                    "[capture] socket 时间线达到上限 %s，停止继续累积",
                    self.max_observations,
                )
                return

    @staticmethod
    def _endpoint(ip: str, port: int) -> str:
        return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"

    def _sample_once(self) -> None:
        """采一轮 /proc/net/tcp{,6}；同一 socket（5 元组，不含 state）相邻轮出现则扩 last_ts / 更新最新 state 成区间，
        缺席≥1 整轮后再现按新段就地重置（相邻轮判定，不用墙钟差，抗采样耗时/抖动）。"""
        if not self.target_uids:
            return
        ts = time.time()
        with self._lock:
            self._round += 1
            current_round = self._round
        for procfs, proto in (
            ("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6"),
            ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp6"),  # QUIC/HTTP3 = UDP，补归因
        ):
            raw = _adb_capture(["shell", "cat", procfs], self.serial) or ""
            if not raw.strip():
                raw = _adb_root_capture(f"cat {procfs}", self.serial) or ""
            for line in raw.splitlines():
                entry = socket_attr._parse_proc_line(line, proto)
                if entry is None or entry.uid not in self.target_uids:
                    continue
                key = (
                    entry.proto,
                    entry.uid,
                    entry.local_ip,
                    entry.local_port,
                    entry.remote_ip,
                    entry.remote_port,
                )
                with self._lock:
                    existing = self._seen.get(key)
                    if existing is not None:
                        if existing["last_round"] >= current_round - 1:
                            # 相邻轮出现＝同一连续存续段：就地扩 last_ts + 更新到最新 state（保留 established 等末态）。
                            existing["last_ts"] = ts
                            existing["state"] = entry.state
                        else:
                            # 缺席≥1 整轮后同五元组再现＝端口被新连接复用：就地重置区间到当下、只留最近连续段。
                            # 不跨空窗延展（parse 按五元组 min/max，若保留旧段会把空窗并进区间，正是要避免的伪造存续期）；
                            # 换来的是保守取舍：跨空窗的旧段被丢弃（完整多段留存需改 parser，留作后续）。
                            existing["ts"] = ts
                            existing["last_ts"] = ts
                            existing["state"] = entry.state
                        existing["last_round"] = current_round
                        continue
                    if len(self._observations) >= self.max_observations:
                        continue
                    observation = {
                        "ts": ts,
                        "last_ts": ts,
                        "last_round": current_round,
                        "proto": entry.proto,
                        "uid": entry.uid,
                        "local": self._endpoint(entry.local_ip, entry.local_port),
                        "remote": self._endpoint(entry.remote_ip, entry.remote_port),
                        "state": entry.state,
                    }
                    self._seen[key] = observation
                    self._observations.append(observation)

    def stop(self) -> Path | None:
        """停止采样并原子写 JSONL；无有效观测或失败返回 None。"""
        try:
            if self._written is not None:
                return self._written
            self._stop_event.set()
            if self._thread is not None:
                timeout = max(1.0, float(device._DEFAULT_TIMEOUT) * 2 + 1)
                self._thread.join(timeout=timeout)
                if self._thread.is_alive():
                    logger.warning("[capture] socket 时间线采样线程未及时退出，放弃本次落盘")
                    return None
            with self._lock:
                observations = list(self._observations)
            if not observations or self.target_uid is None:
                return None
            self.out_path.mkdir(parents=True, exist_ok=True)
            dest = self.out_path / _SOCKET_TIMELINE_NAME
            temp = self.out_path / f".{_SOCKET_TIMELINE_NAME}.tmp"
            _internal = {"last_ts", "last_round"}
            def _interval_rows(obs: dict[str, Any]) -> list[dict[str, Any]]:
                # 落盘不含内部 last_ts/last_round 字段；last_ts>first 时补一行末观测，parse_socket_timeline 按 ts min/max 重建区间。
                first = {k: v for k, v in obs.items() if k not in _internal}
                last_ts = obs.get("last_ts")
                if isinstance(last_ts, (int, float)) and not isinstance(last_ts, bool) and last_ts > first["ts"]:
                    return [first, {**first, "ts": last_ts}]
                return [first]

            meta_row: dict[str, Any] = {"type": "meta", "package": self.package, "target_uid": self.target_uid}
            if len(self.target_uids) > 1:
                meta_row["target_uids"] = sorted(self.target_uids)
            rows = [
                meta_row,
                *(row for obs in observations for row in _interval_rows(obs)),
            ]
            temp.write_text(
                "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows),
                encoding="utf-8",
            )
            temp.replace(dest)
            self._written = dest
            logger.info(
                "[capture] socket 时间线已存 %s（目标 UID=%s，唯一观测=%s）",
                dest,
                self.target_uid,
                len(observations),
            )
            return dest
        except Exception:
            logger.exception("[capture] 停止/写出 socket 时间线失败（忽略）")
            return None


# ---------------------------------------------------------------------------
# P2：收尾 adb pull shared_prefs，抠落地凭据（登录态/token/商户号/邀请码）
# ---------------------------------------------------------------------------
#
# 机制：debuggable app 可 `run-as <pkg>` 以 app 身份读自己私有目录；非 debuggable 则需 root
# （`su -c`）。两条通道都 best-effort 试一遍，任一成功即抠 xml。失败（无 root / 非 debuggable /
# 无 adb）只记 debug、不影响抓包与其它事件——这正是反诈样本常见的封堵，属预期降级。
# 拉回的 xml 走 cryptohook.extract_sharedprefs_credentials（脱敏/形态闸/截断），不落全文。

#: shared_prefs 私有目录（<pkg> 占位）。
_SHARED_PREFS_DIR = "/data/data/{pkg}/shared_prefs"

#: Android 多用户 UID 编码：uid = user_id * 100000 + app_id。
_ANDROID_PER_USER_RANGE = 100000


def _app_data_roots(
    package: str, serial: str | None = None, *, pid: int | None = None, uid: int | None = None
) -> list[tuple[int, str, str]]:
    """按目标 UID 推导应用私有数据根目录 ``[(user_id, 存储类别, 设备路径)]``。绝不抛。

    ``user_id = uid // 100000``（工作资料 user 10+、MIUI 双开 user 999）。主用户始终先试
    ``/data/data/<pkg>``（与 ``/data/user/0/<pkg>`` 为同一目录，不重复枚举），再试设备加密存储
    ``/data/user_de/0/<pkg>``；其余用户枚举 ``/data/user/<n>/<pkg>`` 与 ``/data/user_de/<n>/<pkg>``。
    取不到 UID 时回落主用户。
    """
    raw_uids: list[str] = []
    if type(uid) is int and uid >= 0:
        raw_uids.append(str(uid))
    else:
        try:
            raw_uids.extend(u for u in _resolve_target_uids(package, serial, pid=pid) if isinstance(u, str))
        except Exception:
            logger.debug("[capture] 解析目标 UID 失败，回落主用户数据目录", exc_info=True)
    user_ids: list[int] = []
    for token in raw_uids:
        if token.isdigit():
            user_id = int(token) // _ANDROID_PER_USER_RANGE
            if user_id not in user_ids:
                user_ids.append(user_id)
    if not user_ids:
        user_ids = [0]
    roots: list[tuple[int, str, str]] = []
    for user_id in sorted(user_ids):
        if user_id == 0:
            candidates = [(0, "ce", f"/data/data/{package}"), (0, "de", f"/data/user_de/0/{package}")]
        else:
            candidates = [
                (user_id, "ce", f"/data/user/{user_id}/{package}"),
                (user_id, "de", f"/data/user_de/{user_id}/{package}"),
            ]
        for item in candidates:
            if item not in roots:
                roots.append(item)
    return roots


def _local_db_name(user_id: int, storage: str, fname: str) -> str:
    """主用户普通存储保留原文件名；其余用户/设备加密存储加前缀防本地同名覆盖。"""
    if user_id == 0 and storage == "ce":
        return fname
    prefix = f"u{user_id}_" if storage == "ce" else f"de{user_id}_"
    return prefix + fname


def _pull_shared_prefs_credentials(
    package: str, out_path: Path, sink: list[dict[str, Any]], serial: str | None = None
) -> None:
    """adb 读取应用各用户数据根下 ``shared_prefs/*.xml``，抠登录态/凭据进 ``sink``。绝不抛。

    数据根按目标 UID 推导（``/data/data/<pkg>``、``/data/user{,_de}/<user_id>/<pkg>``）。
    通道（依次尝试，任一成功即用）：``run-as <pkg>``（debuggable）/ ``su -c``（root）。
    抠出的凭据经 ``extract_sharedprefs_credentials`` 脱敏/形态闸/截断；高敏，不落全文。
    serial 透传给底层 adb（多设备消歧）；None 时不带 -s（向后兼容）。
    """
    try:
        total = 0
        listed_any = False
        for _user_id, _storage, root in _app_data_roots(package, serial):
            prefs_dir = f"{root}/shared_prefs"
            xml_files = _list_shared_prefs_files(package, prefs_dir, serial)
            if not xml_files:
                continue
            listed_any = True
            for fname in xml_files:
                xml_text = _read_shared_prefs_file(package, prefs_dir, fname, serial)
                if not xml_text:
                    continue
                creds = cryptohook.extract_sharedprefs_credentials(xml_text, fname)
                for c in creds:
                    sink.append(c)
                total += len(creds)
        if not listed_any:
            logger.debug("[capture] 未列到 shared_prefs xml（无 root/非 debuggable/无凭据），跳过")
            return
        if total:
            logger.info(
                "[capture] shared_prefs 抠出落地凭据 %d 条（含高敏个人信息，已脱敏截断，"
                "按合规留存处置）",
                total,
            )
    except Exception:  # noqa: BLE001 — 收尾凭据抽取绝不影响抓包/报告写出
        logger.exception("[capture] adb pull shared_prefs 抽凭据异常（已忽略）")


def _list_shared_prefs_files(
    package: str, prefs_dir: str, serial: str | None = None
) -> list[str]:
    """列出 shared_prefs 目录下的 *.xml 文件名（run-as 优先，回退统一 root shell）。失败 → []。"""
    candidates = [
        _adb_capture(["shell", "run-as", package, "ls", prefs_dir], serial),
        _adb_root_capture(f"ls {prefs_dir}", serial),
        _adb_capture(["shell", "su", "-c", f"ls {prefs_dir}"], serial),
    ]
    for out in candidates:
        if out:
            names = [
                line.strip().rsplit("/", 1)[-1]
                for line in out.splitlines()
                if line.strip().lower().endswith(".xml")
            ]
            if names:
                return names
    return []


def _read_shared_prefs_file(
    package: str, prefs_dir: str, fname: str, serial: str | None = None
) -> str:
    """读取单个 shared_prefs xml 文本（run-as 优先，回退统一 root shell）。失败 → 空串。"""
    # 防御：文件名取自设备 ls 输出，钉死只接受简单文件名，杜绝路径穿越/命令注入。
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+\.xml", fname):
        logger.debug("[capture] 跳过形态可疑的 prefs 文件名：%r", fname)
        return ""
    path = f"{prefs_dir}/{fname}"
    for out in (
        _adb_capture(["shell", "run-as", package, "cat", path], serial),
        _adb_root_capture(f"cat {path}", serial),
        _adb_capture(["shell", "su", "-c", f"cat {path}"], serial),
    ):
        if out and "<map" in out:
            return out
    return ""


# ---------------------------------------------------------------------------
# P2：收尾 adb pull 落地库（SQLCipher 导出的 *.plain.db + 普通 SQLite databases/*）
# ---------------------------------------------------------------------------
#
# 机制：sqlcipher_hook.js 当前为只读观测模式（plain_path=null）；如存在导出明文 *.plain.db，
# 仅允许从当次隔离目录 /data/local/tmp/fxapk_db_<run_nonce>/ 回拉至 out/dump_db/。同时尽力 pull
# 事件的 plain_path（供 merge 用标准库 sqlite3 只读抠值）。同时尽力 pull 普通 SQLite 库
# （/data/data/<pkg>/databases/*.db）作为补充物证。pull 限大小/超时，失败只记日志、不影响抓包。
# 拉回的 .plain.db 是受害人高敏明文——SHA256 留存由 merge 落盘时算（取证完整性）。

#: app 私有 databases 目录（<pkg> 占位）。
_DATABASES_DIR = "/data/data/{pkg}/databases"
#: 导出明文库的每轮隔离远端临时目录前缀（/data/local/tmp/fxapk_db_<16-hex>）。
_EXPORTED_DB_TMP_PREFIX = "/data/local/tmp/fxapk_db_"
_EXPORTED_DB_TMP_RE = re.compile(r"^/data/local/tmp/fxapk_db_[0-9a-f]{16}\Z")
_PLAIN_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+\.plain\.db\Z")
#: 单个 db 文件 adb pull 的大小上限（字节）：超大库多为缓存/媒体，跳过避免拖垮收尾。
_DB_PULL_MAX_BYTES = 200 * 1024 * 1024


def _new_exported_db_tmp() -> str:
    """生成本次采集专用的远端临时导出目录路径，隔离历史样本残留。"""
    return f"{_EXPORTED_DB_TMP_PREFIX}{uuid.uuid4().hex[:16]}"


def _cleanup_exported_db_tmp(remote_tmp_dir: str | None, serial: str | None = None) -> bool:
    """清理通过正则校验的每轮远端导出临时目录；返回清理命令是否成功。绝不抛。"""
    if not remote_tmp_dir or not _EXPORTED_DB_TMP_RE.fullmatch(remote_tmp_dir):
        return False
    try:
        return bool(_adb(["shell", "rm", "-rf", remote_tmp_dir], serial))
    except Exception:  # noqa: BLE001 — 清理失败仅记日志，不影响收尾
        logger.debug("[capture] 清理远端导出临时目录失败（忽略）：%s", remote_tmp_dir, exc_info=True)
        return False


def _is_safe_plain_db_name(name: str) -> bool:
    """校验导出明文库文件名：仅允许安全字符、不得含 ``..`` 或路径分隔符。"""
    return (
        bool(name)
        and "/" not in name
        and "\\" not in name
        and ".." not in name
        and _PLAIN_DB_NAME_RE.fullmatch(name) is not None
    )


def _validated_exported_plain_path(dev_plain: str, remote_tmp_dir: str | None) -> str | None:
    """仅接受位于当次隔离远端临时目录直接子级的 ``*.plain.db``，拒绝任意路径与穿越。"""
    if not dev_plain or not remote_tmp_dir or not _EXPORTED_DB_TMP_RE.fullmatch(remote_tmp_dir):
        return None
    prefix = remote_tmp_dir + "/"
    if not dev_plain.startswith(prefix):
        return None
    rel = dev_plain[len(prefix) :]
    if not _is_safe_plain_db_name(rel):
        return None
    if posixpath.normpath(dev_plain) != dev_plain:
        return None
    return f"{remote_tmp_dir}/{rel}"


def _pull_exported_databases(
    package: str,
    out_path: Path,
    sqlcipher_events: list[dict[str, Any]],
    serial: str | None = None,
    *,
    remote_tmp_dir: str | None = None,
) -> None:
    """从当次隔离远端目录回拉 ``*.plain.db`` 及应用私有 ``databases/*`` 至 ``out/dump_db/``。

    不信任 Frida 事件 ``ev["plain_path"]`` 指向的任意路径：仅允许严格位于
    ``remote_tmp_dir`` 直接子级的安全文件名，越界一律拒拉并清空 ``plain_path``。
    绝不抛；收尾 ``finally`` 清理本次远端隔离目录。
    """
    active_tmp_dir = (
        remote_tmp_dir
        if (remote_tmp_dir and _EXPORTED_DB_TMP_RE.fullmatch(remote_tmp_dir))
        else None
    )
    try:
        # 回填到事件里的本地路径须为绝对路径：合并阶段只采信位于本 run dump_db/ 内的绝对路径，
        # --out 为相对路径时不得因此把已回拉的库误报为未回拉。
        dump_dir = Path(os.path.abspath(out_path / "dump_db"))
        pulled_any = False
        for ev in sqlcipher_events:
            if not isinstance(ev, dict):
                continue
            raw_plain = ev.get("plain_path")
            if "plain_path" in ev:
                ev["plain_path"] = ""
            if not isinstance(raw_plain, str) or not raw_plain:
                continue
            safe_path = _validated_exported_plain_path(raw_plain, active_tmp_dir)
            if safe_path is None:
                logger.warning(
                    "[capture] 拒绝回拉非当次隔离目录的 plain_path：%s",
                    posixpath.basename(raw_plain),
                )
                continue
            local = _adb_pull_db(safe_path, dump_dir, serial)
            if local:
                ev["plain_path"] = str(local)
                pulled_any = True
        plain_map = _pull_plain_sqlite_databases(package, dump_dir, serial) or {}
        _bind_plain_sqlite_events(sqlcipher_events, plain_map)
        if active_tmp_dir is not None:
            _pull_exported_tmp_dir(dump_dir, serial, active_tmp_dir)
        if pulled_any:
            logger.info("[capture] 导出数据库已回拉至 %s（仅限本地隔离留存）", dump_dir)
    except Exception:  # noqa: BLE001 — 收尾落地库回拉绝不影响抓包/报告写出
        logger.exception("[capture] adb pull 落地库异常（已忽略）")
    finally:
        _cleanup_exported_db_tmp(active_tmp_dir, serial)


def _adb_pull_db(
    device_path: str, dump_dir: Path, serial: str | None = None, *, local_name: str | None = None
) -> Path | None:
    """把设备上单个 db 文件 adb pull 到 ``dump_dir``；超大/失败/无 adb → None（不抛）。

    防御：钉死只接受规范化后无 ``..`` 且以 .db/.plain.db 结尾的绝对路径。
    pull 前用 ``ls -l`` 估大小，超 _DB_PULL_MAX_BYTES 跳过。
    serial 透传（多设备消歧）；None 不带 -s（向后兼容）。
    """
    if (
        not re.fullmatch(r"/[A-Za-z0-9_./\-]+\.db", device_path)
        or ".." in device_path.split("/")
        or posixpath.normpath(device_path) != device_path
    ):
        logger.debug("[capture] 跳过形态可疑的 db 设备路径：%r", device_path)
        return None
    if local_name is not None and (
        not re.fullmatch(r"[A-Za-z0-9_.\-]+\.db", local_name) or ".." in local_name
    ):
        logger.debug("[capture] 跳过形态可疑的本地 db 文件名：%r", local_name)
        return None
    # 大小闸（best-effort）：ls -l 第 5 列为字节数；拿不到不阻断（仍尝试 pull）。
    size = _adb_db_size(device_path, serial)
    if size is not None and size > _DB_PULL_MAX_BYTES:
        logger.info("[capture] 落地库超大（%d 字节）跳过回拉：%s", size, device_path)
        return None
    if not tools.adb_path():
        return None
    try:
        dump_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        logger.exception("[capture] 创建 dump_db 目录失败：%s", dump_dir)
        return None
    local = dump_dir / (local_name if local_name else device_path.rsplit("/", 1)[-1])
    # ★codex 真机 BUG3：dump_dir 可能落在中文/OneDrive 目录，经 _adb_pull_to 的 ASCII 暂存中转规避
    #   Windows 下 adb 对非 ASCII 本地路径 pull 失败（超时/异常/非零退出均由 _adb 吞并记日志）。
    if not (_adb_pull_to(device_path, local, serial) and local.exists()):
        logger.debug("[capture] adb pull 落地库失败（无 root/不存在）：%s", device_path)
        return None
    return local


def _adb_db_size(device_path: str, serial: str | None = None) -> int | None:
    """best-effort 取设备上 db 文件字节数（ls -l 第 5 列）；拿不到 → None（不阻断 pull）。"""
    out = _adb_capture(["shell", "ls", "-l", device_path], serial)
    if not out:
        return None
    parts = out.split()
    for token in parts:
        if token.isdigit() and int(token) > 0:
            return int(token)
    return None


def _is_plain_sqlite_event(ev: Mapping[str, Any]) -> bool:
    """无密钥且来源为 Android 平台 ``SQLiteDatabase``（非 SQLCipher）的明文库打开事件。"""
    where_low = str(ev.get("where") or "").lower()
    return (
        not ev.get("key")
        and "sqlcipher" not in where_low
        and "zetetic" not in where_low
        and "sqlite" in where_low
    )


def _bind_plain_sqlite_events(
    sqlcipher_events: list[dict[str, Any]], plain_map: Mapping[str, Path]
) -> None:
    """把已回拉的普通 SQLite 库本地路径回填到对应明文库事件的 ``plain_path``。绝不抛。

    每条明文库事件显式写入 ``plain_bound`` 绑定结论：未绑定（含因本地同名冲突而跳过回拉）
    时为 False，下游不得再按文件名把非本次读取的文件当作该库。
    """
    for ev in sqlcipher_events:
        if not isinstance(ev, dict) or not _is_plain_sqlite_event(ev):
            continue
        db_path = ev.get("db_path")
        local = plain_map.get(posixpath.normpath(db_path)) if isinstance(db_path, str) else None
        ev["plain_bound"] = local is not None
        ev["plain_path"] = str(local) if local is not None else None


def _pull_plain_sqlite_databases(
    package: str, dump_dir: Path, serial: str | None = None
) -> dict[str, Path]:
    """尽力把应用各用户数据根下 ``databases/*.db`` 普通 SQLite 库拉回（run-as 优先、回退 su）。

    数据根按目标 UID 推导（见 :func:`_app_data_roots`）。普通（未加密）SQLite 库直接含可读物证；
    无 root/非 debuggable → 列不到、跳过（预期降级）。返回 ``{设备路径: 本地路径}``（主用户同时登记
    ``/data/user/0/<pkg>`` 别名）供回填明文库事件。绝不抛。
    """
    pulled: dict[str, Path] = {}
    used_local: set[str] = set()
    for user_id, storage, root in _app_data_roots(package, serial):
        db_dir = f"{root}/databases"
        names: list[str] = []
        for out in (
            _adb_capture(["shell", "run-as", package, "ls", db_dir], serial),
            _adb_root_capture(f"ls {db_dir}", serial),
            _adb_capture(["shell", "su", "-c", f"ls {db_dir}"], serial),
        ):
            if out:
                names = [
                    line.strip().rsplit("/", 1)[-1]
                    for line in out.splitlines()
                    if line.strip().lower().endswith(".db")
                ]
                if names:
                    break
        for fname in names:
            if not re.fullmatch(r"[A-Za-z0-9_.\-]+\.db", fname):
                continue
            device_path = f"{db_dir}/{fname}"
            local_name = _local_db_name(user_id, storage, fname)
            # 本地同名（含跨用户前缀撞名或已存在文件）一律跳过，绝不覆盖已回拉物证。
            if local_name.lower() in used_local or (dump_dir / local_name).exists():
                logger.warning("[capture] 本地落地库文件名冲突，跳过回拉：%s", device_path)
                continue
            used_local.add(local_name.lower())
            local = _adb_pull_db(device_path, dump_dir, serial, local_name=local_name)
            if local is None:
                continue
            pulled[device_path] = local
            if user_id == 0 and storage == "ce":
                pulled[f"/data/user/0/{package}/databases/{fname}"] = local
    return pulled


def _pull_exported_tmp_dir(
    dump_dir: Path, serial: str | None = None, remote_tmp_dir: str | None = None
) -> None:
    """仅从当次隔离远端导出目录回拉匹配安全名的 ``*.plain.db``。绝不抛。"""
    if not remote_tmp_dir or not _EXPORTED_DB_TMP_RE.fullmatch(remote_tmp_dir):
        return
    out = _adb_capture(["shell", "ls", remote_tmp_dir], serial)
    if not out:
        return
    for line in out.splitlines():
        name = line.strip()
        if _is_safe_plain_db_name(name):
            _adb_pull_db(f"{remote_tmp_dir}/{name}", dump_dir, serial)


# ---------------------------------------------------------------------------
# 计时 / 子进程清理
# ---------------------------------------------------------------------------


def _invoke_interaction(
    callback: Callable[..., object], *args: object, deadline_monotonic: float,
) -> object:
    """Pass a deadline when supported; never retry a callback after it executes.

    Legacy no-keyword callbacks remain caller-trusted, cooperative code. Only
    adapters accepting the deadline can bound their individual device commands.
    """
    try:
        signature = inspect.signature(callback)
    except (TypeError, ValueError):
        return callback(*args)
    try:
        signature.bind(*args, deadline_monotonic=deadline_monotonic)
    except TypeError:
        return callback(*args)
    return callback(*args, deadline_monotonic=deadline_monotonic)


def _wait(duration: float) -> None:
    """采集等待。隔离为函数便于测试 monkeypatch（避免真睡 duration 秒）。"""
    time.sleep(max(0.0, duration))


def _monotonic() -> float:
    """单调时钟读数（秒）。隔离为函数便于测试 monkeypatch 预算超时，而无需真流逝时间。"""
    return time.monotonic()


def _budget_remaining(started_at: float, total_budget_sec: int) -> float:
    """据采集起点与总预算算剩余可用秒数（≤0 表示预算已耗尽）。用 _monotonic 便于测试。"""
    elapsed = _monotonic() - started_at
    return float(total_budget_sec) - elapsed


# ---------------------------------------------------------------------------
# ② frida-core 会话 liveness（治默认路径假成功：resume 后进程秒退却报成功）
# ---------------------------------------------------------------------------


def _frida_bridge_status(session: Any) -> dict[str, Any]:
    """本次会话的 Java/ObjC bridge 供给与求值情况（Frida 17+）。绝不抛。

    Java bridge 供给/求值与家族级 hook 注册状态分开记录；unsupported API 本身不证明反检测。
    """
    empty: dict[str, Any] = {"requested": [], "loaded": [], "missing": [], "failed": {}, "eval_failed": []}
    if session is None:
        return empty
    try:
        st = getattr(session, "_fxapk_bridge_state", None)
        if isinstance(st, dict):
            failed_raw = st.get("failed")
            failed = (
                {str(k): str(v) for k, v in failed_raw.items()}
                if isinstance(failed_raw, Mapping)
                else {}
            )
            failed_lower = {k.lower() for k in failed}
            loaded = [x for x in (st.get("loaded") or []) if str(x).lower() not in failed_lower]
            return {
                "requested": list(st.get("requested") or []),
                "loaded": loaded,
                "missing": list(st.get("missing") or []),
                "failed": failed,
                "eval_failed": sorted(failed),
            }
    except Exception:
        logger.debug("[capture] 读取 bridge 状态失败（忽略）", exc_info=True)
    return empty


def _extract_bridge_failures(bridge_status: Mapping[str, Any] | None) -> tuple[dict[str, str], list[str]]:
    if not isinstance(bridge_status, Mapping):
        return {}, []
    failed_raw = bridge_status.get("failed")
    failed = (
        {str(k): str(v) for k, v in failed_raw.items()}
        if isinstance(failed_raw, Mapping)
        else {}
    )
    eval_failed = sorted(failed)
    if not eval_failed and isinstance(bridge_status.get("eval_failed"), list):
        eval_failed = sorted({str(x) for x in bridge_status["eval_failed"] if str(x)})
    return failed, eval_failed


#: frida 未就绪时受影响的既有证据层（仅列名，不采集/不暴露其内容）。
_FRIDA_DEPENDENT_LAYERS: tuple[str, ...] = ("function_level_call", "business_plaintext")


def _frida_readiness_projection(
    *,
    frida_requested: bool,
    version_match_ok: bool | None,
    session_alive: bool,
    subprocess_started: bool,
    subprocess_exited: bool,
    retreated: bool,
    observed: bool = True,
    pre_window_hook_status: str | None = None,
    bridge_status: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """把动态窗口前已测得的 frida 状态投影成纯状态元数据。不新增任何探测。

    pre_window_status：``not_requested`` / ``unobserved``（未走到测量点）/ ``session_alive``（会话或子进程
    在 grace 后仍存活，hook 安装待收尾确认）/ ``not_ready``（已测得：秒退、熔断、或未能启动）。

    pre_window_hook_readiness：窗口前已测得的 hook 注册状态，与进程/会话存活分开记录：
    ``confirmed``（窗口前 probe_state 已报全部家族 installed）/ ``not_ready`` / ``unobserved`` /
    ``not_requested``。``pre_window_*`` 字段一经投影不随收尾 hook 状态改写。
    """
    failed, eval_failed = _extract_bridge_failures(bridge_status)
    if not frida_requested:
        status = "not_requested"
    elif not observed:
        status = "unobserved"
    elif session_alive or (subprocess_started and not subprocess_exited):
        status = "session_alive"
    else:
        status = "not_ready"
    if status in ("not_requested", "not_ready", "unobserved"):
        hook = status
    elif eval_failed or pre_window_hook_status == "java-unavailable":
        hook = "not_ready"
    elif pre_window_hook_status == "confirmed":
        hook = "confirmed"
    else:
        hook = "unobserved"
    layers = list(_FRIDA_DEPENDENT_LAYERS) if hook in ("not_ready", "unobserved") else []
    return {
        "pre_window_status": status,
        "pre_window_hook_readiness": hook,
        "pre_window_affected_evidence_layers": layers,
        "status": status,
        "version_match_ok": version_match_ok,
        "retreated": retreated,
        "subprocess_exited": subprocess_exited,
        "hook_ready_status": None,
        "failed": failed,
        "eval_failed": eval_failed,
        "affected_evidence_layers": list(layers),
    }


def _finalize_frida_readiness(
    readiness: dict[str, Any],
    *,
    hook_status: str | None,
    bridge_status: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """并入收尾已测得的 hook_ready_status 与 bridge 求值失败状态。"""
    out = dict(readiness)
    out["hook_ready_status"] = hook_status
    pre = out.get("pre_window_status")
    if pre == "session_alive":
        out["status"] = "ready" if hook_status == "confirmed" else "unobserved"
    else:
        out["status"] = pre
    failed, eval_failed = _extract_bridge_failures(bridge_status if bridge_status is not None else out)
    out["failed"] = failed
    out["eval_failed"] = eval_failed
    if eval_failed and out.get("status") in ("session_alive", "ready", "unobserved"):
        out["status"] = "not_ready"
    out["affected_evidence_layers"] = (
        list(_FRIDA_DEPENDENT_LAYERS) if out["status"] in ("not_ready", "unobserved") else []
    )
    return out


def _frida_hook_status(session: Any, probe_state: dict[str, Any] | None = None) -> str:
    """Return confirmed only when each requested family reported installed registrations."""
    if session is None:
        return "none"
    try:
        if isinstance(probe_state, dict):
            if probe_state.get("java_bridge_ready") is False:
                return "java-unavailable"
            requested = probe_state.get("requested_hooks")
            families = probe_state.get("families")
            if (
                isinstance(requested, list)
                and requested
                and isinstance(families, dict)
                and all(
                    isinstance(families.get(name), dict)
                    and families[name].get("registration_status") == "installed"
                    for name in requested
                )
            ):
                return "confirmed"
            return "unconfirmed"
        flag = getattr(session, "_fxapk_hook_ready", None)
        if isinstance(flag, dict):
            ready = flag.get("ready")
            if ready is False:
                return "java-unavailable"
    except Exception:
        logger.debug("[capture] 读 hook_ready 标志异常", exc_info=True)
    return "unconfirmed"


def _frida_session_alive(session: Any) -> bool:
    """判定 frida-core 会话对应的 spawned 进程是否仍存活（resume 后未秒退）。

    优先看 ``session.is_detached``（frida 在目标进程退出/崩溃时把会话标 detached）；
    再尽力用会话的 device+pid 重新 ``enumerate_processes`` 确认 pid 仍在。任一确凿判死 →
    False；拿不到判据（测试替身/接口缺失）→ 保守判 True（不误降级正常会话）。绝不抛。

    真机上 detached / 进程消失才是"秒退"的确证；单测 monkeypatch 本函数直接给期望结果。
    """
    # TODO(real-device): 需真机验证后方可依赖——is_detached / enumerate_processes 只有真机可信。
    if session is None:
        return False
    # 1) 会话是否已 detached（进程崩溃/退出时 frida 置位）。
    is_detached = getattr(session, "is_detached", None)
    try:
        detached = is_detached() if callable(is_detached) else bool(is_detached)
    except Exception:
        logger.debug("[capture] 读取 session.is_detached 失败（忽略）", exc_info=True)
        detached = False
    if detached:
        logger.warning("[capture] frida-core 会话已 detached（spawned 进程疑似秒退）")
        return False
    # 2) 重新 enumerate 确认 spawned pid 仍在（拿不到设备/pid → 不据此判死）。
    pid = getattr(session, "pid", None)
    device_handle = getattr(session, "_fxapk_device", None)
    if isinstance(pid, int) and device_handle is not None:
        enum = getattr(device_handle, "enumerate_processes", None)
        if callable(enum):
            try:
                procs: Any = enum()
                live_pids = {getattr(p, "pid", None) for p in procs}
            except Exception:
                logger.debug("[capture] enumerate_processes 失败（忽略，不据此判死）", exc_info=True)
                return True
            if pid not in live_pids:
                logger.warning("[capture] spawned pid=%s 不在设备进程表（秒退）", pid)
                return False
    return True


# ---------------------------------------------------------------------------
# ① floor 自动化：设备侧带外 pcap 保底 runner（可注入/可 mock，真机部分封在此）
# ---------------------------------------------------------------------------
#
# floor_first 决策恒 True：反 frida / pinning / native 协议对带外 pcap 全无效化，起手先起、
# 收尾停，保证接入节点这条产出永远有——治"几小时零产出"。真机依赖（设备侧 tcpdump / PCAPdroid
# 或旁路抓包）封在 _start_floor_pcap/_stop_floor_pcap，单测一律 mock，不触真机/真子进程。


@dataclass
class _FloorPcap:
    """floor 带外 pcap 句柄：设备上 tcpdump 落盘路径 + 记录其 PID 的文件 + serial。

    tcpdump 以 ``nohup ... &`` 在设备后台运行（脱离 adb-shell 会话存活），PID 写进 ``pid_path``，
    收尾按 PID 精确 SIGINT（root）——比 ``pkill -INT tcpdump`` 更可靠（真机实测：非 root 的
    ``adb shell pkill`` 杀不动 root 的 tcpdump，报 Operation not permitted；且按名杀有误伤/漏杀风险）。
    """

    remote_path: str
    pid_path: str
    serial: str | None
    net_start: dict[str, str] | None = None  # 开抓时的出站网络态快照（漂移检测基线）。


# 网络态漂移检测（Codex fengzhixin 案抓包交接 §5.1）：开抓/停抓各快照一次出站网络态，跨网络/接口
# 漂移则本轮带外 pcap 掺入非目标网络流量、接入节点须按污染核。比对字段（两端都采到才参与判定）。
_NET_FIELDS = ("iface", "src", "gateway", "ssid")
_FLOOR_NETSTATE_NAME = "floor.netstate.json"  # 网络态留痕 + 漂移判定 sidecar（与 floor.pcap 同目录）。


def _snapshot_netstate(serial: str | None = None) -> dict[str, str]:
    """快照设备出站网络态：默认路由 iface/src/gateway（``ip route get``）+ 当前 SSID（best-effort）。

    非 root 即可取；取不到的字段留空。绝不抛（失败返回已采到的部分/空 dict，调用方据空判"未采集"）。
    """
    state: dict[str, str] = {}
    try:
        route = _adb_capture(["shell", "ip", "route", "get", "8.8.8.8"], serial) or ""
        for name, pat in (
            ("iface", r"\bdev\s+(\S+)"),
            ("src", r"\bsrc\s+(\S+)"),
            ("gateway", r"\bvia\s+(\S+)"),
        ):
            m = re.search(pat, route)
            if m:
                state[name] = m.group(1)
    except Exception:  # noqa: BLE001 - 网络态快照失败不影响抓包
        logger.debug("[capture] floor：ip route 网络态快照失败（忽略）", exc_info=True)
    try:
        wifi = _adb_capture(["shell", "dumpsys", "wifi"], serial) or ""
        m = re.search(r'SSID:\s*"?([^",\r\n]+)', wifi)
        if m:
            ssid = m.group(1).strip()
            if ssid and ssid.lower() not in ("<unknown ssid>", "unknown ssid", "none", "null"):
                state["ssid"] = ssid
    except Exception:  # noqa: BLE001 - SSID 取不到（新版 Android 限制）属预期降级
        logger.debug("[capture] floor：SSID 快照失败（忽略）", exc_info=True)
    return state


def _write_floor_netstate(
    out_path: Path, net_start: dict[str, str] | None, net_end: dict[str, str]
) -> bool:
    """写 floor 网络态留痕 + 漂移检测 sidecar（``floor.netstate.json``）；漂移则 WARNING。返回是否漂移。

    只比对两端**都采到**的字段（避免"未采集"误报漂移）。绝不抛。
    """
    import json

    from fxapk.core.atomic import atomic_write_text

    start = net_start or {}
    end = net_end or {}
    changed = (
        sorted(f for f in _NET_FIELDS if f in start and f in end and start[f] != end[f])
        if start and end
        else []
    )
    drifted = bool(changed)
    if not (start and end):
        note = "网络态未完整采集（设备/命令不支持时留空），本轮不做漂移判定。"
    elif drifted:
        note = (
            "开抓与停抓的出站网络态不一致（默认路由/源IP/SSID 变化）——本轮 floor pcap 可能跨网络/"
            "接口、掺入非目标网络流量；接入节点须按『网络漂移污染』核，勿直接当目标 App 真实链路。"
        )
    else:
        note = "开抓与停抓出站网络态一致（未见漂移）。"
    payload = {
        "drifted": drifted,
        "changed_fields": changed,
        "start": start,
        "end": end,
        "note": note,
    }
    try:
        atomic_write_text(
            out_path / _FLOOR_NETSTATE_NAME,
            json.dumps(payload, ensure_ascii=False, indent=2),
        )
    except OSError:
        logger.warning("[capture] floor：写网络态 sidecar 失败（忽略）", exc_info=True)
    if drifted:
        logger.warning(
            "[capture] floor：★网络漂移（%s）——开抓 %s → 停抓 %s；本轮带外 pcap 可能掺入其它网络流量，"
            "接入节点须按污染核（见 %s）。",
            changed, start, end, _FLOOR_NETSTATE_NAME,
        )
    return drifted


def _find_device_tcpdump(serial: str | None) -> str | None:
    """在设备上找可执行 tcpdump（root 上下文）；PATH 里有 → ``"tcpdump"``，已装的 → 其路径；无 → None。

    经 ``provision._adb_root_shell``（adbd-root 直执 / 多形态 su 兜底），不再用天真 ``su -c``。绝不抛。
    """
    if provision._adb_root_shell("command -v tcpdump >/dev/null 2>&1", serial):
        return "tcpdump"
    for p in _TCPDUMP_KNOWN_PATHS:
        if provision._adb_root_shell(f"test -x {p}", serial):
            return p
    return None


def _push_tcpdump(serial: str | None) -> str | None:
    """设备无 tcpdump 时，push 用户经 ``FXAPK_TCPDUMP_BIN`` 指定的二进制（须与设备 ABI 匹配）+ chmod。

    返回设备上可执行路径或 None（未配置 env / 文件不存在 / push / chmod 失败 → None，优雅降级）。绝不抛。
    仿 ``provision`` 的 frida-server 部署：``adb push`` + ``_adb_root_shell chmod 755``。
    """
    try:
        src = os.environ.get(_TCPDUMP_ENV)
        if not src or not Path(src).is_file():
            return None
        if not _adb(["push", src, _TCPDUMP_REMOTE], serial):
            logger.warning("[capture] floor：push tcpdump 失败（设备离线 / 路径不可写？）")
            return None
        if not provision._adb_root_shell(f"chmod 755 {_TCPDUMP_REMOTE}", serial):
            logger.warning("[capture] floor：chmod tcpdump 失败（设备未 root？）")
            return None
        logger.info("[capture] floor：已 push tcpdump → %s（来源 %s）", _TCPDUMP_REMOTE, src)
        return _TCPDUMP_REMOTE
    except Exception:
        logger.exception("[capture] floor：push tcpdump 异常（降级）")
        return None


def _start_floor_pcap(
    package: str, out_path: Path, serial: str | None = None, *, pass_tag: str = ""
) -> _FloorPcap | None:
    """起设备侧带外 pcap 保底（tcpdump -w 到设备 tmp）。返回句柄；起不来 → None，绝不阻断抓包。

    带外 pcap 对反 frida / TLS pinning / native 自建协议全无效化——加固样本 frida/mitm 零产出
    时它仍拿得到接入节点 IP:port（穿透锚点）。真机依赖封在此，单测 mock 掉 provision/adb/spawn。
    root 与 su 语法复用 ``provision`` 的健壮处理（adbd-root / 多形态 su / 单引号包裹）。
    """
    # TODO(real-device): 接口名(-i any) 与部分机型 tcpdump/AF_PACKET 权限仍需真机对齐；无 tcpdump/root → 降级。
    #
    # ★证据防丢（P0-c）：设备侧路径必须按 pass 区分。`_stop_floor_pcap` 承诺"pull 失败/本地无效时
    #   **绝不删除**远端 pcap，留在设备上供手动重拉"——若两遍共用同一个固定远端路径，第二遍起手的
    #   `rm -f` 就会把第一遍特意保留的那份原始 pcap 删掉，造成**不可恢复的 original 基线证据丢失**。
    #   pass_tag 为空时沿用原路径（单遍调用/向后兼容）。
    #   ★已知边界（预存在、非本机制引入）：pass_tag 只在**同一次运行内**消歧。跨运行时，下一次 run 的
    #   pass1 起手 rm 仍会清掉上一次 run 因 pull 失败保留在设备上的 `.pass1`。仅影响"手动重拉"这一兜底
    #   （本地 pull 成功的证据按各自 out_dir 隔离、不受影响）。若要根治需再叠 run 级标识（时间戳/case id），
    #   代价是远端路径不再可预期、手动重拉要先列目录——本片不做。
    if _validate_pass_tag(pass_tag) is None:
        logger.warning("[capture] floor：非法 pass_tag=%r，拒绝启动", pass_tag)
        return None
    remote_pcap = f"{_FLOOR_REMOTE_PCAP}.{pass_tag}" if pass_tag else _FLOOR_REMOTE_PCAP
    remote_pid = f"{_FLOOR_PID_PATH}.{pass_tag}" if pass_tag else _FLOOR_PID_PATH
    try:
        if not tools.adb_path():
            return None
        tcpdump = _find_device_tcpdump(serial) or _push_tcpdump(serial)
        if not tcpdump:
            logger.info(
                "[capture] floor：设备无 tcpdump 且未提供可 push 的二进制（设 %s），带外 pcap 不可用（降级）",
                _TCPDUMP_ENV,
            )
            return None
        # 后台起 tcpdump（nohup + &，脱离 adb-shell 会话存活），PID 写文件供收尾精确 SIGINT。
        # -U 每包即刷盘（中断不丢缓冲）；-i any 抓全部接口；-s 0 抓全长。经 provision._adb_root_shell
        # 以 root 起（adbd-root 直执 / 多形态 su / 单引号包裹）。两处防"非 root 假成功"（codex review P1）:
        #   ① `[ "$(id -u)" = 0 ] || exit 1`：非 root 的 adb shell 路径直接失败退出，逼 _adb_root_shell
        #      改走 su（否则非 root shell 里 tcpdump 因无抓包权限秒退，但末尾 echo $! 仍 exit 0 → 假成功、
        #      floor 报已起却产出空 pcap）。
        #   ② 起后台后 `sleep 1; kill -0 <pid>`：验 tcpdump 仍活；死了（无 AF_PACKET/坏接口/无权限）→ 命令
        #      非零 → floor 判失败降级，绝不假成功。
        launch = (
            '[ "$(id -u)" = 0 ] || exit 1; '
            f"rm -f {remote_pcap} {remote_pid}; "
            f"nohup {tcpdump} -i any -s 0 -U -w {remote_pcap} >/dev/null 2>&1 & "
            f"echo $! > {remote_pid}; "
            f"sleep 1; kill -0 $(cat {remote_pid} 2>/dev/null) 2>/dev/null"
        )
        if not provision._adb_root_shell(launch, serial):
            logger.info("[capture] floor：tcpdump 未能以 root 起或起后即退（无 root / 无抓包权限），带外 pcap 不可用（降级）")
            return None
        logger.info("[capture] floor：设备侧 tcpdump 已起（%s → %s，后台+pidfile）", tcpdump, remote_pcap)
        return _FloorPcap(
            remote_path=remote_pcap,
            pid_path=remote_pid,
            serial=serial,
            net_start=_snapshot_netstate(serial),  # 开抓网络态基线（漂移检测）
        )
    except Exception:
        logger.exception("[capture] floor：起设备侧 tcpdump 失败（降级，不阻断）")
        return None


# 有效 pcap/pcapng 文件的起始 magic（判本地 floor.pcap 是否真拉回、可解析）。
_PCAP_MAGICS = (
    b"\xa1\xb2\xc3\xd4",
    b"\xa1\xb2\x3c\x4d",
    b"\xd4\xc3\xb2\xa1",
    b"\x4d\x3c\xb2\xa1",
    b"\x0a\x0d\x0d\x0a",
)


def _floor_pcap_valid(local: Path) -> bool:
    """本地 floor.pcap 是否有效——size ≥ pcap 头 + 起始 magic 认得（拉回 0 字节/半截不算数）。"""
    try:
        if not local.is_file() or local.stat().st_size < 24:
            return False
        with local.open("rb") as fh:
            return fh.read(4) in _PCAP_MAGICS
    except OSError:
        return False


def _stop_floor_pcap(handle: _FloorPcap, out_path: Path) -> Path | None:
    """停设备侧 tcpdump、adb pull 落盘 ``out/floor.pcap``、**仅在本地有效后**才清设备残留。绝不抛。

    ★证据防丢（P0-3）：pull 失败 / 本地为空 / magic 不认（不可解析）时【绝不删除远端 pcap】——
    保留在设备侧供手动重拉，只有本地文件 size 有效且 magic 认得后才 rm 远端 pcap。
    """
    try:
        serial = handle.serial
        # 1) 按 PID 精确 SIGINT（root）令 tcpdump flush 落盘并退出（-INT 留全 pcap 尾）；拿不到
        #    PID 再退 pkill 兜底。前置 `[ "$(id -u)" = 0 ] || exit 1` 守卫：非 root 的 adb shell 路径
        #    直接退出，逼 _adb_root_shell 走 su。
        provision._adb_root_shell(
            '[ "$(id -u)" = 0 ] || exit 1; '
            f"kill -INT $(cat {handle.pid_path} 2>/dev/null) 2>/dev/null || pkill -INT tcpdump",
            serial,
        )
        _wait(_FLOOR_FLUSH_GRACE)  # 给 flush + 落盘一点时间
        # 停抓后再快照网络态，与开抓基线比对 → 漂移则本轮 pcap 可能掺入非目标网络流量（落 sidecar）。
        _write_floor_netstate(out_path, handle.net_start, _snapshot_netstate(serial))
        # 2) adb pull 到**唯一临时文件**：要求 _adb 返回成功【且】临时文件 magic/size 有效——
        #    ★防旧证据误判（P0-3 复审）：若直接拉到固定 floor.pcap，本轮 pull 失败不覆盖旧文件时，
        #    旧 floor.pcap 会被当本轮成功、随后误删本轮远端证据。临时文件+校验通过才原子替换。
        local = out_path / _FLOOR_LOCAL_NAME
        tmp = out_path / (_FLOOR_LOCAL_NAME + ".tmp")
        try:
            tmp.unlink(missing_ok=True)  # 清掉上一轮可能残留的临时文件
        except OSError:
            logger.debug("[capture] floor：清临时文件失败（忽略）", exc_info=True)
        pulled_ok = _adb_pull_to(handle.remote_path, tmp, serial) and _floor_pcap_valid(tmp)
        if not pulled_ok:  # 首拉失败/无效 → chmod 644 兜底再拉（root tcpdump 写的文件常 0600 拉不动）
            provision._adb_root_shell(f"chmod 644 {handle.remote_path} 2>/dev/null", serial)
            pulled_ok = _adb_pull_to(handle.remote_path, tmp, serial) and _floor_pcap_valid(tmp)
        # 3) 本轮确实拉到有效文件才原子替换 floor.pcap + 清远端；否则保留远端供手动重拉（绝不删证据）。
        if pulled_ok:
            try:
                os.replace(tmp, local)
            except OSError:
                logger.exception("[capture] floor：替换 floor.pcap 失败（保留远端 pcap）")
                provision._adb_root_shell(f"rm -f {handle.pid_path}", serial)
                return None
            logger.info("[capture] floor：带外 pcap 已拉回 %s（%d 字节）", local, local.stat().st_size)
            provision._adb_root_shell(f"rm -f {handle.remote_path} {handle.pid_path}", serial)
            return local
        try:
            tmp.unlink(missing_ok=True)  # 失败的临时文件不留
        except OSError:
            logger.debug("[capture] floor：清失败临时文件失败（忽略）", exc_info=True)
        logger.warning(
            "[capture] floor：带外 pcap 拉回失败/为空/不可解析——【已保留设备侧 %s 未删除】，"
            "可手动 `adb -s %s pull %s`；仅清 pidfile。",
            handle.remote_path,
            serial,
            handle.remote_path,
        )
        provision._adb_root_shell(f"rm -f {handle.pid_path}", serial)  # 只清 pidfile，保留远端 pcap
        return None
    except Exception:
        logger.exception("[capture] floor：收尾设备侧 tcpdump 异常（忽略）")
        return None


# ---------------------------------------------------------------------------
# Root 真机 eCapture 内核级零注入 TLS/QUIC 明文后端
# ---------------------------------------------------------------------------


@dataclass
class _EcaptureHandle:
    """设备侧 eCapture 后台捕获句柄（ARM64 Root）。"""

    remote_pcapng: str
    pid_path: str
    serial: str | None
    uid: str = ""
    libssl: str = ""
    cleanup_verified: bool = True
    cleanup_warnings: list[str] = field(default_factory=list)
    keylog_status: str = ""
    bin_path: str = ""
    cleanup_status: str = ""
    cleanup_recovery: dict[str, Any] = field(default_factory=dict)


def _validate_pass_tag(pass_tag: str) -> str | None:
    """严格校验 pass_tag：空串或 1..32 位 [A-Za-z0-9_-]，防止设备侧路径穿越或 shell 注入。"""
    if not isinstance(pass_tag, str):
        return None
    if pass_tag == "":
        return ""
    return pass_tag if _PASS_TAG_RE.fullmatch(pass_tag) else None


def _validate_ecapture_libssl_path(raw: str) -> str | None:
    """严格校验设备侧 --libssl 路径：仅允许绝对安全字符集、禁止路径穿越、必须 .so 结尾。"""
    if not isinstance(raw, str):
        return None
    cand = raw.strip()
    if not _ECAPTURE_LIBSSL_RE.fullmatch(cand):
        return None
    if ".." in cand.split("/") or "//" in cand:
        return None
    return cand


def _discover_ecapture_libssl(package: str, serial: str | None = None) -> str:
    """通过 ``pm path <package>`` 定位应用自带的 ``libflutter.so`` / ``libcronet.so``（安全降级）。

    当 ``extractNativeLibs="false"`` 将 ``.so`` 留在 APK 内部或应用走系统 BoringSSL/Conscrypt 时，
    安全返回空串（交 eCapture 默认挂接系统 SSL 库），绝不抛异常。
    """
    if not device.is_valid_package(package):
        return ""
    try:
        pm_out = _adb_capture(["shell", "pm", "path", package], serial) or ""
        apk_path = ""
        for line in pm_out.splitlines():
            s = line.strip()
            if s.startswith("package:"):
                apk_path = s.split(":", 1)[1].strip()
                break
        if not apk_path:
            return ""
        app_dir = posixpath.dirname(apk_path)
        if (
            not _ECAPTURE_APP_DIR_RE.fullmatch(app_dir)
            or ".." in app_dir.split("/")
            or "//" in app_dir
            or not any(app_dir.startswith(root) for root in _ECAPTURE_ALLOWED_APP_ROOTS)
        ):
            return ""
        for sub in ("arm64", "arm64-v8a"):
            cand_dir = f"{app_dir}/lib/{sub}"
            q_dir = provision._shq(cand_dir)
            listing = _adb_capture(["shell", f"ls -1 -- {q_dir}"], serial)
            if not (listing and listing.strip()):
                listing = _adb_root_capture(f"ls -1 -- {q_dir}", serial)
            if not (listing and listing.strip()):
                continue
            entries: list[str] = []
            for raw_line in listing.splitlines():
                name = raw_line.strip()
                if (
                    not name
                    or "/" in name
                    or ".." in name
                    or any(ch.isspace() for ch in name)
                    or not name.endswith(".so")
                    or not name.startswith(("libflutter", "libcronet"))
                ):
                    continue
                entries.append(name)
            for name in sorted(entries):
                full = _validate_ecapture_libssl_path(f"{cand_dir}/{name}")
                if full:
                    return full
    except Exception:  # noqa: BLE001 - best-effort discovery
        logger.debug("[capture] eCapture：探测应用 bundled libssl 失败（降级默认系统库）", exc_info=True)
    return ""


def _is_valid_arm64_ecapture_bin(path: Path) -> bool:
    """校验主机待推 eCapture 文件为非符号链接常规 ELF64 LE ET_EXEC/ET_DYN AArch64 二进制。"""
    return capability_probe.is_valid_arm64_ecapture_bin(path)


def _set_ecapture_receipt(
    receipt: dict[str, Any] | None,
    reason: str,
    warning: str = "",
    *,
    candidate_uids: tuple[str, ...] = (),
) -> None:
    if receipt is None:
        return
    receipt["status"] = "declined"
    receipt["reason"] = reason
    if warning:
        receipt["warning"] = warning
    if candidate_uids:
        receipt["candidate_uids"] = list(candidate_uids)


def _remove_remote_files(paths: list[str], serial: str | None) -> bool:
    """以 root 删除远端文件并校验全部路径（含悬空符号链接）均已不存在；绝不用 ``; true`` 掩盖失败。"""
    targets = [p for p in dict.fromkeys(paths) if isinstance(p, str) and p]
    if not targets:
        return True
    quoted = [provision._shq(p) for p in targets]
    rm_part = " ".join(quoted)
    checks = " && ".join(f"[ ! -e {q} ] && [ ! -L {q} ]" for q in quoted)
    cmd = f'[ "$(id -u)" = 0 ] || exit 1; rm -f -- {rm_part} && {checks}'
    return bool(provision._adb_root_shell(cmd, serial))


def _remove_remote_files_best_effort(paths: list[str], serial: str | None) -> list[str]:
    """尽力删除远端暂存路径并返回未能确认已移除的实际路径（先 root 整批，再逐路 root / shell 回退）。"""
    targets = [p for p in dict.fromkeys(paths) if isinstance(p, str) and p]
    if not targets:
        return []
    if _remove_remote_files(targets, serial):
        return []
    outstanding: list[str] = []
    for p in targets:
        if len(targets) > 1 and _remove_remote_files([p], serial):
            continue
        q = provision._shq(p)
        if _adb(["shell", f"rm -f -- {q} && [ ! -e {q} ] && [ ! -L {q} ]"], serial):
            continue
        outstanding.append(p)
    return outstanding


def _record_outstanding_staged_paths(
    receipt: dict[str, Any] | None,
    outstanding: list[str],
    *,
    target_bin: str = "",
    upload_tmp: str = "",
) -> None:
    if not outstanding or receipt is None:
        return
    receipt["cleanup_verified"] = False
    receipt["outstanding_paths"] = list(outstanding)
    if upload_tmp and upload_tmp in outstanding:
        receipt["remote_upload"] = upload_tmp
    if target_bin and target_bin in outstanding:
        receipt["remote_bin"] = target_bin
    elif not upload_tmp:
        receipt["remote_bin"] = outstanding[0]


def _stage_ecapture_binary(
    src_remote: str,
    target_bin: str,
    expected_sha: str,
    serial: str | None,
    *,
    remove_src: bool,
    receipt: dict[str, Any] | None,
) -> bool:
    """以 root 将远端文件复制到 root 所属 ``0700`` 独立每轮路径（``set -C`` 防符号链接竞态）并复核 SHA-256。"""
    q_src = provision._shq(src_remote)
    q_bin = provision._shq(target_bin)
    rm_src_part = f" && rm -f -- {q_src} && [ ! -e {q_src} ] && [ ! -L {q_src} ]" if remove_src else ""
    seal_cmd = (
        '[ "$(id -u)" = 0 ] || exit 1; '
        "umask 077; "
        f"test -f {q_src} && ! test -L {q_src} && "
        f"rm -f -- {q_bin} && "
        f"(set -C; cat -- {q_src} > {q_bin}) && "
        f"chown 0:0 {q_bin} && "
        f"chmod 0700 {q_bin}"
        f"{rm_src_part}"
    )

    def _abort(reason: str, warn: str) -> bool:
        cleanup_paths = [target_bin, *([src_remote] if remove_src else [])]
        outstanding = _remove_remote_files_best_effort(cleanup_paths, serial)
        full_warn = (
            f"{warn}（清理未验证，残留路径：{', '.join(outstanding)}）"
            if outstanding
            else warn
        )
        logger.warning("[capture] %s", full_warn)
        _set_ecapture_receipt(receipt, reason, full_warn)
        _record_outstanding_staged_paths(
            receipt, outstanding, target_bin=target_bin, upload_tmp=src_remote if remove_src else "",
        )
        return False

    if not provision._adb_root_shell(seal_cmd, serial):
        return _abort(
            "stage_failed",
            f"eCapture：以 root 封装每轮二进制 {target_bin}（chown 0:0 / chmod 0700）失败，已保留既有远端文件并拒绝执行",
        )
    if not provision._adb_root_shell(capability_probe.ecapture_remote_sha256_cmd(expected_sha, target_bin), serial):
        return _abort(
            "remote_sha256_mismatch",
            f"eCapture：每轮二进制 {target_bin} 的 sha256sum 校验失败或不匹配，已清理并拒绝以 root 执行",
        )
    return True


def _find_or_push_ecapture(
    serial: str | None,
    *,
    receipt: dict[str, Any] | None = None,
    remote_bin: str | None = None,
) -> str | None:
    """确认设备为 ARM64 Root 并将可信 eCapture 二进制封装到独立的每轮 root-only ``0700`` 路径。

    优先级 1：``FXAPK_ECAPTURE_BIN`` 经临时上传路径由 root 复制为新 inode（``0700``）并校验 SHA-256，
    绝不修改或覆盖共享的 ``/data/local/tmp/ecapture``。
    优先级 2：未设 ``FXAPK_ECAPTURE_BIN`` 时，校验既有 ``/data/local/tmp/ecapture`` 匹配
    ``FXAPK_ECAPTURE_SHA256`` 后，由 root 复制到每轮 ``0700`` 路径并再次校验 SHA-256。
    """
    target_bin = remote_bin if remote_bin is not None else f"/data/local/tmp/fxapk_ecap_bin_default_{uuid.uuid4().hex[:16]}"
    if (
        not isinstance(target_bin, str)
        or not capability_probe._SAFE_REMOTE_PATH_RE.fullmatch(target_bin)
        or ".." in target_bin.split("/")
        or target_bin == _ECAPTURE_REMOTE
    ):
        logger.warning("[capture] eCapture：非法每轮二进制路径 %r，拒绝执行", target_bin)
        _set_ecapture_receipt(receipt, "invalid_remote_bin")
        return None
    created_paths: list[str] = []
    upload_path = ""
    try:
        abi = (provision.device_abi(serial) or "").strip().lower()
        if not capability_probe.is_arm64_abi(abi):
            logger.debug("[capture] eCapture：设备 ABI=%r 非 ARM64，跳过", abi)
            _set_ecapture_receipt(receipt, "abi_unsupported")
            return None
        id_status, detail = capability_probe.ecapture_identity_status(serial)
        if id_status == "remote_verified":
            pinned_sha = detail
            created_paths.append(target_bin)
            if not _stage_ecapture_binary(
                _ECAPTURE_REMOTE, target_bin, pinned_sha, serial, remove_src=False, receipt=receipt,
            ):
                created_paths.clear()
                return None
            if receipt is not None:
                receipt["verified_sha256"] = pinned_sha
                receipt["remote_bin"] = target_bin
            logger.info("[capture] eCapture：已将预置二进制封装并校验至每轮路径 → %s", target_bin)
            return target_bin
        if id_status == "host_ready":
            if not provision._adb_root_shell('[ "$(id -u)" = 0 ]', serial):
                warn = "eCapture：目标设备未确认 root 权限（id -u != 0），跳过上传主机二进制"
                logger.warning("[capture] %s", warn)
                _set_ecapture_receipt(receipt, "root_required", warn)
                return None
            host_sha = detail
            src_path = Path((os.environ.get(_ECAPTURE_ENV) or "").strip())
            upload_tmp = f"{target_bin}.upload"
            upload_path = upload_tmp
            created_paths.append(upload_tmp)
            if not _adb(["push", str(src_path), upload_tmp], serial):
                outstanding = _remove_remote_files_best_effort([upload_tmp], serial)
                created_paths.clear()
                warn = "eCapture：adb push 主机二进制至暂存路径失败，已保留既有远端文件并拒绝执行"
                if outstanding:
                    warn = f"{warn}（清理未验证，残留路径：{', '.join(outstanding)}）"
                logger.warning("[capture] %s", warn)
                _set_ecapture_receipt(receipt, "push_failed", warn)
                _record_outstanding_staged_paths(receipt, outstanding, target_bin=target_bin, upload_tmp=upload_tmp)
                return None
            created_paths.append(target_bin)
            if not _stage_ecapture_binary(
                upload_tmp, target_bin, host_sha, serial, remove_src=True, receipt=receipt,
            ):
                created_paths.clear()
                return None
            if receipt is not None:
                receipt["verified_sha256"] = host_sha
                receipt["remote_bin"] = target_bin
            logger.info("[capture] eCapture：已推送封装并校验 SHA-256 → %s", target_bin)
            return target_bin
        warnings_by_status = {
            "invalid_ecapture_sha256": (
                f"eCapture：{_ECAPTURE_SHA256_ENV} 非合法 64 位十六进制 SHA-256，拒绝以 root 执行"
            ),
            "invalid_host_binary": (
                f"eCapture：{_ECAPTURE_ENV}（{detail}）不是有效的 ARM64 ELF 二进制，拒绝回退执行未校验远端文件"
            ),
            "host_binary_sha256_mismatch": (
                f"eCapture：主机 {_ECAPTURE_ENV} 的 SHA-256 与 {_ECAPTURE_SHA256_ENV} 不一致，拒绝以 root 执行"
            ),
            "unverified_binary": (
                f"eCapture：检测到未校验的 {_ECAPTURE_REMOTE}，拒绝以 root 执行；"
                f"请设置 {_ECAPTURE_ENV}（自动推送并校验 SHA-256）或 {_ECAPTURE_SHA256_ENV}（64 位十六进制）"
            ),
        }
        warn_msg = warnings_by_status.get(id_status, "")
        if warn_msg:
            logger.warning("[capture] %s", warn_msg)
        _set_ecapture_receipt(receipt, id_status, warn_msg)
        return None
    except Exception:
        logger.exception("[capture] eCapture：定位/封装设备侧二进制异常（降级）")
        outstanding: list[str] = []
        if created_paths:
            try:
                outstanding = _remove_remote_files_best_effort(created_paths, serial)
            except Exception:  # noqa: BLE001 - best-effort staged cleanup
                logger.debug("[capture] eCapture：清理每轮暂存二进制失败（按未验证处理）", exc_info=True)
                outstanding = list(created_paths)
        warn = (
            f"eCapture：封装每轮二进制异常且清理未验证，请核查远端路径：{', '.join(outstanding)}"
            if outstanding
            else ""
        )
        _set_ecapture_receipt(receipt, "binary_probe_error", warn)
        _record_outstanding_staged_paths(receipt, outstanding, target_bin=target_bin, upload_tmp=upload_path)
        return None


def _ecapture_owner_guard(q_pcap: str) -> str:
    """POSIX 守卫：仅当 ``/proc/$pid/cmdline`` 包含本轮唯一 ``remote_pcapng`` 时返回真。"""
    return (
        "[ -r /proc/$pid/cmdline ] "
        f"&& tr '\\0' ' ' < /proc/$pid/cmdline 2>/dev/null | grep -F -- {q_pcap} >/dev/null 2>&1"
    )


def _ecapture_signal_cmd(q_pid: str, q_pcap: str, *, escalate: bool = False) -> str:
    """构造带 cmdline 归属校验的 eCapture 信号命令（绝不执行全局 pkill；末尾 `; true` 避免干净退出重试 su）。"""
    guard = _ecapture_owner_guard(q_pcap)
    if escalate:
        body = (
            '_owned && kill -0 "$pid" 2>/dev/null && kill -TERM "$pid" 2>/dev/null; '
            'sleep 0.3; '
            '_owned && kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null; '
            'sleep 0.2'
        )
    else:
        body = '_owned && kill -INT "$pid" 2>/dev/null'
    return (
        '[ "$(id -u)" = 0 ] || exit 1; '
        f'_owned() {{ {guard}; }}; '
        f'pid=$(cat {q_pid} 2>/dev/null); '
        'case "$pid" in ""|*[!0-9]*) pid="" ;; esac; '
        f'if [ -n "$pid" ]; then {body}; fi; true'
    )


def _probe_ecapture_pid_owner(q_pid: str, q_pcap: str, serial: str | None) -> str:
    """探测 pidfile 对应进程是否仍属本轮 eCapture → owned / exited / missing / mismatched / unknown。"""
    guard = _ecapture_owner_guard(q_pcap)
    cmd = (
        '[ "$(id -u)" = 0 ] || exit 1; '
        f'pid=$(cat {q_pid} 2>/dev/null); '
        'case "$pid" in ""|*[!0-9]*) echo FXAPK_ECAP=missing; exit 0 ;; esac; '
        'if [ ! -e "/proc/$pid" ]; then echo FXAPK_ECAP=exited; '
        f'elif {guard}; then echo FXAPK_ECAP=owned; '
        'else echo FXAPK_ECAP=mismatched; fi; true'
    )
    out = _adb_root_capture(cmd, serial)
    if not out:
        return "unknown"
    for line in out.splitlines():
        token = line.strip()
        if token.startswith("FXAPK_ECAP="):
            state = token.split("=", 1)[1].strip()
            if state in ("owned", "exited", "missing", "mismatched"):
                return state
    return "unknown"


def _cleanup_ecapture_remote(
    remote_pid: str,
    remote_pcapng: str,
    serial: str | None,
    *,
    remove_pcap: bool = True,
    remote_bin: str = "",
) -> bool:
    """结束本轮拥有的设备侧 eCapture 进程（逐次校验 cmdline），仅在复核已退出后以 root 校验删除全部产物。"""
    try:
        q_pid = provision._shq(remote_pid)
        q_pcap = provision._shq(remote_pcapng)
        guard = _ecapture_owner_guard(q_pcap)
        cleanup_cmd = (
            '[ "$(id -u)" = 0 ] || exit 1; '
            f'_owned() {{ {guard}; }}; '
            f'pid=$(cat {q_pid} 2>/dev/null); '
            'case "$pid" in ""|*[!0-9]*) pid="" ;; esac; '
            'if [ -n "$pid" ]; then '
            '_owned && kill -INT "$pid" 2>/dev/null; sleep 0.2; '
            '_owned && kill -0 "$pid" 2>/dev/null && kill -TERM "$pid" 2>/dev/null; sleep 0.2; '
            '_owned && kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null; sleep 0.2; '
            'fi; true'
        )
        sig_ok = provision._adb_root_shell(cleanup_cmd, serial)
        post_state = _probe_ecapture_pid_owner(q_pid, q_pcap, serial)
        if sig_ok and post_state == "exited":
            rm_targets = [
                remote_pid,
                *([remote_pcapng] if remove_pcap else []),
                *([remote_bin] if remote_bin else []),
            ]
            if _remove_remote_files(rm_targets, serial):
                return True
            logger.warning(
                "[capture] eCapture：进程已退出但 root 删除远端文件未确认成功，保留路径供排查：%s",
                ", ".join(rm_targets),
            )
            return False
        logger.warning(
            "[capture] eCapture：远端清理未验证（sig_ok=%s，post_state=%s），保留 %s 供排查恢复",
            sig_ok, post_state, remote_pid,
        )
        return False
    except Exception:  # noqa: BLE001 - best-effort cleanup
        logger.debug("[capture] eCapture：远端清理异常（按未验证处理）", exc_info=True)
        return False


def _record_ecapture_stop_warnings(
    handle: _EcaptureHandle, playbook: list[str], warnings: list[str]
) -> None:
    for msg in handle.cleanup_warnings:
        playbook.append(msg)
        warnings.append(msg)


def _attach_ecapture_signals(
    capture_signals: dict[str, Any],
    ecapture_handle: _EcaptureHandle | None,
    ecapture_receipt: Mapping[str, Any],
    *,
    parse_status: str = "absent",
) -> None:
    if ecapture_handle is not None:
        if ecapture_handle.libssl:
            capture_signals["ecapture_libssl"] = ecapture_handle.libssl
        capture_signals["ecapture_cleanup"] = (
            "verified" if ecapture_handle.cleanup_verified else (ecapture_handle.cleanup_status or "unverified")
        )
        if not ecapture_handle.cleanup_verified:
            if ecapture_handle.cleanup_recovery:
                capture_signals["ecapture_cleanup_recovery"] = dict(ecapture_handle.cleanup_recovery)
            else:
                recovery: dict[str, Any] = {
                    "pid_path": ecapture_handle.pid_path,
                    "remote_pcapng": ecapture_handle.remote_pcapng,
                }
                if ecapture_handle.bin_path:
                    recovery["remote_bin"] = ecapture_handle.bin_path
                capture_signals["ecapture_cleanup_recovery"] = recovery
        if ecapture_handle.keylog_status and ecapture_handle.keylog_status != "ok":
            capture_signals["ecapture_keylog_status"] = ecapture_handle.keylog_status
    elif ecapture_receipt.get("reason"):
        capture_signals["ecapture_skip_reason"] = str(ecapture_receipt["reason"])
        cands = ecapture_receipt.get("candidate_uids")
        if isinstance(cands, list) and cands:
            capture_signals["ecapture_candidate_uids"] = list(cands)
        if ecapture_receipt.get("cleanup_verified") is False:
            capture_signals["ecapture_cleanup"] = "unverified"
            recovery_r: dict[str, Any] = {
                "pid_path": str(ecapture_receipt.get("pid_path") or ""),
                "remote_pcapng": str(ecapture_receipt.get("remote_pcapng") or ""),
            }
            if ecapture_receipt.get("remote_bin"):
                recovery_r["remote_bin"] = str(ecapture_receipt["remote_bin"])
            if ecapture_receipt.get("remote_upload"):
                recovery_r["remote_upload"] = str(ecapture_receipt["remote_upload"])
            out_paths = ecapture_receipt.get("outstanding_paths")
            if isinstance(out_paths, list) and out_paths:
                recovery_r["outstanding_paths"] = [str(p) for p in out_paths if p]
            capture_signals["ecapture_cleanup_recovery"] = recovery_r
    if ecapture_handle is not None or parse_status != "absent":
        capture_signals["ecapture_parse_status"] = parse_status


_CRED_OVERLAP_TOL_SEC = 1.0


def _summary_time_window(summary: Any) -> tuple[float, float] | None:
    """提取 PcapSummary 内所有有效流的 [min_ts, max_ts] 覆盖区间；无有效时间戳返回 None。"""
    if summary is None:
        return None
    low: float | None = None
    high: float | None = None
    for flow in getattr(summary, "flows", []) or ():
        for ts in (getattr(flow, "first_ts", 0.0), getattr(flow, "last_ts", 0.0)):
            if isinstance(ts, (int, float)) and not isinstance(ts, bool) and math.isfinite(ts) and ts > 0:
                val = float(ts)
                low = val if low is None or val < low else low
                high = val if high is None or val > high else high
    return (low, high) if low is not None and high is not None else None


def _shared_window(
    a: tuple[float, float] | None, b: tuple[float, float] | None,
) -> tuple[float, float] | None:
    """返回两个已知捕获时间窗的交集 ``(lo, hi)``；任一未知、倒置或不相交时返回 None。"""
    if a is None or b is None or a[0] > a[1] or b[0] > b[1]:
        return None
    lo = max(a[0], b[0])
    hi = min(a[1], b[1])
    return (lo, hi) if lo <= hi else None


def _extract_cred_correlation(raw_cred: Any) -> tuple[float, str, str, int, str, int] | None:
    """提取凭据行的包级关联六元组 ``(epoch, transport, src_ip, src_port, dst_ip, dst_port)``；任一缺失返回 None。"""
    if not isinstance(raw_cred, Mapping):
        return None
    meta = raw_cred.get("_capture_meta")
    if not isinstance(meta, Mapping):
        return None
    epoch = meta.get("epoch")
    transport = meta.get("transport")
    src_ip = meta.get("src_ip")
    dst_ip = meta.get("dst_ip")
    src_port = meta.get("src_port")
    dst_port = meta.get("dst_port")
    if not (
        isinstance(epoch, (int, float))
        and not isinstance(epoch, bool)
        and math.isfinite(epoch)
        and epoch > 0
        and transport in ("tcp", "udp")
        and isinstance(src_ip, str)
        and src_ip
        and isinstance(dst_ip, str)
        and dst_ip
        and type(src_port) is int
        and 0 < src_port <= 65535
        and type(dst_port) is int
        and 0 < dst_port <= 65535
    ):
        return None
    return (float(epoch), str(transport), src_ip, src_port, dst_ip, dst_port)


def _collect_decrypted_credentials(
    cand_pcap: Path,
    keylog: Path,
    credential_events: list[dict[str, Any]],
    committed_obs: dict[str, list[tuple[float, tuple[float, float] | None]]],
    tshark_mod: Any,
    *,
    file_window: tuple[float, float] | None = None,
) -> int:
    """抽取解密凭据，仅在两文件均具已知捕获窗口且双方观测均落入共享交集窗口、时间与连接匹配时跨文件去重（保留单文件内重复请求）。"""
    added = 0
    consumed: dict[str, set[int]] = {}
    file_new_obs: list[tuple[str, float]] = []
    for raw_cred in tshark_mod.extract_decrypted_credentials(str(cand_pcap), str(keylog)):
        ev = cryptohook.normalize_credential_event(raw_cred)
        if not ev:
            continue
        raw_hdrs = raw_cred.get("headers") if isinstance(raw_cred, Mapping) else None
        norm_hdrs = (
            sorted((str(k).lower(), str(v)) for k, v in raw_hdrs.items())
            if isinstance(raw_hdrs, Mapping)
            else []
        )
        key_payload = json.dumps(
            {
                "s": str(ev.get("source") or ""),
                "m": str(raw_cred.get("method") or "").upper() if isinstance(raw_cred, Mapping) else "",
                "u": str(raw_cred.get("url") or "") if isinstance(raw_cred, Mapping) else "",
                "h": norm_hdrs,
                "b": str(raw_cred.get("body") or "") if isinstance(raw_cred, Mapping) else "",
            },
            sort_keys=True,
            ensure_ascii=True,
        ).encode("utf-8", "replace")
        row_key = hashlib.sha256(key_payload).hexdigest()
        corr = _extract_cred_correlation(raw_cred)
        if corr is not None:
            epoch, transport, src_ip, src_port, dst_ip, dst_port = corr
            corr_key = f"{row_key}|{transport}|{src_ip}|{src_port}|{dst_ip}|{dst_port}"
            prev_list = committed_obs.get(corr_key, ())
            used = consumed.setdefault(corr_key, set())
            best_idx: int | None = None
            best_diff = _CRED_OVERLAP_TOL_SEC + 1.0
            for idx, (prev_epoch, prev_win) in enumerate(prev_list):
                if idx in used:
                    continue
                shared = _shared_window(prev_win, file_window)
                if shared is None:
                    continue
                if not (shared[0] <= prev_epoch <= shared[1] and shared[0] <= epoch <= shared[1]):
                    continue
                diff = abs(epoch - prev_epoch)
                if diff <= _CRED_OVERLAP_TOL_SEC and diff < best_diff:
                    best_diff = diff
                    best_idx = idx
            if best_idx is not None:
                used.add(best_idx)
                continue
            file_new_obs.append((corr_key, epoch))
        credential_events.append(ev)
        added += 1
    for corr_key, epoch in file_new_obs:
        committed_obs.setdefault(corr_key, []).append((epoch, file_window))
    return added


_ECAPTURE_ALWAYS_WARN_REASONS = frozenset({
    "unverified_binary",
    "invalid_host_binary",
    "invalid_ecapture_sha256",
    "host_binary_sha256_mismatch",
    "remote_sha256_mismatch",
    "target_uid_unresolved",
    "target_uid_ambiguous",
})


def _maybe_start_ecapture(
    package: str,
    out_path: Path,
    serial: str | None,
    *,
    pass_tag: str,
    observed_pid: int | None,
    tls_backend: str,
    playbook: list[str],
    warnings: list[str],
    receipt: dict[str, Any] | None = None,
) -> _EcaptureHandle | None:
    """按需启动 eCapture 并记入 playbook/warnings（拆出 _capture 降复杂度）。"""
    local_receipt: dict[str, Any] = receipt if receipt is not None else {}
    if not isinstance(serial, str) or not serial.strip():
        warn = "eCapture：无法唯一解析目标设备 serial，拒绝启动以避免误操作其它设备"
        logger.warning("[capture] %s", warn)
        _set_ecapture_receipt(local_receipt, "serial_unresolved", warn)
        if tls_backend == "ecapture":
            playbook.append(warn)
            warnings.append(warn)
        return None
    handle = _start_ecapture(
        package, out_path, serial, pass_tag=pass_tag, observed_pid=observed_pid, receipt=local_receipt,
    )
    if handle is not None:
        lib_note = f"，libssl={handle.libssl}" if handle.libssl else ""
        playbook.append(
            f"eCapture 内核零注入 TLS/QUIC 捕获已启动（uid={handle.uid}{lib_note}）"
        )
        logger.info("[capture] eCapture 内核级零注入 TLS/QUIC 捕获已启动")
        return handle
    reason = str(local_receipt.get("reason") or "")
    detail_warn = str(local_receipt.get("warning") or "")
    if detail_warn and (
        tls_backend == "ecapture"
        or reason in _ECAPTURE_ALWAYS_WARN_REASONS
        or local_receipt.get("cleanup_verified") is False
    ):
        playbook.append(detail_warn)
        warnings.append(detail_warn)
    elif tls_backend == "ecapture":
        warn = (
            f"eCapture 后端不可用（需 ARM64 Root 设备并设 {_ECAPTURE_ENV}，"
            f"或部署 {_ECAPTURE_REMOTE} 并设 {_ECAPTURE_SHA256_ENV}），"
            "本轮无内核 TLS 解密密钥，降级依赖 floor pcap"
        )
        logger.warning("[capture] %s", warn)
        playbook.append(warn)
        warnings.append(warn)
    return None


def _flow_ts_interval(flow: Any) -> tuple[float, float] | None:
    """提取单条 Flow 的有效 ``[first_ts, last_ts]`` 有限正时间区间；缺失返回 None。"""
    vals: list[float] = []
    for raw in (getattr(flow, "first_ts", 0.0), getattr(flow, "last_ts", 0.0)):
        if isinstance(raw, (int, float)) and not isinstance(raw, bool) and math.isfinite(raw) and raw > 0:
            vals.append(float(raw))
    return (min(vals), max(vals)) if vals else None


def _merge_pcap_summaries(floor_summary: Any, ec_summary: Any) -> Any:
    """合并 floor 与 eCapture 摘要：保留 eCapture 独占流，仅当同五元组 ``[first_ts, last_ts]`` 重叠时去重合并。

    在返回的 ``PcapSummary`` 上挂接 ``_fxapk_source_summaries``，使双向归因校验严格在**单文件内**独立执行，
    绝不把 floor 的出站与 eCapture 的入站跨文件拼接，也不把不重叠的端口复用拓宽为单一区间。
    """
    if ec_summary is None:
        return floor_summary
    if floor_summary is None:
        return ec_summary
    merged_flows: list[Any] = []
    floor_by_key: dict[tuple[str, str, int, str, int], list[Any]] = {}
    for flow in getattr(floor_summary, "flows", []) or ():
        copied = copy.deepcopy(flow)
        merged_flows.append(copied)
        key = (flow.proto, flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port)
        floor_by_key.setdefault(key, []).append(copied)
    set_fields = (
        "sni", "ja3", "ja4", "ja4s", "ja4x", "flags",
        "quic_versions", "quic_dcids", "quic_scids", "alpn",
    )
    for ef in getattr(ec_summary, "flows", []) or ():
        key = (ef.proto, ef.src_ip, ef.src_port, ef.dst_ip, ef.dst_port)
        ef_win = _flow_ts_interval(ef)
        hit = None
        if ef_win is not None:
            for cand in floor_by_key.get(key, ()):
                c_win = _flow_ts_interval(cand)
                if c_win is not None and c_win[0] <= ef_win[1] and ef_win[0] <= c_win[1]:
                    hit = cand
                    break
        if hit is None:
            merged_flows.append(copy.deepcopy(ef))
            continue
        hit.packets = max(int(hit.packets), int(ef.packets))
        hit.bytes_ = max(int(hit.bytes_), int(ef.bytes_))
        hit.payload_bytes = max(int(hit.payload_bytes), int(ef.payload_bytes))
        if ef.first_ts and (not hit.first_ts or ef.first_ts < hit.first_ts):
            hit.first_ts = ef.first_ts
        if ef.last_ts > hit.last_ts:
            hit.last_ts = ef.last_ts
        for fname in set_fields:
            getattr(hit, fname).update(getattr(ef, fname))
    dns_queries: set[str] = {
        *(str(q) for q in (getattr(floor_summary, "dns_queries", None) or ())),
        *(str(q) for q in (getattr(ec_summary, "dns_queries", None) or ())),
    }
    dns_records: list[Any] = []
    seen_dns: set[tuple[str, int, int, int]] = set()
    for rec in (*(getattr(floor_summary, "dns_records", []) or ()), *(getattr(ec_summary, "dns_records", []) or ())):
        dkey = (str(rec.qname), int(rec.qtype), int(rec.rcode), int(getattr(rec, "txid", 0)))
        if dkey not in seen_dns:
            seen_dns.add(dkey)
            dns_records.append(copy.deepcopy(rec))
    f_status = str(getattr(floor_summary, "parse_status", "ok") or "ok")
    merged = pcap_ingest.PcapSummary(
        flows=merged_flows,
        dns_queries=dns_queries,
        dns_records=dns_records,
        # 保留 floor 自身的解析状态，绝不用 eCapture 解析失败覆写成功的 floor_parse_status。
        parse_status=f_status,
        error=getattr(floor_summary, "error", None),
    )
    sources: list[Any] = []
    for src in (floor_summary, ec_summary):
        nested = getattr(src, "_fxapk_source_summaries", None)
        if isinstance(nested, tuple) and nested:
            sources.extend(nested)
        else:
            sources.append(src)
    setattr(merged, "_fxapk_source_summaries", tuple(sources))
    return merged


def _as_nonneg_int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _canon_local_ip(raw: object) -> str:
    """规范化本地 IP（剥除 %zone、将 IPv4-mapped IPv6 还原为 IPv4）；无效返回空串。"""
    return _canon_local_ip_text(raw) if isinstance(raw, str) else ""


@functools.lru_cache(maxsize=4096)
def _canon_local_ip_text(raw: str) -> str:
    text = raw.split("%", 1)[0].strip()
    if not text:
        return ""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _is_conn_target_confirmed(
    proto: str,
    lip: str,
    rip: str,
    rport: int,
    lport: int,
    ft: float,
    lt: float,
    snapshot_table: Any,
) -> bool:
    """校验单条 ``(proto, lip, lport, rip, rport, [ft, lt])`` 具备非冲突且本地 IP 精确匹配的端口级目标 UID 确证。"""
    flow_lip = _canon_local_ip(lip)
    if not flow_lip or flow_lip in ("0.0.0.0", "::"):
        return False
    fam = socket_attr._proto_family(proto)
    entries = snapshot_table.by_conn.get((fam, lport, rip, rport))
    if not entries or not snapshot_table.by_remote.get((rip, rport)):
        return False
    targets = snapshot_table.all_target_uids()
    if not targets:
        return False
    conn = socket_attr.PcapConn(lport, ft, lt)
    matched_uid: int | None = None
    lip_ok = False
    for entry in entries:
        if socket_attr.is_orphan_record(entry):
            continue
        if socket_attr._ts_known_conflict(entry, conn, socket_attr._TIME_TOLERANCE):
            continue
        if matched_uid is None:
            matched_uid = entry.uid
        elif entry.uid != matched_uid:
            return False
        if entry.uid in targets and _canon_local_ip(getattr(entry, "local_ip", "")) == flow_lip:
            lip_ok = True
    return matched_uid is not None and matched_uid in targets and lip_ok


def _attr_record_rank(rec: Mapping[str, Any]) -> tuple[int, int, float]:
    is_target = rec.get("is_target_app")
    target_rank = 2 if is_target is True else (1 if is_target is False else 0)
    level = str(rec.get("attribution") or "")
    level_rank = {"confirmed": 3, "probable": 2}.get(level, 0 if level in ("ambiguous", "unattributed") else 1)
    raw_score = rec.get("score")
    score = float(raw_score) if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool) else 0.0
    return (target_rank, level_rank, score)


def _merge_per_source_attributions(
    source_attrs: Sequence[Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """按 carrier 合并逐文件独立归因：任一文件独立判 ``is_target_app=True`` 即胜出（confirmed 优先于 probable）。"""
    merged: dict[str, dict[str, Any]] = {}
    candidate_flag: set[str] = set()
    for attr in source_attrs:
        for carrier, rec in attr.items():
            if not isinstance(rec, Mapping):
                continue
            if rec.get("target_uid_among_candidates") is True:
                candidate_flag.add(carrier)
            prev = merged.get(carrier)
            if prev is None or _attr_record_rank(rec) > _attr_record_rank(prev):
                merged[carrier] = dict(rec)
    for carrier in candidate_flag:
        if carrier in merged and merged[carrier].get("is_target_app") is not True:
            merged[carrier]["target_uid_among_candidates"] = True
    return merged


def _attribute_pcap_sources(
    labeled_sources: Sequence[tuple[str, Any]],
    snapshot_table: Any,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """对每份 PCAP 摘要分别调用 ``remote_endpoints`` 与 ``attribute_remote_endpoints``，绝不跨文件拉宽时间窗。"""
    per_source: dict[str, dict[str, Any]] = {}
    for label, src_summary in labeled_sources:
        if src_summary is None:
            continue
        remotes = pcap_ingest.remote_endpoints(src_summary)
        per_source[label] = socket_attr.attribute_remote_endpoints(remotes, snapshot_table)
    return _merge_per_source_attributions(list(per_source.values())), per_source


def _flow_payload_epochs(flow: Any) -> list[tuple[int, float, float]]:
    """提取单条 ``Flow`` 的纯载荷 ``(conn_gen, first_ts, last_ts)`` 列表；仅对无载荷时间戳的合成测试 Flow 回退。"""
    raw_epochs = getattr(flow, "payload_epochs", None)
    if isinstance(raw_epochs, list) and raw_epochs:
        return [(int(g), float(eft), float(elt)) for g, eft, elt in raw_epochs]
    p_ft = float(getattr(flow, "payload_first_ts", 0.0) or 0.0)
    p_lt = float(getattr(flow, "payload_last_ts", 0.0) or 0.0)
    if p_ft > 0.0 or p_lt > 0.0:
        return [(0, p_ft, p_lt)]
    if bool(getattr(flow, "epochs_overflow", False)):
        return []
    return [(0, float(getattr(flow, "first_ts", 0.0) or 0.0), float(getattr(flow, "last_ts", 0.0) or 0.0))]


def _count_same_conn_target_bidirectional(
    summary: Any,
    pcap_app_attr: Mapping[str, Any],
    *,
    snapshot_table: Any = None,
    source_summaries: tuple[Any, ...] | None = None,
    labeled_sources: Sequence[tuple[str, Any]] | None = None,
    source_attrs: Mapping[str, Mapping[str, Any]] | None = None,
) -> int | None:
    """统计存在**单文件内同一五元组、同一连接代次（conn_gen）**纯载荷双向交互且具备目标归因的业务端点数。"""
    if labeled_sources is not None:
        pairs = tuple((label, s) for label, s in labeled_sources if s is not None)
    elif source_summaries is not None:
        pairs = tuple(("", s) for s in source_summaries if s is not None)
    else:
        nested = getattr(summary, "_fxapk_source_summaries", None)
        raw_list = nested if isinstance(nested, tuple) and nested else (summary,)
        pairs = tuple(("", s) for s in raw_list if s is not None)
    saw_valid_flows = False
    verified_eps: set[str] = set()
    for label, src_summary in pairs:
        flows = getattr(src_summary, "flows", None)
        if not isinstance(flows, list):
            return None
        if flows and not all(hasattr(f, "src_ip") and hasattr(f, "dst_ip") and hasattr(f, "payload_bytes") for f in flows):
            return None
        if flows:
            saw_valid_flows = True
        src_attr = source_attrs[label] if (source_attrs is not None and label in source_attrs) else pcap_app_attr
        # conn_key = (proto, local_ip, local_port, remote_ip, remote_port) -> ({gen: out_wins}, {gen: in_wins})
        conns: dict[
            tuple[str, str, int, str, int],
            tuple[dict[int, list[tuple[float, float]]], dict[int, list[tuple[float, float]]]],
        ] = {}
        for f in flows:
            dst_pub = pcap_ingest._ip_public(f.dst_ip)
            src_pub = pcap_ingest._ip_public(f.src_ip)
            if dst_pub and not src_pub:
                remote_is_dst = True
            elif src_pub and not dst_pub:
                remote_is_dst = False
            elif dst_pub and src_pub:
                flags = getattr(f, "flags", ()) or ()
                if "syn" in flags and "synack" not in flags:
                    remote_is_dst = True
                elif "synack" in flags:
                    remote_is_dst = False
                else:
                    remote_is_dst = int(f.dst_port) <= int(f.src_port)
            else:
                continue
            pbytes = max(0, int(getattr(f, "payload_bytes", 0) or 0))
            if pbytes <= 0:
                continue
            if remote_is_dst:
                local_ip, local_port, remote_ip, remote_port = str(f.src_ip), int(f.src_port), str(f.dst_ip), int(f.dst_port)
            else:
                local_ip, local_port, remote_ip, remote_port = str(f.dst_ip), int(f.dst_port), str(f.src_ip), int(f.src_port)
            if pcap_ingest.is_known_intercept_ip(remote_ip) or pcap_ingest.is_infrastructure_endpoint(remote_ip, remote_port):
                continue
            epochs = _flow_payload_epochs(f)
            if not epochs:
                continue
            proto = str(f.proto)
            canon_lip = _canon_local_ip(local_ip) or local_ip
            ckey = (proto, canon_lip, local_port, remote_ip, remote_port)
            bucket = conns.get(ckey)
            if bucket is None:
                bucket = ({}, {})
                conns[ckey] = bucket
            side = bucket[0 if remote_is_dst else 1]
            for gen, p_ft, p_lt in epochs:
                side.setdefault(gen, []).append((p_ft, p_lt))
        for (proto, lip, lport, rip, rport), (out_by_gen, in_by_gen) in conns.items():
            shared_gens = sorted(set(out_by_gen) & set(in_by_gen))
            if not shared_gens:
                continue
            ep_key = f"{proto}/{rip}:{rport}"
            if ep_key in verified_eps:
                continue
            ep_attr = src_attr.get(ep_key)
            if not (isinstance(ep_attr, dict) and ep_attr.get("is_target_app") is True):
                continue
            if snapshot_table is None:
                verified_eps.add(ep_key)
                continue
            # 要求同一 conn_gen 内的出站与入站纯载荷时间窗各自具备非冲突的本地 IP+端口级 confirmed 目标匹配，
            # 绝不放行控制包拉宽的时间窗、跨连接代次复用、probable 回退或多宿主不同本地 IP。
            if any(
                any(_is_conn_target_confirmed(proto, lip, rip, rport, lport, ft, lt, snapshot_table) for ft, lt in out_by_gen[gen])
                and any(_is_conn_target_confirmed(proto, lip, rip, rport, lport, ft, lt, snapshot_table) for ft, lt in in_by_gen[gen])
                for gen in shared_gens
            ):
                verified_eps.add(ep_key)
    return len(verified_eps) if saw_valid_flows else None


def _mitm_transport_peers(rt: Mapping[str, Any]) -> set[str]:
    """提取 MITM IP 端点的带传输层对端集合 ``{'tcp/ip:port', 'udp/ip:port'}``（无新字段时按 ``tcp`` 归一旧 ``mitm_peers``）。"""
    raw = rt.get("mitm_transport_peers")
    items = raw if isinstance(raw, (list, set, tuple)) else rt.get("mitm_peers")
    if not isinstance(items, (list, set, tuple)):
        return set()
    out: set[str] = set()
    for item in items:
        s = str(item).strip()
        if not s:
            continue
        if s.lower().startswith(("tcp/", "udp/")):
            proto, rest = s.split("/", 1)
            out.add(f"{proto.lower()}/{rest}")
        else:
            out.add(f"tcp/{s}")
    return out


def _mitm_transports(rt: Mapping[str, Any]) -> set[str]:
    """提取 MITM 端点的传输层集合（无 ``mitm_transports`` 时从带前缀对端提取，默认 ``{'tcp'}``）。"""
    raw = rt.get("mitm_transports")
    if isinstance(raw, (list, set, tuple)):
        vals = {str(v).strip().lower() for v in raw if str(v).strip().lower() in ("tcp", "udp")}
        return vals if vals else {"tcp"}
    peers = _mitm_transport_peers(rt)
    if peers:
        return {p.split("/", 1)[0] for p in peers}
    return {"tcp"}


def _is_confirmed_mitm_bridge_attr(rec: object, *, snapshot_table: Any) -> bool:
    """MITM 桥接仅接受 ``confirmed`` 目标归因（拒绝 ``probable``）；仅当无 ``snapshot_table`` 且旧合成 dict 缺省 ``attribution`` 键时放行。"""
    if not isinstance(rec, Mapping) or rec.get("is_target_app") is not True:
        return False
    if snapshot_table is not None or "attribution" in rec:
        return rec.get("attribution") == "confirmed"
    return True


def _index_flows_by_remote(
    src_summary: Any,
) -> dict[tuple[str, str, int], list[tuple[str, int, Any]]]:
    """按 ``(proto_family, ip, port)`` 单次索引单文件抓包中的有效流，避免逐远端 O(R*F) 扫描。"""
    flows = getattr(src_summary, "flows", None)
    if not isinstance(flows, list):
        return {}
    indexed: dict[tuple[str, str, int], list[tuple[str, int, Any]]] = {}
    for f in flows:
        if not (hasattr(f, "src_ip") and hasattr(f, "dst_ip") and hasattr(f, "proto")):
            continue
        pbytes = max(0, int(getattr(f, "payload_bytes", 0) or 0))
        if pbytes <= 0 and not (getattr(f, "sni", None) or ()):
            continue
        fam = socket_attr._proto_family(str(f.proto))
        sip, sport = str(f.src_ip), int(f.src_port)
        dip, dport = str(f.dst_ip), int(f.dst_port)
        indexed.setdefault((fam, dip, dport), []).append((sip, sport, f))
        if (sip, sport) != (dip, dport):
            indexed.setdefault((fam, sip, sport), []).append((dip, dport, f))
    return indexed


def _source_confirmed_mitm_flows(
    src_summary: Any,
    fam: str,
    rip: str,
    rport: int,
    snapshot_table: Any,
    *,
    candidate_flows: Sequence[tuple[str, int, Any]] | None = None,
    wanted_snis: AbstractSet[str] | None = None,
) -> tuple[bool, set[str]]:
    """在提供 ``snapshot_table`` 时，核验单文件内至少一条流具备匹配本地 IP+端口且非冲突纯载荷窗口的 ``confirmed`` 目标连接。"""
    if candidate_flows is None:
        candidate_flows = _index_flows_by_remote(src_summary).get((fam, rip, rport), ())
    confirmed_any = False
    confirmed_snis: set[str] = set()
    for lip, lport, f in candidate_flows:
        pbytes = max(0, int(getattr(f, "payload_bytes", 0) or 0))
        raw_snis = getattr(f, "sni", None) or ()
        if pbytes <= 0 and not raw_snis:
            continue
        norm_snis = {s for raw in raw_snis if (s := str(raw).strip().lower().rstrip("."))}
        check_snis = ((norm_snis & wanted_snis) if wanted_snis is not None else norm_snis) - confirmed_snis
        if confirmed_any and not check_snis:
            continue
        raw_epochs = getattr(f, "payload_epochs", None)
        has_epochs = isinstance(raw_epochs, list) and bool(raw_epochs)
        epochs_overflow = bool(getattr(f, "epochs_overflow", False))
        windows = (
            [(p_ft, p_lt) for _g, p_ft, p_lt in _flow_payload_epochs(f)]
            if pbytes > 0
            else [(float(getattr(f, "first_ts", 0.0) or 0.0), float(getattr(f, "last_ts", 0.0) or 0.0))]
        )
        if not windows:
            continue
        canon_lip = _canon_local_ip(lip)
        # Flow.sni 跨同一五元组的全部连接代次聚合，且 UDP 不按 SYN 切分 conn_gen：
        # 多 SNI 或代次溢出时不得凭单代次命中桥接未确证代次的域名，须 TCP 且全代次均确证。
        can_bridge_sni = bool(check_snis) and not epochs_overflow and (
            len(norm_snis) <= 1 or (fam == "tcp" and has_epochs and len(norm_snis) <= len(windows))
        )
        if can_bridge_sni:
            first_ok = False
            all_ok = True
            for ft, lt in windows:
                if _is_conn_target_confirmed(fam, canon_lip, rip, rport, lport, ft, lt, snapshot_table):
                    first_ok = True
                else:
                    all_ok = False
                    if confirmed_any or first_ok:
                        break
            if first_ok:
                confirmed_any = True
            if all_ok:
                confirmed_snis.update(check_snis)
        elif not confirmed_any:
            if any(_is_conn_target_confirmed(fam, canon_lip, rip, rport, lport, ft, lt, snapshot_table) for ft, lt in windows):
                confirmed_any = True
    return confirmed_any, confirmed_snis


def _count_per_source_mitm_attributed(
    mitm_endpoints: list[Endpoint],
    labeled_sources: Sequence[tuple[str, Any]],
    source_attrs: Mapping[str, Mapping[str, Any]],
    *,
    snapshot_table: Any = None,
) -> int:
    """按单文件独立 ``confirmed`` 归因与传输层（tcp/udp）精确计算 MITM 双向目标端点数。"""
    responded_ips: list[set[str]] = []
    responded_domains: list[tuple[str, set[str]]] = []
    cand_transport_peers: set[str] = set()
    cand_hosts: set[tuple[str, str]] = set()
    for ep in mitm_endpoints:
        rt = ep.enrichment.get("runtime") if isinstance(ep.enrichment, dict) else None
        if not (isinstance(rt, dict) and bool(rt.get("mitm_response_seen"))):
            continue
        if ep.kind == "ip":
            peers = _mitm_transport_peers(rt)
            if peers:
                responded_ips.append(peers)
                cand_transport_peers.update(peers)
        elif ep.kind == "domain":
            host = ep.value.lower().rstrip(".")
            transports = set(_mitm_transports(rt))
            if host and transports:
                responded_domains.append((host, transports))
                for proto in transports:
                    cand_hosts.add((proto, host))
    if not cand_transport_peers and not cand_hosts:
        return 0
    attr_transport_peers: set[str] = set()
    attr_hosts: set[tuple[str, str]] = set()
    for label, src_summary in labeled_sources:
        if src_summary is None:
            continue
        s_attr = source_attrs.get(label)
        if not s_attr:
            continue
        flows_by_remote: dict[tuple[str, str, int], list[tuple[str, int, Any]]] | None = None
        for remote in pcap_ingest.remote_endpoints(src_summary):
            fam = socket_attr._proto_family(str(remote.proto))
            peer_key = f"{fam}/{remote.ip}:{remote.port}"
            remote_snis = (
                {s for raw in (getattr(remote, "sni", None) or ()) if (s := str(raw).strip().lower().rstrip("."))}
                if cand_hosts
                else set()
            )
            if peer_key not in cand_transport_peers and not any((fam, host) in cand_hosts for host in remote_snis):
                continue
            if pcap_ingest.is_known_intercept_ip(remote.ip) or pcap_ingest.is_infrastructure_endpoint(remote.ip, remote.port):
                continue
            if not (bool(getattr(remote, "has_payload", False)) or bool(getattr(remote, "sni", set()))):
                continue
            key = f"{remote.proto}/{remote.ip}:{remote.port}"
            rec = s_attr.get(key)
            if rec is None and fam != str(remote.proto):
                rec = s_attr.get(peer_key)
            if not _is_confirmed_mitm_bridge_attr(rec, snapshot_table=snapshot_table):
                continue
            if snapshot_table is not None:
                wanted_snis = {
                    h for h in remote_snis if (fam, h) in cand_hosts and (fam, h) not in attr_hosts
                }
                if (peer_key not in cand_transport_peers or peer_key in attr_transport_peers) and not wanted_snis:
                    continue
                if flows_by_remote is None:
                    flows_by_remote = _index_flows_by_remote(src_summary)
                ok_conn, ok_snis = _source_confirmed_mitm_flows(
                    src_summary,
                    fam,
                    remote.ip,
                    int(remote.port),
                    snapshot_table,
                    candidate_flows=flows_by_remote.get((fam, remote.ip, int(remote.port)), ()),
                    wanted_snis=wanted_snis,
                )
                if not ok_conn:
                    continue
                attr_transport_peers.add(peer_key)
                for host in ok_snis:
                    attr_hosts.add((fam, host))
            else:
                attr_transport_peers.add(peer_key)
                for host in remote_snis:
                    attr_hosts.add((fam, host))
    return sum(1 for peers in responded_ips if peers & attr_transport_peers) + sum(
        1 for host, transports in responded_domains if any((proto, host) in attr_hosts for proto in transports)
    )


def _build_capture_quality(
    floor_summary: pcap_ingest.PcapSummary | None,
    mitm_endpoints: list[Endpoint],
    pcap_app_attr: dict[str, Any],
    *,
    channel_ready: bool,
    runtime_variant: str = "original-runtime",
    snapshot_table: Any = None,
    floor_parse_status: str | None = None,
    ecapture_parse_status: str | None = None,
    source_summaries: tuple[Any, ...] | None = None,
    labeled_sources: Sequence[tuple[str, Any]] | None = None,
    source_attrs: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, object]:
    """构建严格业务证据质量：强制单文件同连接代次纯载荷双向归因，并独立保留 floor 与 eCapture 解析状态。"""
    quality = _build_capture_quality_base(
        floor_summary,
        mitm_endpoints,
        pcap_app_attr,
        channel_ready=channel_ready,
        runtime_variant=runtime_variant,
    )
    adjusted: dict[str, object] | None = None
    orig_floor_bidir = _as_nonneg_int(quality.get("bidirectional_floor_count"))
    if orig_floor_bidir > 0 and floor_summary is not None:
        try:
            strict_floor_bidir = _count_same_conn_target_bidirectional(
                floor_summary,
                pcap_app_attr,
                snapshot_table=snapshot_table,
                source_summaries=source_summaries,
                labeled_sources=labeled_sources,
                source_attrs=source_attrs,
            )
        except Exception:  # noqa: BLE001 - quality guard must not crash capture
            logger.exception("[capture] 校验同连接双向归因失败（保留基线计数）")
            strict_floor_bidir = None
        if strict_floor_bidir is not None and strict_floor_bidir < orig_floor_bidir:
            delta = orig_floor_bidir - strict_floor_bidir
            adjusted = dict(quality)
            adjusted["bidirectional_floor_count"] = strict_floor_bidir
            adjusted["bidirectional_target_count"] = max(
                0, _as_nonneg_int(quality.get("bidirectional_target_count")) - delta,
            )
            adjusted["bidirectional_business_count"] = max(
                0, _as_nonneg_int(quality.get("bidirectional_business_count")) - delta,
            )
    orig_mitm_attr = _as_nonneg_int((adjusted or quality).get("bidirectional_mitm_attributed_count"))
    if orig_mitm_attr > 0 and floor_summary is not None:
        if labeled_sources and source_attrs:
            mitm_labeled: Sequence[tuple[str, Any]] = labeled_sources
            mitm_attrs: Mapping[str, Mapping[str, Any]] = source_attrs
        else:
            raw_srcs = source_summaries
            if raw_srcs is None:
                nested = getattr(floor_summary, "_fxapk_source_summaries", None)
                raw_srcs = nested if isinstance(nested, tuple) and nested else (floor_summary,)
            mitm_labeled = tuple(("", s) for s in raw_srcs if s is not None)
            mitm_attrs = {"": pcap_app_attr} if pcap_app_attr else {}
        try:
            strict_mitm_attr = _count_per_source_mitm_attributed(
                mitm_endpoints, mitm_labeled, mitm_attrs, snapshot_table=snapshot_table,
            )
        except Exception:  # noqa: BLE001 - quality guard must not crash capture
            logger.exception("[capture] 校验按源 MITM 双向归因失败（保留基线计数）")
            strict_mitm_attr = None
        if strict_mitm_attr is not None and strict_mitm_attr < orig_mitm_attr:
            delta_m = orig_mitm_attr - strict_mitm_attr
            if adjusted is None:
                adjusted = dict(quality)
            adjusted["bidirectional_mitm_attributed_count"] = strict_mitm_attr
            adjusted["bidirectional_target_count"] = max(
                0, _as_nonneg_int(adjusted.get("bidirectional_target_count")) - delta_m,
            )
    if floor_parse_status is not None and str(quality.get("floor_parse_status") or "") != floor_parse_status:
        if adjusted is None:
            adjusted = dict(quality)
        adjusted["floor_parse_status"] = floor_parse_status
    if ecapture_parse_status is not None and ecapture_parse_status != "absent":
        if adjusted is None:
            adjusted = dict(quality)
        adjusted["ecapture_parse_status"] = ecapture_parse_status
    if adjusted is not None:
        return evaluate_capture_quality(adjusted)
    return quality


def _recompute_sni_masquerade_enrichment(endpoints: Sequence[Endpoint], summaries: Sequence[Any]) -> None:
    """按全部 PCAP 摘要的 SNI 承载端口并集确定性重算域名端点的 ``SNI_MASQUERADE_KEY``（与合并顺序无关）。"""
    sni_carriers: dict[str, set[tuple[str, int, str]]] = {}
    for summary in summaries:
        if summary is None:
            continue
        for re_ in pcap_ingest.remote_endpoints(summary):
            for raw_sni in getattr(re_, "sni", ()) or ():
                name = str(raw_sni).strip().lower().rstrip(".")
                if name:
                    sni_carriers.setdefault(name, set()).add((re_.ip, re_.port, re_.proto))
    if not sni_carriers:
        return
    standard_ports = pcap_ingest._STANDARD_TLS_PORTS
    camouflage: dict[str, list[str]] = {}
    for name, eps in sni_carriers.items():
        if any(port in standard_ports for _ip, port, _proto in eps):
            continue
        camouflage[name] = sorted(pcap_ingest.format_peer(ip, port, proto) for ip, port, proto in eps)
    for ep in endpoints:
        if ep.kind != "domain":
            continue
        norm = str(ep.value).strip().lower().rstrip(".")
        if norm not in sni_carriers:
            continue
        if not isinstance(ep.enrichment, dict):
            ep.enrichment = {}
        carriers = camouflage.get(norm)
        if carriers:
            ep.enrichment[SNI_MASQUERADE_KEY] = {"carriers": list(carriers)}
        else:
            ep.enrichment.pop(SNI_MASQUERADE_KEY, None)


def _merge_endpoint_evidence(target: Endpoint, incoming: Endpoint) -> bool:
    """将单文件投影出的附加 PCAP 证据与被动 TLS 指纹并入已有 ``Endpoint``（绝不跨文件拼接虚假 established）。"""
    changed = False
    by_sig = {
        (ev.source, ev.location, ev.snippet, getattr(ev.scope, "value", ev.scope), ev.observed_at, _ev_capture_source(ev)): ev
        for ev in target.evidences
    }
    for ev in incoming.evidences:
        sig = (ev.source, ev.location, ev.snippet, getattr(ev.scope, "value", ev.scope), ev.observed_at, _ev_capture_source(ev))
        existing_ev = by_sig.get(sig)
        if existing_ev is None:
            target.evidences.append(ev)
            by_sig[sig] = ev
            changed = True
            continue
        if isinstance(ev.provenance, dict) and ev.provenance:
            cur_prov = existing_ev.provenance if isinstance(existing_ev.provenance, dict) else {}
            for pk, pv in ev.provenance.items():
                if isinstance(pv, list):
                    old_list = cur_prov.get(pk)
                    merged_vals = sorted({
                        *(str(x) for x in (old_list if isinstance(old_list, list) else ()) if x),
                        *(str(x) for x in pv if x),
                    })[:16]
                    if merged_vals != old_list:
                        cur_prov[pk] = merged_vals
                        changed = True
                elif pk not in cur_prov:
                    cur_prov[pk] = copy.deepcopy(pv)
                    changed = True
            if cur_prov:
                existing_ev.provenance = cur_prov
    inc_tls = incoming.enrichment.get("tls") if isinstance(incoming.enrichment, dict) else None
    if inc_tls is not None:
        if not isinstance(target.enrichment, dict):
            target.enrichment = {}
        if pcap_ingest._merge_passive_tls_enrichment(target.enrichment, inc_tls):
            changed = True
    return changed


def _ingest_ecapture_pcapng(
    ecapture_pcapng: Path | None,
    endpoints: list[Endpoint],
    playbook: list[str],
    warnings: list[str],
    floor_summary: Any,
) -> tuple[Any, Any, str]:
    """解析并合并 ecapture.pcapng 接入节点与流摘要（不双计重叠流、不覆写 floor 解析状态）。

    返回 ``(combined_summary, ec_summary, ecapture_parse_status)``。
    """
    if ecapture_pcapng is None or not ecapture_pcapng.is_file():
        return floor_summary, None, "absent"
    try:
        ec_noise = _load_noise_patterns()
        ec_summary = pcap_ingest.parse_pcap(str(ecapture_pcapng))
        ec_status = str(getattr(ec_summary, "parse_status", "ok") or "ok")
        if ec_status != "ok":
            msg = (
                f"eCapture：{ecapture_pcapng.name} 解析未成功（{ec_status}）——"
                "存在内核捕获覆盖缺口，不影响 floor pcap 解析状态"
            )
            playbook.append(msg)
            warnings.append(msg)
        combined = _merge_pcap_summaries(floor_summary, ec_summary)
        # 逐文件独立投影后合并证据与被动 TLS 指纹，既补齐已有端点的入站/JA4S，又不把跨文件单向流拼成虚假 established。
        _tag_pcap_evidence_source(endpoints, "floor")
        ec_eps = pcap_ingest.to_runtime_endpoints(ec_summary)
        _tag_pcap_evidence_source(ec_eps, "ecapture")
        by_key = {(ep.kind, ep.value): ep for ep in endpoints}
        ec_added = 0
        ec_merged = 0
        for ep in ec_eps:
            if ep.kind == "domain" and _is_noise_host(ep.value, ec_noise):
                continue
            key = (ep.kind, ep.value)
            hit = by_key.get(key)
            if hit is None:
                endpoints.append(ep)
                by_key[key] = ep
                ec_added += 1
            elif _merge_endpoint_evidence(hit, ep):
                ec_merged += 1
        nested_sources = getattr(combined, "_fxapk_source_summaries", None)
        sni_sources = nested_sources if isinstance(nested_sources, tuple) and nested_sources else (floor_summary, ec_summary)
        _recompute_sni_masquerade_enrichment(endpoints, sni_sources)
        if ec_added:
            playbook.append(f"eCapture pcapng 并入接入节点 {ec_added} 个")
        if ec_merged:
            playbook.append(f"eCapture pcapng 补充已有接入节点证据 {ec_merged} 个")
        return combined, ec_summary, ec_status
    except Exception:
        logger.exception("[capture] eCapture：解析/并入 ecapture.pcapng 失败（忽略，pcapng 仍作产物）")
        msg = f"eCapture：解析 {ecapture_pcapng.name} 异常（parse_error）——存在内核捕获覆盖缺口，不影响 floor pcap 解析状态"
        playbook.append(msg)
        warnings.append(msg)
        return floor_summary, None, "parse_error"


def _probe_unique_live_pid(package: str, serial: str) -> int | None:
    """探测目标包名是否仅有唯一存活 PID（pidof 单一数字且 /proc/<pid>/cmdline 精确匹配 package）。"""
    if not package or not device.is_valid_package(package):
        return None
    raw = (_adb_capture(["shell", "pidof", package], serial) or "").strip()
    tokens = raw.split()
    if len(tokens) != 1 or not tokens[0].isdigit():
        return None
    pid = int(tokens[0])
    if pid <= 0:
        return None
    cmdline = _adb_root_capture(f"cat /proc/{pid}/cmdline", serial)
    if not cmdline:
        cmdline = _adb_capture(["shell", f"cat /proc/{pid}/cmdline"], serial)
    proc_name = (cmdline or "").split("\x00", 1)[0].strip()
    return pid if proc_name == package else None


def _select_single_ecapture_uid(
    serial: str, observed_pid: int | None, valid_uids: tuple[str, ...]
) -> str:
    """仅当目标 UID 唯一（或可由活跃目标 PID 唯一收敛）时返回该 UID；否则 fail-closed 返回空串。"""
    if len(valid_uids) == 1:
        return valid_uids[0]
    if len(valid_uids) > 1 and type(observed_pid) is int and observed_pid > 0:
        status_out = _adb_root_capture(f"cat /proc/{observed_pid}/status", serial)
        if not status_out:
            status_out = _adb_capture(["shell", f"cat /proc/{observed_pid}/status"], serial)
        if status_out:
            m = re.search(r"^Uid:\s*(\d+)", status_out, re.MULTILINE)
            if m is not None and m.group(1) in valid_uids:
                return m.group(1)
    return ""


def _start_ecapture(
    package: str,
    out_path: Path,
    serial: str | None = None,
    *,
    pass_tag: str = "",
    observed_pid: int | None = None,
    receipt: dict[str, Any] | None = None,
) -> _EcaptureHandle | None:
    """在 ARM64 Root 设备后台启动 ``/data/local/tmp/ecapture tls -m pcap``。绝不抛。"""
    if _validate_pass_tag(pass_tag) is None:
        logger.warning("[capture] eCapture：非法 pass_tag=%r，拒绝启动", pass_tag)
        _set_ecapture_receipt(receipt, "invalid_pass_tag")
        return None
    if not isinstance(serial, str) or not serial.strip():
        warn = "eCapture：未提供已钉定的设备 serial，拒绝启动"
        logger.warning("[capture] %s", warn)
        _set_ecapture_receipt(receipt, "serial_unresolved", warn)
        return None
    tag = pass_tag if pass_tag else "default"
    run_nonce = uuid.uuid4().hex[:16]
    remote_pcapng = f"/data/local/tmp/fxapk_ecap_{tag}_{run_nonce}.pcapng"
    remote_pid = f"/data/local/tmp/fxapk_ecap_{tag}_{run_nonce}.pid"
    remote_bin = f"/data/local/tmp/fxapk_ecap_bin_{tag}_{run_nonce}"
    launched = False
    owned_bin = ""
    stage_receipt: dict[str, Any] = receipt if receipt is not None else {}
    try:
        if not tools.adb_path():
            _set_ecapture_receipt(receipt, "adb_missing")
            return None
        ec_bin = _find_or_push_ecapture(serial, receipt=stage_receipt, remote_bin=remote_bin)
        if not ec_bin:
            return None
        if ec_bin == remote_bin:
            owned_bin = ec_bin
        expected_sha = capability_probe.parse_ecapture_sha256(str(stage_receipt.get("verified_sha256") or ""))
        uids = _resolve_target_uids(package, serial, pid=observed_pid)
        valid_uids = tuple(dict.fromkeys(u for u in uids if isinstance(u, str) and u.isdigit()))
        effective_pid = observed_pid
        if effective_pid is None and len(valid_uids) > 1:
            effective_pid = _probe_unique_live_pid(package, serial)
        uid = _select_single_ecapture_uid(serial, effective_pid, valid_uids)
        if not uid:
            if not valid_uids:
                warn = f"eCapture：无法解析目标应用 {package} 的 UID，拒绝启动整机无 --uid 捕获"
                _set_ecapture_receipt(receipt, "target_uid_unresolved", warn)
            else:
                warn = (
                    f"eCapture：目标应用 {package} 解析出多个候选 UID（{', '.join(valid_uids)}）"
                    "且无法通过活跃目标 PID 唯一收敛，拒绝启动以避免捕获其它分身/用户流量"
                )
                _set_ecapture_receipt(receipt, "target_uid_ambiguous", warn, candidate_uids=valid_uids)
            if owned_bin and not _remove_remote_files([owned_bin], serial) and receipt is not None:
                receipt["cleanup_verified"] = False
                receipt["remote_bin"] = owned_bin
            logger.warning("[capture] %s", warn)
            return None
        libssl = _validate_ecapture_libssl_path(_discover_ecapture_libssl(package, serial)) or ""
        q_bin = provision._shq(ec_bin)
        q_pcap = provision._shq(remote_pcapng)
        q_pid = provision._shq(remote_pid)
        cmd_parts = [q_bin, "tls", "-m", "pcap", "-i", "any", "-w", q_pcap, "--uid", uid]
        if libssl:
            cmd_parts.extend(["--libssl", provision._shq(libssl)])
        ec_cmd = " ".join(cmd_parts)
        reverify = (
            f"{{ {capability_probe.ecapture_remote_sha256_cmd(expected_sha, ec_bin)}; }} || exit 1; "
            if expected_sha and owned_bin
            else ""
        )
        launch = (
            '[ "$(id -u)" = 0 ] || exit 1; '
            f"{reverify}"
            "umask 077; "
            f"rm -f {q_pcap} {q_pid}; "
            f"nohup {ec_cmd} >/dev/null 2>&1 & "
            f"echo $! > {q_pid}; "
            f"sleep 1; kill -0 $(cat {q_pid} 2>/dev/null) 2>/dev/null"
        )
        launched = True
        if not provision._adb_root_shell(launch, serial):
            logger.info("[capture] eCapture：未能以 root 起或起后即退，清理并降级")
            cleaned = _cleanup_ecapture_remote(
                remote_pid, remote_pcapng, serial, remove_pcap=True, remote_bin=owned_bin,
            )
            warn = ""
            if not cleaned:
                left = [remote_pid, remote_pcapng, *([owned_bin] if owned_bin else [])]
                warn = f"eCapture：启动失败且远端清理未验证，已保留 {', '.join(left)} 供人工排查恢复"
            _set_ecapture_receipt(receipt, "launch_failed", warn)
            if not cleaned and receipt is not None:
                receipt["cleanup_verified"] = False
                receipt["pid_path"] = remote_pid
                receipt["remote_pcapng"] = remote_pcapng
                if owned_bin:
                    receipt["remote_bin"] = owned_bin
            return None
        logger.info(
            "[capture] eCapture：内核 TLS/QUIC 捕获已起（%s → %s，uid=%s，libssl=%s）",
            ec_bin, remote_pcapng, uid, libssl or "(system)",
        )
        return _EcaptureHandle(
            remote_pcapng=remote_pcapng,
            pid_path=remote_pid,
            serial=serial,
            uid=uid,
            libssl=libssl,
            bin_path=owned_bin,
        )
    except Exception:
        logger.exception("[capture] eCapture：启动异常（降级，不阻断）")
        cleaned = True
        if launched:
            cleaned = _cleanup_ecapture_remote(
                remote_pid, remote_pcapng, serial, remove_pcap=True, remote_bin=owned_bin,
            )
        elif owned_bin:
            cleaned = _remove_remote_files([owned_bin], serial)
        left = [*([] if not launched else [remote_pid, remote_pcapng]), *([owned_bin] if owned_bin else [])]
        warn = (
            f"eCapture：启动异常且远端清理未验证，已保留 {', '.join(left)} 供人工排查恢复"
            if not cleaned
            else ""
        )
        _set_ecapture_receipt(receipt, "start_error", warn)
        if not cleaned and receipt is not None:
            receipt["cleanup_verified"] = False
            if launched:
                receipt["pid_path"] = remote_pid
                receipt["remote_pcapng"] = remote_pcapng
            if owned_bin:
                receipt["remote_bin"] = owned_bin
        return None


def _append_tls_keylog(
    out_path: Path, keylog_bytes: bytes, *, receipt: dict[str, Any] | None = None
) -> Path | None:
    """将提取的 NSS TLS/QUIC 密钥日志原子写入/追加到 ``out/tls.keys``（拒绝符号链接，有界 4 MiB）。

    既有文件已达上限或无法在不截断既有字节的前提下追加完整新行时，保持原文件完全不动并记录明确告警。
    """
    if not keylog_bytes:
        return None
    dest = out_path / _TLS_KEYLOG_NAME
    tmp = out_path / (_TLS_KEYLOG_NAME + ".tmp")
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    o_bin = getattr(os, "O_BINARY", 0)

    def _warn_capacity(msg: str, *, status: str, existing_bytes: int, appended_bytes: int = 0) -> None:
        logger.warning("[capture] %s", msg)
        if receipt is not None:
            receipt.update(
                status=status,
                truncated=True,
                existing_bytes=existing_bytes,
                appended_bytes=appended_bytes,
                warning=msg,
            )

    try:
        existing = b""
        try:
            dst_st = os.lstat(dest)
        except FileNotFoundError:
            dst_st = None
        if dst_st is not None:
            if not stat.S_ISREG(dst_st.st_mode):
                logger.warning("[capture] eCapture：拒绝写入非规则文件或符号链接 %s", dest)
                return None
            rfd = os.open(dest, os.O_RDONLY | o_bin | no_follow)
            rfh = None
            try:
                f_st = os.fstat(rfd)
                if not stat.S_ISREG(f_st.st_mode):
                    os.close(rfd)
                    return None
                if f_st.st_size >= _TLS_KEYLOG_MAX_BYTES:
                    os.close(rfd)
                    _warn_capacity(
                        f"eCapture：既有 {dest.name} 大小（{f_st.st_size} 字节）已达上限 "
                        f"{_TLS_KEYLOG_MAX_BYTES} 字节，保留原文件未修改，本次新密钥未追加",
                        status="capacity_full",
                        existing_bytes=f_st.st_size,
                    )
                    return None
                rfh = os.fdopen(rfd, "rb")
            except OSError:
                os.close(rfd)
                raise
            with rfh:
                existing = rfh.read(_TLS_KEYLOG_MAX_BYTES + 1)
            if len(existing) >= _TLS_KEYLOG_MAX_BYTES:
                _warn_capacity(
                    f"eCapture：既有 {dest.name} 读取时已达上限 {_TLS_KEYLOG_MAX_BYTES} 字节，"
                    "保留原文件未修改，本次新密钥未追加",
                    status="capacity_full",
                    existing_bytes=len(existing),
                )
                return None
        sep = b"\n" if existing and not existing.endswith(b"\n") else b""
        suffix = b"" if keylog_bytes.endswith(b"\n") else b"\n"
        add_full = keylog_bytes + suffix
        budget_left = _TLS_KEYLOG_MAX_BYTES - len(existing) - len(sep)
        if budget_left <= 0:
            _warn_capacity(
                f"eCapture：既有 {dest.name}（{len(existing)} 字节）无剩余空间追加新密钥，"
                "保留原文件未修改",
                status="capacity_full",
                existing_bytes=len(existing),
            )
            return None
        truncated = False
        add = add_full
        if len(add_full) > budget_left:
            cut = add_full[:budget_left].rfind(b"\n")
            add = add_full[: cut + 1] if cut >= 0 else b""
            if not add:
                _warn_capacity(
                    f"eCapture：既有 {dest.name}（{len(existing)} 字节）剩余 {budget_left} 字节"
                    "不足以容纳完整新密钥行，保留原文件未修改",
                    status="capacity_full",
                    existing_bytes=len(existing),
                )
                return None
            truncated = True
        payload = existing + sep + add
        tmp.unlink(missing_ok=True)
        wfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_bin | no_follow, 0o600)
        wfh = None
        try:
            wfh = os.fdopen(wfd, "wb")
        except OSError:
            os.close(wfd)
            raise
        with wfh:
            wfh.write(payload)
        os.replace(tmp, dest)
        if truncated:
            _warn_capacity(
                f"eCapture：{dest.name} 达到 {_TLS_KEYLOG_MAX_BYTES} 字节上限，保留既有字节并仅追加 "
                f"{len(add)}/{len(add_full)} 字节完整新密钥行（其余已截断）",
                status="truncated",
                existing_bytes=len(existing),
                appended_bytes=len(add),
            )
        elif receipt is not None:
            receipt.update(
                status="ok",
                truncated=False,
                existing_bytes=len(existing),
                appended_bytes=len(add),
            )
        return dest
    except OSError:
        logger.warning("[capture] eCapture：写入 %s 失败（忽略）", dest, exc_info=True)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            logger.debug("[capture] eCapture：清理 tls.keys 临时文件失败", exc_info=True)
        return None


def _adb_root_stream_file(remote: str, dest: Path, serial: str | None) -> bool:
    """以 root 通过 ``adb exec-out`` 流式拉取 ``0600`` 敏感文件（绝不放宽远端权限为 0644）。"""
    exe = tools.adb_path()
    if not exe:
        return False
    mode = device.probe_root_su_mode(serial)
    if mode is None:
        return False
    q_remote = provision._shq(remote)
    cat_cmd = f"[ -f {q_remote} ] && ! [ -L {q_remote} ] && cat -- {q_remote}"
    remote_cmd = device.root_shell_command(cat_cmd, mode)
    args = [exe, *(["-s", serial] if serial else []), "exec-out", "sh", "-c", remote_cmd]
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    o_bin = getattr(os, "O_BINARY", 0)
    try:
        dest.unlink(missing_ok=True)
        wfd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_bin | no_follow, 0o600)
        wfh = None
        try:
            wfh = os.fdopen(wfd, "wb")
        except OSError:
            os.close(wfd)
            raise
        with wfh:
            proc = subprocess.run(
                args,
                stdout=wfh,
                stderr=subprocess.DEVNULL,
                timeout=60.0,
                check=False,
            )
        return proc.returncode == 0
    except (subprocess.TimeoutExpired, OSError, ValueError):
        logger.warning("[capture] eCapture：root exec-out 流式拉取失败：%s", remote, exc_info=True)
        return False


def _probe_remote_file_integrity(remote: str, serial: str | None) -> tuple[int | None, str | None]:
    """以 root 读取远端已停止常规文件的字节长度与可选 SHA-256；无法确认返回 ``(None, None)``。"""
    q = provision._shq(remote)
    cmd = (
        '[ "$(id -u)" = 0 ] || exit 1; '
        f'[ -f {q} ] && ! [ -L {q} ] || exit 0; '
        f'sz=$(stat -c %s {q} 2>/dev/null || wc -c < {q} 2>/dev/null); '
        'set -- $sz; case "$1" in ""|*[!0-9]*) ;; *) echo "FXAPK_SIZE=$1" ;; esac; '
        'if command -v sha256sum >/dev/null 2>&1; then '
        f'h=$(sha256sum {q} 2>/dev/null); set -- $h; '
        '[ -n "$1" ] && echo "FXAPK_SHA256=$1"; '
        'fi; true'
    )
    out = _adb_root_capture(cmd, serial)
    if not out:
        return None, None
    size: int | None = None
    digest: str | None = None
    for line in out.splitlines():
        tok = line.strip()
        if tok.startswith("FXAPK_SIZE="):
            raw_sz = tok.split("=", 1)[1].strip()
            if raw_sz.isdigit():
                size = int(raw_sz)
        elif tok.startswith("FXAPK_SHA256="):
            digest = capability_probe.parse_ecapture_sha256(tok.split("=", 1)[1].strip())
    return size, digest


def _verify_local_matches_remote(local: Path, remote_size: int | None, remote_sha: str | None) -> bool:
    """校验本地临时文件与远端文件长度及（若可用）SHA-256 精确一致；双缺失时 fail-closed。"""
    if remote_size is None and remote_sha is None:
        return False
    try:
        if remote_size is not None and local.stat().st_size != remote_size:
            return False
        if remote_sha is not None:
            hasher = hashlib.sha256()
            with local.open("rb") as fh:
                while chunk := fh.read(65536):
                    hasher.update(chunk)
            if hasher.hexdigest() != remote_sha:
                return False
        return True
    except OSError:
        logger.warning("[capture] eCapture：校验本地临时 pcapng 完整性失败：%s", local, exc_info=True)
        return False


def _pull_and_verify_ecapture(handle: _EcaptureHandle, tmp: Path) -> tuple[bool, bool]:
    """拉取 eCapture pcapng 并核验远端长度/SHA-256；返回 ``(pulled_ok, integrity_failed)``。"""
    serial = handle.serial
    probed = False
    remote_size: int | None = None
    remote_sha: str | None = None
    integrity_failed = False

    def _check_complete() -> bool:
        nonlocal probed, remote_size, remote_sha, integrity_failed
        if not probed:
            remote_size, remote_sha = _probe_remote_file_integrity(handle.remote_pcapng, serial)
            probed = True
        if _verify_local_matches_remote(tmp, remote_size, remote_sha):
            return True
        integrity_failed = True
        return False

    if _adb_pull_to(handle.remote_pcapng, tmp, serial) and _floor_pcap_valid(tmp) and _check_complete():
        return True, False
    # 含内嵌 TLS 密钥的 pcapng 严禁 chmod 0644；改为 root exec-out 流式读取，保持 0600 并复核完整性。
    if _adb_root_stream_file(handle.remote_pcapng, tmp, serial) and _floor_pcap_valid(tmp) and _check_complete():
        return True, False
    return False, integrity_failed


def _finalize_retained_pcap_cleanup(handle: _EcaptureHandle, serial: str | None, *, reason: str) -> None:
    """远端 pcapng 因拉取/校验/本地替换失败被保留时，清理其余已退出产物并精确记录未清理状态与恢复路径。"""
    non_pcap = [handle.pid_path, *([handle.bin_path] if handle.bin_path else [])]
    if handle.cleanup_verified:
        if _remove_remote_files(non_pcap, serial):
            handle.cleanup_verified = False
            handle.cleanup_status = "retained"
            handle.cleanup_recovery = {
                "remote_pcapng": handle.remote_pcapng,
                "reason": reason,
            }
            return
        rm_msg = f"eCapture：root 删除远端 pidfile/二进制未确认成功，恢复路径：{', '.join(non_pcap)}"
        logger.warning("[capture] %s", rm_msg)
        handle.cleanup_warnings.append(rm_msg)
    handle.cleanup_verified = False
    handle.cleanup_status = "unverified"
    recovery: dict[str, Any] = {
        "pid_path": handle.pid_path,
        "remote_pcapng": handle.remote_pcapng,
    }
    if handle.bin_path:
        recovery["remote_bin"] = handle.bin_path
    recovery["reason"] = reason
    handle.cleanup_recovery = recovery


def _stop_ecapture(handle: _EcaptureHandle, out_path: Path) -> tuple[Path | None, Path | None]:
    """停设备侧 eCapture（仅信号本轮进程并复核退出）、保持 0600 拉回并校验完整性、抽 DSB TLSK 写入 ``out/tls.keys``。"""
    try:
        serial = handle.serial
        q_pcap = provision._shq(handle.remote_pcapng)
        q_pid = provision._shq(handle.pid_path)
        owner_state = _probe_ecapture_pid_owner(q_pid, q_pcap, serial)
        handle.cleanup_verified = False
        handle.cleanup_status = ""
        handle.cleanup_recovery = {}
        if owner_state == "exited":
            handle.cleanup_verified = True
        elif owner_state == "missing":
            msg = (
                "eCapture：收尾清理未验证（pidfile 缺失或无效），未发送信号且不执行全局 pkill；"
                f"恢复路径：{handle.pid_path}"
            )
            logger.warning("[capture] %s", msg)
            handle.cleanup_warnings.append(msg)
        elif owner_state == "mismatched":
            msg = (
                "eCapture：收尾清理未验证（/proc/$pid/cmdline 与本轮捕获文件不匹配，疑似 PID 已复用），未发送信号；"
                f"恢复路径：{handle.pid_path}"
            )
            logger.warning("[capture] %s", msg)
            handle.cleanup_warnings.append(msg)
        else:
            int_ok = provision._adb_root_shell(_ecapture_signal_cmd(q_pid, q_pcap, escalate=False), serial)
            _wait(_ECAPTURE_FLUSH_GRACE)
            esc_ok = provision._adb_root_shell(_ecapture_signal_cmd(q_pid, q_pcap, escalate=True), serial)
            post_state = _probe_ecapture_pid_owner(q_pid, q_pcap, serial)
            if owner_state == "owned" and int_ok and esc_ok and post_state == "exited":
                handle.cleanup_verified = True
            else:
                msg = (
                    f"eCapture：收尾清理未验证（初始={owner_state}，信号后={post_state}，"
                    f"int_ok={int_ok}，esc_ok={esc_ok}），已保留 {handle.pid_path} 供人工排查恢复"
                )
                logger.warning("[capture] %s", msg)
                handle.cleanup_warnings.append(msg)
        local = out_path / _ECAPTURE_LOCAL_NAME
        tmp = out_path / (_ECAPTURE_LOCAL_NAME + ".tmp")
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            logger.debug("[capture] eCapture：清理临时文件失败（忽略）", exc_info=True)
        pulled_ok, integrity_failed = _pull_and_verify_ecapture(handle, tmp)
        if not pulled_ok:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                logger.debug("[capture] eCapture：清理失败临时文件失败（忽略）", exc_info=True)
            if integrity_failed:
                warn_inc = (
                    "eCapture：拉回的 pcapng 与远端文件长度/SHA-256 不一致或无法确认完整性，"
                    f"已放弃替换并保持 0600 保留设备侧 {handle.remote_pcapng}"
                )
                logger.warning("[capture] %s", warn_inc)
                handle.cleanup_warnings.append(warn_inc)
                retain_reason = "pull_integrity_failed"
            else:
                warn_pull = (
                    f"eCapture：pcapng 拉回失败/为空/不可解析——已保持 0600 权限保留设备侧 {handle.remote_pcapng}"
                )
                logger.warning("[capture] %s", warn_pull)
                handle.cleanup_warnings.append(warn_pull)
                retain_reason = "pull_failed"
            _finalize_retained_pcap_cleanup(handle, serial, reason=retain_reason)
            return None, None
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            logger.debug("[capture] eCapture：设置本地临时 pcapng 0600 权限失败（忽略）", exc_info=True)
        try:
            os.replace(tmp, local)
        except OSError:
            logger.exception("[capture] eCapture：原子替换 %s 失败（保留远端文件）", local)
            warn_rep = (
                f"eCapture：原子替换本地 {local.name} 失败——已保持 0600 权限保留设备侧 {handle.remote_pcapng}"
            )
            handle.cleanup_warnings.append(warn_rep)
            _finalize_retained_pcap_cleanup(handle, serial, reason="local_replace_failed")
            return None, None
        if handle.cleanup_verified:
            to_remove = [handle.remote_pcapng, handle.pid_path, *([handle.bin_path] if handle.bin_path else [])]
            if not _remove_remote_files(to_remove, serial):
                handle.cleanup_verified = False
                handle.cleanup_status = "unverified"
                rm_msg = (
                    "eCapture：root 删除远端捕获文件/pidfile/二进制未确认成功（仍可能残留敏感文件），"
                    f"恢复路径：{', '.join(to_remove)}"
                )
                logger.warning("[capture] %s", rm_msg)
                handle.cleanup_warnings.append(rm_msg)
            else:
                handle.cleanup_status = "verified"
        else:
            handle.cleanup_status = "unverified"
            retained = [handle.remote_pcapng, handle.pid_path, *([handle.bin_path] if handle.bin_path else [])]
            keep_msg = f"eCapture：因进程退出未验证，已保留设备侧 {', '.join(retained)}（捕获文件保持 0600）"
            logger.warning("[capture] %s", keep_msg)
            handle.cleanup_warnings.append(keep_msg)
        from fxapk.dynamic._pcap_wire import extract_pcapng_dsb_keylog

        dsb_keys = extract_pcapng_dsb_keylog(local)
        keylog_receipt: dict[str, Any] = {}
        keylog_path = _append_tls_keylog(out_path, dsb_keys, receipt=keylog_receipt) if dsb_keys else None
        if keylog_receipt.get("status"):
            handle.keylog_status = str(keylog_receipt["status"])
        if keylog_receipt.get("warning"):
            handle.cleanup_warnings.append(str(keylog_receipt["warning"]))
        logger.info(
            "[capture] eCapture：pcapng 已拉回 %s（%d 字节，DSB 密钥 %d 字节）",
            local, local.stat().st_size, len(dsb_keys),
        )
        return local, keylog_path
    except Exception:
        logger.exception("[capture] eCapture：收尾异常（忽略）")
        handle.cleanup_verified = False
        handle.cleanup_status = "unverified"
        handle.cleanup_warnings.append(
            f"eCapture：收尾异常，远端清理未验证，请核查 {handle.remote_pcapng}"
        )
        return None, None


def _terminate(proc: subprocess.Popen[bytes] | None, label: str) -> None:
    """优雅停子进程：terminate → wait(超时) → kill。任何异常记日志，不抛。"""
    if proc is None:
        return
    try:
        if proc.poll() is not None:
            return  # 已退出
        proc.terminate()
        try:
            proc.wait(timeout=_TERMINATE_TIMEOUT)
        except subprocess.TimeoutExpired:
            logger.warning("[capture] %s 未在 %ss 内退出，强杀", label, _TERMINATE_TIMEOUT)
            proc.kill()
            proc.wait(timeout=_TERMINATE_TIMEOUT)
    except Exception:
        logger.exception("[capture] 停止子进程 %s 异常", label)


# ---------------------------------------------------------------------------
# 噪音过滤：模拟器/系统自身流量（连通性检测/时间同步/GMS 传输/模拟器遥测）
# ---------------------------------------------------------------------------
#
# adb 全局代理把**整机**流量（不止目标 app）都回流到 mitmproxy，模拟器/系统自身会发连通性
# 探测（generate_204）、NTP 授时、GMS 传输、模拟器厂商遥测等——这些不是涉诈线索，混进运行时
# 端点里是噪音。按 host 精确/后缀名单过滤掉整条流。**保守**：只列 OS/连通性/模拟器自身的 host，
# 绝不含 maps/firebase/fcm 等 app 也会用的 Google SDK（那些由 infra 分级标"无需调证"，不误杀）。
_FALLBACK_NOISE_HOSTS: tuple[str, ...] = (
    # 连通性 / captive portal 检测
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "clients4.google.com",
    "clients.l.google.com",
    "captive.apple.com",
    "www.msftconnecttest.com",
    ".msftncsi.com",
    # 时间同步
    "time.android.com",
    "time.google.com",
    ".pool.ntp.org",
    ".ntp.org",
    # GMS / Play 传输层（OS 级，非 app SDK）
    "mtalk.google.com",
    "alt1-mtalk.google.com",
    "alt2-mtalk.google.com",
    "android.clients.google.com",
    "play.googleapis.com",
    ".gvt1.com",
    ".gvt2.com",
    "update.googleapis.com",
    "dl.google.com",
    # 模拟器自身遥测 / 更新（MuMu/网易、Nox、LDPlayer、逍遥、VMOS 等）
    ".mumu.com",
    ".nemu.com",
    ".bignox.com",
    ".ldmnq.com",
    ".ldrescdn.com",
    ".yeshen.com",
    ".vmos.cloud",
)

# 进程内缓存（一次抓包解析内复用，避免每条流都 load_rules）。
_NOISE_PATTERNS_CACHE: tuple[str, ...] | None = None


def _load_noise_patterns() -> tuple[str, ...]:
    """加载噪音 host 名单（rules/capture_noise.yaml 覆盖/扩展内置兜底）。规则缺失/异常 → 兜底。"""
    global _NOISE_PATTERNS_CACHE
    if _NOISE_PATTERNS_CACHE is not None:
        return _NOISE_PATTERNS_CACHE
    patterns: list[str] = list(_FALLBACK_NOISE_HOSTS)
    try:
        from fxapk.core.registry import load_rules

        data = load_rules("capture_noise")
        if isinstance(data, dict):
            extra = data.get("noise_hosts")
            if isinstance(extra, list):
                cleaned = [str(h).strip().lower() for h in extra if str(h).strip()]
                if cleaned:
                    patterns = cleaned  # 规则给了就以规则为准（含内置常见项即可整体覆盖）
    except Exception:  # noqa: BLE001 — 规则不可用不影响抓包，用兜底
        logger.debug("[capture] 加载 capture_noise 规则失败，用内置兜底", exc_info=True)
    _NOISE_PATTERNS_CACHE = tuple(dict.fromkeys(p for p in patterns if p))
    return _NOISE_PATTERNS_CACHE


def _is_noise_host(host: str, patterns: tuple[str, ...]) -> bool:
    """host 是否命中噪音名单：``.suffix`` 做后缀匹配（含自身），其余做精确匹配（大小写不敏感）。"""
    if not host:
        return False
    h = host.strip().lower().rstrip(".")
    for p in patterns:
        if not p:
            continue
        if p.startswith("."):
            if h == p[1:] or h.endswith(p):
                return True
        elif h == p:
            return True
    return False


def _finalize_socket_snapshot_status(
    socket_snapshot: dict[str, Any],
    floor_summary: object | None,
    *,
    attribution_failed: bool = False,
) -> dict[str, Any]:
    """据 PCAP 解析是否成功投影 socket 快照终态（不塌缩、不伪造命中）。

    复审 FB-C：UID 快照有效时，「无命中」只在有**可信的负证据**时才可断言。
    - 归因到正向命中（``target_matched``）→ 原样保留，解析成败不影响正证据。
    - PCAP 解析/采集失败（含 ``ok`` 之外的一切 parse_status）、解析整体异常或根本没有 PCAP
      （``floor_summary is None``）→ 空/部分 flows 都不可判零命中，降级 ``target_match_unobserved``，
      reason 记真因（parse 失败态优先，其次归因异常，最后才是无输入）。
    - PCAP ``parse_status == "ok"`` 且归因无异常 → 有效负证据，保留 ``no_target_match``；
      ``ok`` 且 flows 为空 = 真零流量，负证据成立。
    """
    if socket_snapshot.get("status") != socket_attr.SNAPSHOT_NO_TARGET_MATCH:
        return socket_snapshot
    parse_status = getattr(floor_summary, "parse_status", None) if floor_summary is not None else None
    if floor_summary is not None and not attribution_failed and parse_status == "ok":
        # 解析完全成功 → 无命中是可信负证据，原样保留。
        return socket_snapshot
    if floor_summary is None:
        reason = "no_attribution_input"
    elif parse_status not in (None, "ok"):
        reason = f"pcap_parse_{parse_status}"
    elif attribution_failed:
        reason = "attribution_error"
    else:
        reason = "no_attribution_input"
    socket_snapshot["status"] = "target_match_unobserved"
    socket_snapshot["reason"] = reason
    return socket_snapshot


def _flow_host(flow: object) -> str:
    """从流取 host（pretty_host 优先），用于噪音判定。取不到 → 空串。"""
    request = getattr(flow, "request", None)
    if request is None:
        return ""
    host = getattr(request, "pretty_host", None) or getattr(request, "host", None)
    return host if isinstance(host, str) else ""


# ---------------------------------------------------------------------------
# flows 解析 → 运行时端点
# ---------------------------------------------------------------------------


def _parse_flows(flows_file: Path) -> list[Endpoint]:
    """解析 mitmproxy 流文件，提取 host/url → Endpoint(source="runtime")。

    优先用 mitmproxy python 包（io.FlowReader）读出每条 HTTP 流的 url/host；
    包不可用 / 文件缺失 / 解析失败 → 只记原始路径（返回空端点，不抛）。
    """
    if not flows_file.exists():
        logger.info("[capture] 未生成流文件 %s，无运行时端点", flows_file)
        return []

    try:
        # 用 importlib.import_module 而非 `from mitmproxy import io`：前者直接认 sys.modules
        # 中已注册的子模块（测试用 monkeypatch 注入 fake io/http 时父包是裸对象、无 __path__，
        # `from ... import ...` 的子模块回退不生效），对真实 mitmproxy 安装亦等价。
        import importlib

        mitm_io = importlib.import_module("mitmproxy.io")  # type: ignore[import-not-found]
        mitm_http = importlib.import_module("mitmproxy.http")  # type: ignore[import-not-found]
    except ImportError:
        logger.warning(
            "[capture] mitmproxy python 包不可用，无法解析流；仅记原始路径 %s", flows_file
        )
        return []

    noise_patterns = _load_noise_patterns()
    collector: dict[str, Endpoint] = {}
    filtered = 0
    try:
        with flows_file.open("rb") as fh:
            reader = mitm_io.FlowReader(fh)
            for flow in reader.stream():
                if not isinstance(flow, mitm_http.HTTPFlow):
                    continue
                # 模拟器/系统自身流量（连通性检测/授时/GMS/模拟器遥测）→ 整条跳过，不入端点。
                if _is_noise_host(_flow_host(flow), noise_patterns):
                    filtered += 1
                    continue
                _collect_flow_endpoints(flow, str(flows_file), collector)
    except Exception:
        logger.exception("[capture] 解析流文件失败：%s（仅记原始路径）", flows_file)
        return list(collector.values())

    endpoints = list(collector.values())
    if filtered:
        logger.info(
            "[capture] 从流文件提取运行时端点 %d 个（已过滤模拟器/系统自身噪音流 %d 条）",
            len(endpoints),
            filtered,
        )
    else:
        logger.info("[capture] 从流文件提取运行时端点 %d 个", len(endpoints))
    return endpoints


# 运行时请求路径分类（供 network_attribution 的 origin_candidate：BUSINESS_API / LOGIN_ENDPOINT 信号）。
#   只认业务/登录两类、别的路径不采；源自运行时 mitm 请求（守"静态不产 eligible"不变量：静态报告无此数据）。
#   终结符含 `.`（接 /login.do、/api.php 动态脚本）+ `;`（Java ;jsessionid 路径参数）；不含 `?`（urlsplit path 无 query）。
#   词表含 REST 复数（users?/orders?）与常见登录别名（signup/sign_in/passport/oauth2）。
_RUNTIME_LOGIN_PATH_RE = re.compile(
    r"/(?:login|logon|signin|sign-in|sign_in|signup|sign-up|sign_up|auth|oauth2?|sso|passport|register)(?:[/.;]|$)",
    re.IGNORECASE)
_RUNTIME_BIZ_PATH_RE = re.compile(
    r"/(?:api|app|gateway|service|interface|mobile|client|users?|members?|accounts?|orders?|"
    r"pay(?:ments?)?|wallets?|recharge|withdraw(?:al)?|trade|funds?)(?:[/.;]|$)", re.IGNORECASE)
_MAX_RUNTIME_PATHS = 8  # 每 IP 每类保留的路径样本上限（证据用，防无限累积）
#: 静态资源扩展名——末段是这些的路径是前端资源（app.js/login.png/app.apk），不是业务/登录 API。
#: ★防落地页拉 SPA 包把防红/共享前端误判成 origin_candidate 源站（app/auth/sso/login 恰是最高频前端命名）。
_STATIC_ASSET_EXT = frozenset({
    "js", "mjs", "css", "map", "html", "htm", "png", "jpg", "jpeg", "gif", "webp", "ico", "svg",
    "woff", "woff2", "ttf", "otf", "eot", "apk", "ipa", "zip", "gz", "wasm", "mp4", "mp3", "avi",
    "mov", "webm", "pdf",
})


def _runtime_path_categories(url: object) -> tuple[str | None, str | None]:
    """从运行时请求 URL 的**路径部分**分类：返回 (业务路径样本, 登录路径样本)，命中该类才非 None。绝不抛。
    只看 path（urlsplit 已剥 host/query）；无 scheme 致 host 混入 path（不以 / 开头）→ 不采；
    末段是静态资源文件名 → 整条不采（防前端资源误判）。样本从命中处起截 80 字符（保证证据含命中段）。"""
    if not isinstance(url, str) or not url:
        return None, None
    try:
        from urllib.parse import urlsplit
        path = urlsplit(url).path or ""
    except (ValueError, TypeError):
        return None, None
    if not path.startswith("/"):  # 无 scheme → urlsplit 把 host 并进 path，非真路径
        return None, None
    last = path.rsplit("/", 1)[-1]
    if "." in last and last.rsplit(".", 1)[-1].lower() in _STATIC_ASSET_EXT:
        return None, None  # 静态资源（app.js/login.png/app.apk…）不是业务/登录 API
    def _sample(m: "re.Match[str] | None") -> str | None:
        # 正常留全路径前 80 字符；仅当命中段超出 80（超长路径）才以命中处开窗，保证样本含命中段。
        return None if m is None else (path[:80] if m.end() <= 80 else path[m.start():m.start() + 80])

    return _sample(_RUNTIME_BIZ_PATH_RE.search(path)), _sample(_RUNTIME_LOGIN_PATH_RE.search(path))


def _accum_runtime_path(runtime: dict, key: str, value: str) -> None:
    """把观测到的业务/登录路径样本去重累积进 runtime[key]（有序、去重、截上限）。绝不抛。"""
    lst = runtime.setdefault(key, [])
    if isinstance(lst, list) and value not in lst and len(lst) < _MAX_RUNTIME_PATHS:
        lst.append(value)


_MAX_EDGE_HOSTS = 32  # 每 IP 记录边缘行为的请求 host 上限（防共享边缘上无限累积）


def _accum_edge_host(runtime: dict, host: str, redirect: bool, cookie_challenge: bool) -> None:
    """按**请求 host** 记录边缘行为（重定向/挑战 cookie）进 runtime['edge_hosts'][host]={r,c}。★per-host 而非 per-IP：
    edge/cloaking 须**同一 host 同时**重定向+挑战才算（共享边缘上不同租户各出一个信号不得凑成 cloaking）。绝不抛。"""
    hosts = runtime.setdefault("edge_hosts", {})
    if not isinstance(hosts, dict):
        return
    key = str(host or "")[:120]
    if key not in hosts and len(hosts) >= _MAX_EDGE_HOSTS:
        return
    entry = hosts.setdefault(key, {"r": False, "c": False})
    if isinstance(entry, dict):
        if redirect:
            entry["r"] = True
        if cookie_challenge:
            entry["c"] = True


def _is_ip_literal(host: str) -> bool:
    """host 是否为 IP 字面量（IPv4/IPv6）。绝不抛。"""
    try:
        ipaddress.ip_address(host.strip())
        return True
    except (ValueError, TypeError):
        return False


_REDIRECT_STATUS = frozenset({301, 302, 303, 307, 308})
#: 挑战**通过/清算**类 Cookie 名——只在 bot/WAF **挑战被解出后**经 Set-Cookie 下发（=确有挑战），
#: 是服务端主动挑战的行为证据（供 COOKIE_CHALLENGE）。★严格只取清算类：
#: - cf_clearance（Cloudflare 挑战通过）/ __jsl_clearance*（加速乐挑战通过）确经 Set-Cookie 下发；
#: - acw_sc__v2/v3（阿里挑战）由客户端 JS 算出、**不走 Set-Cookie**，头部检测见不到，保留仅为语义完整（近死条目）。
#: ★绝不取"每会话/每请求常设"的存在性 cookie（__cf_bm / acw_tc / aliyungf_tc / srv_id 等）——那只标"有该 WAF/LB"、
#: 非挑战，混入会把合法阿里云/CF 前置的普通流量误判成 cloaking（复审 P0，本工具目标生态大量在阿里云）。
_CHALLENGE_COOKIE_NAMES = frozenset({
    "cf_clearance", "__jsl_clearance", "__jsl_clearance_s", "__jsl_clearance_ss",
    "acw_sc__v2", "acw_sc__v3",
})


def _header_first(headers: object, name: str) -> str:
    """从 mitm/dict 响应头取单值（大小写不敏感）。缺/坏 → ""。绝不抛。"""
    try:
        get = getattr(headers, "get", None)
        if callable(get):
            v = get(name) or get(name.title()) or get(name.upper())
            return str(v) if v else ""
    except Exception:  # noqa: BLE001
        return ""
    return ""


def _header_all(headers: object, name: str) -> list[str]:
    """从 mitm/dict 响应头取多值（如多条 Set-Cookie）。缺/坏 → []。绝不抛。"""
    try:
        get_all = getattr(headers, "get_all", None)
        if callable(get_all):
            result = get_all(name)
            return [str(x) for x in result] if isinstance(result, (list, tuple)) else []
        v = _header_first(headers, name)
        return [v] if v else []
    except Exception:  # noqa: BLE001
        return []


def _response_edge_signals(flow: object, request_host: object) -> tuple[bool, bool]:
    """从运行时响应抽边缘行为信号：(跨 host 重定向, 挑战 cookie 下发)。供 edge_candidate / cloaking_edge_node。
    REDIRECT=3xx 且 Location 指向与请求 host 不同的 host；COOKIE_CHALLENGE=Set-Cookie 命中挑战/清算 cookie 名。绝不抛。"""
    resp = getattr(flow, "response", None)
    if resp is None:
        return False, False
    headers = getattr(resp, "headers", None)
    redirect = False
    status = getattr(resp, "status_code", None)
    if isinstance(status, int) and status in _REDIRECT_STATUS and headers is not None:
        loc_host = ""
        try:
            from urllib.parse import urlsplit
            loc = _header_first(headers, "location")
            # schemeless "Location: other.com/x"（不合规但浏览器接受）→ 补 // 再解析，否则 hostname=None 漏报跨 host。
            if loc and "://" not in loc and not loc.startswith(("/", "?", "#")):
                loc = "//" + loc
            loc_host = urlsplit(loc).hostname or ""
        except (ValueError, TypeError):
            loc_host = ""
        lh, rh = loc_host.lower(), str(request_host or "").lower()
        # ★同注册域（父子标签边界）豁免：www.foo.com↔foo.com、x.com→m.x.com 是良性规范化/移动版分流、非跨站前置；
        #   evil-foo.com→foo.com（'-'边界非'.'边界）仍算跨站。避免把良性 canonical 重定向误当 cloaking 行为。
        redirect = bool(lh) and lh != rh and not lh.endswith("." + rh) and not rh.endswith("." + lh)
    cookie_challenge = False
    if headers is not None:
        for sc in _header_all(headers, "set-cookie"):
            if sc.split("=", 1)[0].strip().lower() in _CHALLENGE_COOKIE_NAMES:
                cookie_challenge = True
                break
    return redirect, cookie_challenge


def _collect_flow_endpoints(
    flow: object, location: str, collector: dict[str, Endpoint]
) -> None:
    """从单条 mitmproxy 流提取 url + host(域名) + **服务器实连 IP**，去重累积进 collector。

    ``flow.server_conn.peername`` 是经 mitmproxy 中转后**实际连到的上游服务器 IP**——即 C2
    域名在抓包当时真实解析到的落点 IP（连去哪个机房/IDC），比仅有域名更直接可调取（可凭 IP
    向 IDC/云厂商调取租用主体）。故除 url/域名外，把实连 IP 也作为运行时端点产出。

    另记两项供闭环门控（见 ``_build_capture_quality``）：

    - ``runtime.mitm_response_seen``：这条流**确实收到了响应**。HTTPFlow 只要有请求就存在，
      ``flow.response`` 可以是 None（后端沉默 / 连接被重置 / 采集在响应到达前结束）。
    - ``runtime.mitm_peers``：实连过的 ``ip:port``。同一公网 IP 上跑不同服务是常态，只留 IP
      会让「目标 App 直连某 CDN 边缘的 9000 端口」与「别的 App 访问同一边缘的 443」对上号。
    """
    request = getattr(flow, "request", None)
    has_response = getattr(flow, "response", None) is not None
    server_conn = getattr(flow, "server_conn", None)
    raw_tp = getattr(server_conn, "transport_protocol", "tcp") if server_conn is not None else "tcp"
    proto = "udp" if str(raw_tp or "tcp").strip().lower() == "udp" else "tcp"
    host: str | None = None
    url: object = None
    if request is not None:
        url = getattr(request, "pretty_url", None) or getattr(request, "url", None)
        host = getattr(request, "pretty_host", None) or getattr(request, "host", None)
        scheme = getattr(request, "scheme", "") or ""
        if isinstance(url, str) and url and url not in collector:
            collector[url] = Endpoint(
                value=url,
                kind="url",
                evidences=[Evidence(source="runtime", location=location, snippet=url)],
                is_cleartext=str(scheme).lower() == "http" or url.lower().startswith("http://"),
            )
        # ★裸 IP host（app 直连某 IP 无域名）不建 domain 端点——否则占用 IP 键、peername 分支复用它、
        #   永不建 kind="ip" 端点，路径/信号落到 domain 上被编译器(_ip_signal_features 只读 kind=="ip")丢弃。
        #   交下面 peername 分支按 ip kind 收录。
        if isinstance(host, str) and host and "." in host and not _is_ip_literal(host):
            if host not in collector:
                collector[host] = Endpoint(
                    value=host,
                    kind="domain",
                    evidences=[Evidence(source="runtime", location=location, snippet=host)],
                )
            # 域名侧同样要记「这条流确实收到了响应」——闭环门控对 domain 端点走的是 SNI 桥接，
            # 不记的话「请求发出去、没人应」照样能被计成一次完整往返。
            if has_response:
                rt_host = collector[host].enrichment.setdefault("runtime", {})
                if isinstance(rt_host, dict):
                    rt_host["mitm_response_seen"] = True
                    transports = rt_host.setdefault("mitm_transports", [])
                    if isinstance(transports, list) and proto not in transports:
                        transports.append(proto)
                        transports.sort()

    # 服务器实连 IP（C2 真实落点）：mitmproxy 上游连接的 peername=(ip, port)。
    peername = getattr(server_conn, "peername", None) if server_conn is not None else None
    if isinstance(peername, (tuple, list)) and len(peername) >= 1:
        ip = peername[0]
        if isinstance(ip, str) and ip:
            ep = collector.get(ip)
            if ep is None:
                note = f"{ip}（{host} 实连服务器 IP）" if isinstance(host, str) and host else f"{ip}（实连服务器 IP）"
                ep = Endpoint(
                    value=ip,
                    kind="ip",
                    evidences=[Evidence(source="runtime", location=location, snippet=note)],
                )
                collector[ip] = ep
            # 闭环门控要的两项：确有响应（不只是发出过请求）+ 实连到的 ip:port（不只是 IP）。
            # 跨同 IP 多条流累积：只要**有一条**完成了往返，这个端点就算见过响应。
            rt_gate = ep.enrichment.setdefault("runtime", {})
            if isinstance(rt_gate, dict):
                if has_response:
                    rt_gate["mitm_response_seen"] = True
                    ip_transports = rt_gate.setdefault("mitm_transports", [])
                    if isinstance(ip_transports, list) and proto not in ip_transports:
                        ip_transports.append(proto)
                        ip_transports.sort()
                port = peername[1] if len(peername) >= 2 else None
                if isinstance(port, int) and not isinstance(port, bool):
                    peers = rt_gate.setdefault("mitm_peers", [])
                    if isinstance(peers, list) and f"{ip}:{port}" not in peers:
                        peers.append(f"{ip}:{port}")
                    if has_response:
                        t_peer = f"{proto}/{ip}:{port}"
                        t_peers = rt_gate.setdefault("mitm_transport_peers", [])
                        if isinstance(t_peers, list) and t_peer not in t_peers:
                            t_peers.append(t_peer)
                            t_peers.sort()
            # 该 IP 观测到的业务/登录路径类别（跨同 IP 多条流累积）——供 origin_candidate 的 BUSINESS_API/LOGIN_ENDPOINT。
            biz, login = _runtime_path_categories(url)
            # 该 IP 的响应边缘行为（跨 host 重定向 / 挑战 cookie 下发）——按请求 host 记，供 edge/cloaking 判同 host 共现。
            redirect, cookie_challenge = _response_edge_signals(flow, host)
            if biz or login or redirect or cookie_challenge:
                rt = ep.enrichment.setdefault("runtime", {})
                if isinstance(rt, dict):
                    if biz:
                        _accum_runtime_path(rt, "business_api_paths", biz)
                    if login:
                        _accum_runtime_path(rt, "login_paths", login)
                    if redirect or cookie_challenge:
                        _accum_edge_host(rt, host or ip, redirect, cookie_challenge)


# ---------------------------------------------------------------------------
# 报文体提取（C5b：供 merge 对 {data,timestamp} 信封解密）
# ---------------------------------------------------------------------------

# 单条报文体保留上限（字节）：信封 data 是 base64 密文，通常不大；超大体多为上传/下载，跳过。
_MAX_BODY_BYTES = 256 * 1024

# ---------------------------------------------------------------------------
# Dead-Drop：明文配置响应保留通道（白名单 + 限大小 + 剔噪声 host）
# ---------------------------------------------------------------------------
#
# 二段式 dead-drop：app 先打伪装的「命令域名」（甚至像合规备案域名），回包**明文 JSON 配置**
# 里才带真实交易/后台域名（rest.apizza.net→acedealex.xyz 模式）。现有信封保留通道只留
# {data,timestamp} 密文，会把这类明文配置回包丢弃 → merge 层无米下锅。故新增**独立**的明文
# 响应保留通道：当请求 URL 命中 config 类路径**或**响应体里出现与请求 host 不同的新域名时，
# 保留该明文响应体（标 kind="config"，供 merge.resolve_dead_drop_c2 做回包关系分析浮出二级 C2）。
#
# 护栏：① **限大小**（≤_MAX_CONFIG_BODY_BYTES，避免大段明文落盘——隐私）；② **剔噪声 host**
# （请求 host 命中已知基础设施/CDN → 不留，避免把 CDN/SDK 配置回调当 dead-drop）；③ 不动现有
# 信封保留逻辑（信封流照旧保留、不带 kind 标记，向后兼容）。
#
# ★ 诚实标注：本通道依赖抓包窗口真触发了命令域名的回包（需人工操作 app 登录/拉配置）；
# launch-only 抓不到登录后接口 → 二级 C2 需配合人工操作触发命令域名回包（见 merge 模块标注）。

# 明文配置响应单独的保留上限（字节，32KB）：比信封更克制——明文配置含可读字段，限小防隐私外泄。
_MAX_CONFIG_BODY_BYTES = 32 * 1024

# 请求 URL 命中即视为「疑似配置下发接口」的路径关键词（小写子串匹配）。
_CONFIG_PATH_KEYWORDS: tuple[str, ...] = (
    "config", "webconfig", "geth5", "home", "init", "appconfig",
)

# 从明文响应体里抽 host 的正则（http(s) URL 的 host 段）；用于「回包出现新域名」判定。
_RESP_HOST_RE = re.compile(r"""https?://([A-Za-z0-9.\-]+)""", re.IGNORECASE)


def _url_hits_config_keyword(url: str) -> bool:
    """请求 URL（路径）是否命中 config 类白名单关键词（小写子串）。"""
    low = (url or "").lower()
    return any(kw in low for kw in _CONFIG_PATH_KEYWORDS)


def _response_new_domains(resp_body: str, request_host: str) -> list[str]:
    """从明文响应体抽出与请求 host 不同的新域名（http(s) URL 的 host）。

    用于 dead-drop 判定：命令域名回包里若带与自身不同的新域名 → 疑似二级下发。
    剔掉与请求 host 相同的自引用；其余去重保序返回（不在此判 infra，留给 merge 兜底）。
    """
    if not resp_body:
        return []
    req = (request_host or "").strip().lower().rstrip(".")
    found: list[str] = []
    seen: set[str] = set()
    for m in _RESP_HOST_RE.finditer(resp_body):
        host = m.group(1).strip().lower().rstrip(".")
        if not host or "." not in host or host == req:
            continue
        if host in seen:
            continue
        seen.add(host)
        found.append(host)
    return found


def _config_message_from_flow(flow: object) -> dict[str, Any] | None:
    """Dead-Drop 明文配置保留通道：命中条件时保留响应体（限大小 + 剔噪声 host）。

    保留条件（任一）：① 请求 URL 命中 config 类白名单路径；② 明文响应体里出现与请求 host
    不同的新域名。护栏：请求 host 命中已知基础设施/CDN → 不留；响应体超
    ``_MAX_CONFIG_BODY_BYTES`` → 不留。命中 → ``{"url","request_body","response_body",
    "kind":"config"}``；否则 None。**不在此判加密信封**（信封走原通道，避免与本通道重复保留）。
    """
    req = getattr(flow, "request", None)
    resp = getattr(flow, "response", None)
    url = ""
    request_host = ""
    if req is not None:
        url = getattr(req, "pretty_url", None) or getattr(req, "url", None) or ""
        request_host = getattr(req, "pretty_host", None) or getattr(req, "host", None) or ""

    resp_body = _body_text(resp)
    if not resp_body:
        return None

    # 护栏①：剔噪声 host——请求 host 是已知基础设施/CDN（infra），其配置回调非 dead-drop。
    if request_host and infra.is_known_infra(str(request_host)):
        return None

    hit_keyword = _url_hits_config_keyword(str(url))
    new_domains = _response_new_domains(resp_body, str(request_host))
    if not hit_keyword and not new_domains:
        return None

    # 护栏②：限大小——明文配置含可读字段，超 32KB 不留（隐私 + 防大段明文落盘）。
    if len(resp_body.encode("utf-8", errors="ignore")) > _MAX_CONFIG_BODY_BYTES:
        logger.info(
            "[capture] 明文配置响应超 %d 字节，跳过保留：%s",
            _MAX_CONFIG_BODY_BYTES,
            redact_url(url),
        )
        return None

    flow_id, ts = _flow_meta(flow)
    return {
        "url": str(url),
        "request_body": _body_text(req),
        "response_body": resp_body,
        "kind": "config",
        "flow_id": flow_id,
        "ts": ts,
    }


def _parse_messages(flows_file: Path) -> list[dict[str, Any]]:
    """解析流文件，提取每条 HTTP 流的请求/响应体（文本），供解密信封 + dead-drop 浮出用。

    两条**独立**保留通道：① 现有信封通道——保留像 JSON 信封（文本含 "data" 且含
    "timestamp"）的报文体（供 merge 解密）；② 新增 dead-drop 明文配置通道——保留命中 config
    类路径**或**回包出现新域名的明文响应体（标 kind="config"，供 merge 浮出二级真实 C2）。
    避免把全部流量塞进 runtime_report.json。mitmproxy 包不可用 / 文件缺失 / 解析失败 → []（不抛）。

    返回 ``[{"url": str, "request_body": str, "response_body": str[, "kind": "config"]}]``。
    """
    if not flows_file.exists():
        return []

    try:
        import importlib

        mitm_io = importlib.import_module("mitmproxy.io")  # type: ignore[import-not-found]
        mitm_http = importlib.import_module("mitmproxy.http")  # type: ignore[import-not-found]
    except ImportError:
        logger.warning("[capture] mitmproxy 包不可用，无法提取报文体（信封解密将跳过）")
        return []

    noise_patterns = _load_noise_patterns()
    messages: list[dict[str, Any]] = []
    try:
        with flows_file.open("rb") as fh:
            reader = mitm_io.FlowReader(fh)
            for flow in reader.stream():
                if not isinstance(flow, mitm_http.HTTPFlow):
                    continue
                if _is_noise_host(_flow_host(flow), noise_patterns):
                    continue  # 模拟器/系统自身流量不参与信封解密 / dead-drop
                # 通道①：现有信封保留（{data,timestamp} 密文）——优先，沿用旧契约不带 kind。
                msg = _message_from_flow(flow)
                if msg is not None:
                    messages.append(msg)
                    continue
                # 通道②：dead-drop 明文配置保留（config 路径 / 回包新域名；限大小 + 剔噪声 host）。
                cfg = _config_message_from_flow(flow)
                if cfg is not None:
                    messages.append(cfg)
    except Exception:
        logger.exception("[capture] 提取报文体失败：%s（信封解密将跳过）", flows_file)
        return messages

    logger.info("[capture] 从流文件提取信封报文 %d 条", len(messages))
    return messages


def _flow_meta(flow: object) -> tuple[str, float | None]:
    """取 mitmproxy flow 的 flow_id 与请求起始时间戳（epoch 秒），供通信会话时序重建。

    取不到 → ("", None)。flow_id=flow.id（mitmproxy 每条流唯一）；ts=request.timestamp_start。
    """
    flow_id = str(getattr(flow, "id", "") or "")
    ts: float | None = None
    req = getattr(flow, "request", None)
    raw = getattr(req, "timestamp_start", None) if req is not None else None
    if isinstance(raw, (int, float)):
        ts = float(raw)
    return flow_id, ts


def _message_from_flow(flow: object) -> dict[str, Any] | None:
    """从单条 HTTPFlow 提取 url + 请求/响应体（仅保留 JSON 信封形态）。无信封 → None。"""
    req = getattr(flow, "request", None)
    resp = getattr(flow, "response", None)
    url = ""
    if req is not None:
        url = getattr(req, "pretty_url", None) or getattr(req, "url", None) or ""

    req_body = _body_text(req)
    resp_body = _body_text(resp)

    # 只在请求或响应体像信封（含 data 且含 timestamp）时才保留。
    if not _looks_like_envelope(req_body) and not _looks_like_envelope(resp_body):
        return None

    flow_id, ts = _flow_meta(flow)
    return {
        "url": str(url),
        "request_body": req_body,
        "response_body": resp_body,
        "flow_id": flow_id,
        "ts": ts,
    }


def _content_encoding(msg: object) -> str:
    """取消息 Content-Encoding 头（小写；无 → ""）。"""
    headers = getattr(msg, "headers", None)
    if headers is None:
        return ""
    try:
        return str(headers.get("content-encoding", "") or "")
    except Exception:  # noqa: BLE001 — 头对象形态不定，取不到按无编码
        return ""


def _inflate_body_bounded(data: bytes, wbits: int, limit: int) -> bytes | None:
    """zlib 有界解压：``max_length`` 封顶输出，输入未消费部分直接丢弃。"""
    try:
        decompressor = zlib.decompressobj(wbits)
        return decompressor.decompress(data, limit)
    except zlib.error:
        return None


_BROTLI_CAP_SUPPORTED: bool | None = None


def _brotli_output_cap_supported() -> bool:
    """brotli ≥1.2 的 ``Decompressor.process`` 支持 ``output_buffer_limit``；
    旧版无此参数（TypeError）→ False，退回仅累计截断的旧路径。"""
    global _BROTLI_CAP_SUPPORTED
    if _BROTLI_CAP_SUPPORTED is None:
        try:
            import brotli  # type: ignore[import-not-found]

            brotli.Decompressor().process(b"", output_buffer_limit=1)
            _BROTLI_CAP_SUPPORTED = True
        except Exception:  # noqa: BLE001 — 缺库/旧版/签名差异统一按不支持处理
            _BROTLI_CAP_SUPPORTED = False
    return _BROTLI_CAP_SUPPORTED


def _brotli_body_bounded(data: bytes, limit: int) -> bytes | None:
    """brotli 流式有界解压：小步喂入、累计超限即停。

    ★单次 ``process`` 产出上限：brotli≥1.2 传 ``output_buffer_limit``（剩余额度+1），
    压缩炸弹无法在一次调用里冲出 GB 级瞬时内存；旧版无此参数时退回小步累计截断
    （瞬时峰值不可控，如实标注的残余风险）。
    """
    try:
        import brotli  # type: ignore[import-not-found]
    except ImportError:
        return None
    decompressor = brotli.Decompressor()
    out = bytearray()
    step = 8192
    # ★旧版 brotli 无 output_buffer_limit：单次 process 可把压缩炸弹一次性
    #   吐出 GB 级内存，8KB 分块喂入挡不住——宁可不解码（退回原始字节）也不解压。
    if not _brotli_output_cap_supported():
        return None
    for offset in range(0, len(data), step):
        chunk = data[offset : offset + step]
        try:
            piece = decompressor.process(
                chunk, output_buffer_limit=max(1, limit + 1 - len(out))
            )
        except Exception:  # noqa: BLE001 — brotli 各实现异常类型不一，统一拒收
            return None
        out += piece
        if len(out) > limit or decompressor.is_finished():
            break
    return bytes(out[:limit])


def _zstd_body_bounded(data: bytes, limit: int) -> bytes | None:
    """zstd 有界解压：``decompress(max_length=…)`` 输出封顶，与帧头声明的
    内容大小无关——老实声明 2GB 的炸弹帧也只产出 limit 字节。

    ★用 pyproject 声明的依赖：Python 3.14+ 走 stdlib ``compression.zstd``，
    更早版本走 ``backports.zstd``（同一 API）。不用第三方 ``zstandard`` 包——
    它不在依赖声明里，且 ``max_output_size`` 会信任帧头声明值分配。
    """
    try:
        from compression.zstd import ZstdDecompressor  # type: ignore[import-not-found]
    except ImportError:
        try:
            from backports.zstd import ZstdDecompressor  # type: ignore[import-not-found]
        except ImportError:
            return None
    try:
        return ZstdDecompressor().decompress(data, max_length=limit)
    except Exception:  # noqa: BLE001 — ZstdError 等统一拒收
        return None


def _decode_body_bounded(raw: bytes, encoding: str) -> bytes:
    """按 Content-Encoding 有界解码到 ``_MAX_BODY_BYTES``；未知/失败 → 原始字节。

    ★不用 mitmproxy 的 ``.text``/``.content``：二者会先把 Content-Encoding
    （gzip/deflate/br/zstd）**全量解压进内存**再截断，压缩炸弹可在截断前 OOM。
    这里读 ``raw_content``（线上原始字节）后自行限幅解码。
    """
    enc = (encoding or "").strip().lower()
    if enc in ("", "identity"):
        return raw
    limit = _MAX_BODY_BYTES + 1
    decoded: bytes | None = None
    if enc in ("gzip", "x-gzip"):
        decoded = _inflate_body_bounded(raw, 31, limit)
    elif enc == "deflate":
        # HTTP deflate 既有 zlib 包装也有裸流；先试 zlib 头，失败回退 raw。
        decoded = _inflate_body_bounded(raw, 15, limit)
        if decoded is None:
            decoded = _inflate_body_bounded(raw, -15, limit)
    elif enc == "br":
        decoded = _brotli_body_bounded(raw, limit)
    elif enc == "zstd":
        decoded = _zstd_body_bounded(raw, limit)
    # 未知编码：按原始字节处理（不透明载荷，不假装已解码）。
    return raw if decoded is None else decoded


def _body_text(msg: object) -> str:
    """安全取出 mitmproxy 请求/响应的文本体（超限截断；取不到 → 空串）。"""
    if msg is None:
        return ""
    raw = getattr(msg, "raw_content", None)
    if isinstance(raw, (bytes, bytearray)):
        data = _decode_body_bounded(bytes(raw), _content_encoding(msg))
        try:
            return data[:_MAX_BODY_BYTES].decode("utf-8", errors="ignore")
        except Exception:  # noqa: BLE001 — errors=ignore 几乎不抛，仅防御
            logger.exception("[capture] 报文体解码失败")
            return ""
    # raw_content 不可用的旧式/流式/替身消息：退化旧路径（.text → .content），
    # 解码责任在消息对象侧无法在此拦截，仍只保留前 _MAX_BODY_BYTES。
    text = getattr(msg, "text", None)
    if isinstance(text, str) and text:
        return text[:_MAX_BODY_BYTES]
    content = getattr(msg, "content", None)
    if isinstance(content, (bytes, bytearray)):
        try:
            return bytes(content[:_MAX_BODY_BYTES]).decode("utf-8", errors="ignore")
        except Exception:  # noqa: BLE001 — errors=ignore 几乎不抛，仅防御
            logger.exception("[capture] 报文体解码失败")
    return ""


def _looks_like_envelope(body: str) -> bool:
    """文本体是否像 {data,timestamp} 信封（粗判：含 data 与 timestamp 两词）。"""
    if not body:
        return False
    return '"data"' in body and '"timestamp"' in body


def _read_proc_stderr(proc: object) -> str:
    """读取已退出子进程的 stderr 尾部（用于诊断 mitmdump/frida 立即退出原因）。

    优先读 ``_spawn_logged`` 重定向的 stderr 日志文件（真实进程）；测试替身无该属性时降级走
    ``communicate``。任何异常不抛。
    """
    log_path = getattr(proc, "_fxapk_stderr_log", None)
    if log_path is not None:
        try:
            text = Path(log_path).read_bytes().decode("utf-8", errors="ignore")
            text = text[-_STDERR_TAIL:].strip()
            return text or f"exit code {getattr(proc, 'returncode', '?')}"
        except OSError:
            logger.exception("[capture] 读取子进程 stderr 日志失败：%s", log_path)
            return f"exit code {getattr(proc, 'returncode', '?')}"

    communicate: Any = getattr(proc, "communicate", None)
    # 用 is None 守卫而非 callable()：后者会把 Any 收窄成 Callable[..., object]，
    # 导致返回值被当 object 无法解包。
    if communicate is None:
        return f"exit code {getattr(proc, 'returncode', '?')}"
    try:
        out, err = communicate(timeout=2.0)
    except Exception:
        logger.exception("[capture] 读取子进程 stderr 失败")
        return f"exit code {getattr(proc, 'returncode', '?')}"
    data = err or out or b""
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8", errors="ignore")
    text = str(data)[-_STDERR_TAIL:].strip()
    return text or f"exit code {getattr(proc, 'returncode', '?')}"


def _write_runtime_report(
    package: str,
    out_path: Path,
    endpoints: list[Endpoint],
    *,
    complete: bool = True,
    messages: list[dict[str, Any]] | None = None,
    crypto_events: list[dict[str, Any]] | None = None,
    jsbridge_events: list[dict[str, Any]] | None = None,
    sensitive_api_events: list[dict[str, Any]] | None = None,
    antidetect_events: list[dict[str, Any]] | None = None,
    credential_events: list[dict[str, Any]] | None = None,
    sqlcipher_events: list[dict[str, Any]] | None = None,
    clipboard_events: list[dict[str, Any]] | None = None,
    remote_control_events: list[dict[str, Any]] | None = None,
    budget_exceeded: bool = False,
    capture_signals: dict[str, Any] | None = None,
    capture_capabilities: dict[str, Any] | None = None,
    runtime_variant: str = "original-runtime",
    ui_observations: list[dict[str, Any]] | None = None,
    process_observations: list[dict[str, Any]] | None = None,
    capture_context: dict[str, Any] | None = None,
    config_body_artifacts: list[dict[str, Any]] | None = None,
    addressing_events: list[dict[str, Any]] | None = None,
) -> str:
    """把运行时端点写成 out/runtime_report.json（复用 report.json 的序列化）。

    complete=False（抓包失败/中断）时在 payload 标 capture_complete=False + note，
    使报告自身能表明它产自一次不完整的抓包，而非静默以正常结果示人。

    C5b：``messages`` 为抽出的 {data,timestamp} 信封报文体（请求/响应），供 merge 阶段
    据静态配方自动解密；默认空数组（向后兼容，旧消费方忽略即可）。

    P0：``crypto_events`` 为运行时密钥 hook 抓到的活体 crypto 事件（key/iv/明文等），供
    merge 阶段反推「实测配方」优先解密信封；默认空数组（向后兼容）。

    P0-a：``runtime_variant`` 标明本轮抓包是否注入了行为修改 shim——``original-runtime``＝未注入
    （观测即样本自发行为，走既有 observed-contact/complete 链）；``modified-runtime``＝注入了反检测/
    root 隐藏/Build 伪造 shim，观测**被我方诱导**（下游据此封顶 PARTIAL、不授"确认接触"徽标）。
    缺省 original-runtime（fail-safe：不因缺省把诱导轮误标成干净轮）。
    返回报告路径；写出失败记日志返回空串（不抛）。
    """
    report_file = out_path / "runtime_report.json"
    capture_values = capture_context or {}
    context_keys = ("script_sha256", "package", "pid", "uid", "round", "pass_tag", "sample_sha256")
    context = {key: capture_values.get(key) for key in context_keys}

    def _event_rows(name: str, events: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for index, event in enumerate(events or []):
            row = dict(event)
            event_context = row.get("capture_context")
            if isinstance(event_context, dict):
                row_context = {key: event_context.get(key) for key in context_keys}
            else:
                row_context = {
                    "script_sha256": None,
                    "package": context.get("package"),
                    "pid": None,
                    "uid": None,
                    "round": context.get("round"),
                    "pass_tag": context.get("pass_tag"),
                    "sample_sha256": context.get("sample_sha256"),
                }
            row["capture_context"] = row_context
            gaps = row.get("capture_gaps")
            if not isinstance(gaps, list):
                gaps = []
            pid = row_context.get("pid")
            script_sha256 = row_context.get("script_sha256")
            if (
                type(pid) is not int
                or pid <= 0
                or not isinstance(script_sha256, str)
                or not re.fullmatch(r"[0-9a-f]{64}", script_sha256)
            ) and "process_binding_missing" not in gaps:
                gaps.append("process_binding_missing")
            if (
                row.get("body_capture_status") == "not_read_non_interference"
                and "request_body_not_read_non_interference" not in gaps
            ):
                gaps.append("request_body_not_read_non_interference")
            if (
                row.get("export_status") == "not_attempted_non_interference"
                and "database_export_not_attempted_non_interference" not in gaps
            ):
                gaps.append("database_export_not_attempted_non_interference")
            if gaps:
                row["capture_gaps"] = gaps
            row["event_provenance"] = {
                "completeness": "not_attested",
                "target_app_attribution_verified": False,
            }
            row["event_locator"] = {"json_pointer": f"/{name}/{index}"}
            rows.append(row)
        return rows

    payload = {
        "package_name": package,
        "source": "runtime",
        "capture_complete": complete,
        # P0-a：original-runtime（未注入行为修改 shim，观测＝样本自发行为）/ modified-runtime（注入了
        # 反检测 shim，观测被我方诱导）。缺省 original-runtime；始终输出（与其余字段同款）。
        "runtime_variant": runtime_variant,
        # P0-4：结构化采集信号（proxy_set/floor_started/floor_pulled/hook_ready/mitm_bytes/
        # endpoint_total/degraded），供下游/人工判这次抓包哪路成了、哪路降级，杜绝"假成功"。
        "capture_signals": dict(capture_signals or {}),
        # A1-3：抓包能力计划快照（mode / floor 底座就绪否 / 缺哪些增强 / 明文最强可达层），
        # 供 merge 拷进 report.meta['capture_capabilities']——机器可读的"这次抓包能到哪、为何没明文"。
        "capture_capabilities": dict(capture_capabilities or {}),
        # ③ 时间盒：采集因超总预算被缩短/中止 → True（下游据此知端点/事件可能不全）。
        "budget_exceeded": budget_exceeded,
        "endpoint_total": len(endpoints),
        "endpoints": [report_json._to_jsonable(ep) for ep in endpoints],
        "messages": list(messages or []),
        "crypto_events": _event_rows("crypto_events", crypto_events),
        "jsbridge_events": _event_rows("jsbridge_events", jsbridge_events),
        "sensitive_api_events": _event_rows("sensitive_api_events", sensitive_api_events),
        "antidetect_events": _event_rows("antidetect_events", antidetect_events),
        "credential_events": _event_rows("credential_events", credential_events),
        "sqlcipher_events": _event_rows("sqlcipher_events", sqlcipher_events),
        # 第二波：剪贴板链上地址（★ 隐私护栏：只含抽出的地址，绝不含剪贴板全文）。
        "clipboard_events": _event_rows("clipboard_events", clipboard_events),
        # 第二波（最后）：无障碍远控（目标银行/支付包名清单 + 远控手势 + 屏幕录制）。
        # ★ launch-only 抓不到，多数需引导式人工动态——多数情况下为空数组，属预期。
        "remote_control_events": _event_rows("remote_control_events", remote_control_events),
        "ui_observations": list(ui_observations or []),
    }
    if process_observations is not None:
        payload["process_observations"] = list(process_observations)
    if config_body_artifacts is not None:
        payload["config_body_artifacts"] = sorted(config_body_artifacts, key=lambda row: str(row.get("event_id", "")))
    if addressing_events is not None:
        payload["addressing_events"] = sorted(addressing_events, key=lambda row: json.dumps(row, sort_keys=True))
    if config_body_artifacts is not None or addressing_events is not None:
        payload["capture_context"] = context
    if not complete:
        payload["note"] = "抓包未完整（代理未起或编排中断），运行时端点可能不全。"
    try:
        import json as _json

        report_file.write_text(
            _json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except Exception:
        logger.exception("[capture] 写出 runtime_report.json 失败：%s", report_file)
        return ""
    logger.info("[capture] 已写出运行时报告：%s", report_file)
    return str(report_file)
