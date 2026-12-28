"""fxapk.dynamic._capture_tshark — tshark 可选深度后端（自 ``fxapk.dynamic.capture`` 拆出）。"""

from __future__ import annotations

import importlib
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fxapk.core.models import Endpoint
from fxapk.dynamic import pcap_ingest

if TYPE_CHECKING:
    import fxapk.dynamic.capture as _facade_module

logger = logging.getLogger("fxapk.dynamic.capture")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.capture``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.capture``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.capture")


def _run_tshark_backends(
    *,
    floor_pcap: Path | None,
    ecapture_pcapng: Path | None,
    endpoints: list[Endpoint],
    mitm_endpoints: list[Endpoint],
    playbook: list[str],
    out_path: Path,
    raw_floor_summary: pcap_ingest.PcapSummary | None,
    ec_summary: pcap_ingest.PcapSummary | None,
    credential_events: list[dict[str, Any]],
    artifacts: list[str],
) -> None:
    """tshark 可选深度后端：明文 HTTP 与 NSS TLS Key Log 解密（自 ``_capture`` 原样搬出）。"""
    # tshark 可选深度后端：明文 HTTP（Host/URL）——pcap_ingest 只抽 IP/SNI/DNS、不解 HTTP，样本常用
    # 明文 HTTP 下发配置/上报；tshark 在 PATH 时深抽接入域名并入端点。tshark 缺/失败静默降级、绝不影响主流程。
    pcap_candidates = [p for p in (floor_pcap, ecapture_pcapng) if p is not None and p.is_file()]
    if pcap_candidates:
        try:
            from fxapk.dynamic import tshark_backend

            if tshark_backend.has_tshark():
                http_noise = _facade()._load_noise_patterns()  # tshark 路径同样过噪音名单（复审 #1：captive-portal/遥测污染）
                seen_http = {ep.value for ep in endpoints}
                http_added_total = 0
                for cand_pcap in pcap_candidates:
                    http_eps = tshark_backend.to_endpoints(tshark_backend.extract_http(str(cand_pcap)))
                    for ep in http_eps:
                        if ep.value not in seen_http and not _facade()._is_noise_host(ep.value, http_noise):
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
        keylog = out_path / _facade()._TLS_KEYLOG_NAME
        if keylog.is_file():
            try:
                from fxapk.dynamic import tshark_backend

                if tshark_backend.has_tshark():
                    by_val = {ep.value: ep for ep in endpoints}
                    dec_noise = _facade()._load_noise_patterns()
                    dec_added_total = 0
                    cred_added = 0
                    committed_cred_obs: dict[str, list[tuple[float, tuple[float, float] | None]]] = {}
                    cred_windows: dict[Path, tuple[float, float] | None] = {}
                    if floor_pcap is not None:
                        cred_windows[floor_pcap] = _facade()._summary_time_window(raw_floor_summary)
                    if ecapture_pcapng is not None:
                        cred_windows[ecapture_pcapng] = _facade()._summary_time_window(ec_summary)
                    for cand_pcap in pcap_candidates:
                        dec_eps = tshark_backend.decrypted_to_endpoints(
                            tshark_backend.extract_decrypted_http(str(cand_pcap), str(keylog))
                        )
                        for ep in dec_eps:
                            if _facade()._is_noise_host(ep.value, dec_noise):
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
                        cred_added += _facade()._collect_decrypted_credentials(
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
