"""底层 pcap：设备侧 tcpdump 推送 / 启停、netstate 快照与 pcap 有效性校验（自 ``fxapk.dynamic.capture`` 拆出）。"""

from __future__ import annotations

import importlib
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from fxapk.core import tools
from fxapk.dynamic import (
    provision,
)
from fxapk.dynamic._capture_procs import _path_is_ascii as _path_is_ascii
from typing import TYPE_CHECKING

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
        route = _facade()._adb_capture(["shell", "ip", "route", "get", "8.8.8.8"], serial) or ""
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
        wifi = _facade()._adb_capture(["shell", "dumpsys", "wifi"], serial) or ""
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
    for p in _facade()._TCPDUMP_KNOWN_PATHS:
        if provision._adb_root_shell(f"test -x {p}", serial):
            return p
    return None


def _push_tcpdump(serial: str | None) -> str | None:
    """设备无 tcpdump 时，push 用户经 ``FXAPK_TCPDUMP_BIN`` 指定的二进制（须与设备 ABI 匹配）+ chmod。

    返回设备上可执行路径或 None（未配置 env / 文件不存在 / push / chmod 失败 → None，优雅降级）。绝不抛。
    仿 ``provision`` 的 frida-server 部署：``adb push`` + ``_adb_root_shell chmod 755``。
    """
    try:
        src = os.environ.get(_facade()._TCPDUMP_ENV)
        if not src or not Path(src).is_file():
            return None
        if not _facade()._adb(["push", src, _facade()._TCPDUMP_REMOTE], serial):
            logger.warning("[capture] floor：push tcpdump 失败（设备离线 / 路径不可写？）")
            return None
        if not provision._adb_root_shell(f"chmod 755 {_facade()._TCPDUMP_REMOTE}", serial):
            logger.warning("[capture] floor：chmod tcpdump 失败（设备未 root？）")
            return None
        logger.info("[capture] floor：已 push tcpdump → %s（来源 %s）", _facade()._TCPDUMP_REMOTE, src)
        return _facade()._TCPDUMP_REMOTE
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
    if _facade()._validate_pass_tag(pass_tag) is None:
        logger.warning("[capture] floor：非法 pass_tag=%r，拒绝启动", pass_tag)
        return None
    remote_pcap = f"{_facade()._FLOOR_REMOTE_PCAP}.{pass_tag}" if pass_tag else _facade()._FLOOR_REMOTE_PCAP
    remote_pid = f"{_facade()._FLOOR_PID_PATH}.{pass_tag}" if pass_tag else _facade()._FLOOR_PID_PATH
    try:
        if not tools.adb_path():
            return None
        tcpdump = _facade()._find_device_tcpdump(serial) or _facade()._push_tcpdump(serial)
        if not tcpdump:
            logger.info(
                "[capture] floor：设备无 tcpdump 且未提供可 push 的二进制（设 %s），带外 pcap 不可用（降级）",
                _facade()._TCPDUMP_ENV,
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
        _facade()._wait(_facade()._FLOOR_FLUSH_GRACE)  # 给 flush + 落盘一点时间
        # 停抓后再快照网络态，与开抓基线比对 → 漂移则本轮 pcap 可能掺入非目标网络流量（落 sidecar）。
        _write_floor_netstate(out_path, handle.net_start, _snapshot_netstate(serial))
        # 2) adb pull 到**唯一临时文件**：要求 _adb 返回成功【且】临时文件 magic/size 有效——
        #    ★防旧证据误判（P0-3 复审）：若直接拉到固定 floor.pcap，本轮 pull 失败不覆盖旧文件时，
        #    旧 floor.pcap 会被当本轮成功、随后误删本轮远端证据。临时文件+校验通过才原子替换。
        local = out_path / _facade()._FLOOR_LOCAL_NAME
        tmp = out_path / (_facade()._FLOOR_LOCAL_NAME + ".tmp")
        try:
            tmp.unlink(missing_ok=True)  # 清掉上一轮可能残留的临时文件
        except OSError:
            logger.debug("[capture] floor：清临时文件失败（忽略）", exc_info=True)
        pulled_ok = _facade()._adb_pull_to(handle.remote_path, tmp, serial) and _floor_pcap_valid(tmp)
        if not pulled_ok:  # 首拉失败/无效 → chmod 644 兜底再拉（root tcpdump 写的文件常 0600 拉不动）
            provision._adb_root_shell(f"chmod 644 {handle.remote_path} 2>/dev/null", serial)
            pulled_ok = _facade()._adb_pull_to(handle.remote_path, tmp, serial) and _floor_pcap_valid(tmp)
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
