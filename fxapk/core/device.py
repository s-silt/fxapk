"""动态能力探测助手：设备 / Frida / mitmproxy 是否可用。

设计铁律：
- 纯 subprocess + tools.safe_which，全部 try/except + logging + 超时，**绝不抛异常**，
  探测不到一律返回安全默认值（False / 空列表）。
- 本模块**不得 import fxapk.core.registry**（registry 反过来 import 本模块，避免循环导入）。

供 registry.detect_capabilities 与 fxapk.dynamic（unpack/capture）模块共用。
"""

from __future__ import annotations

import logging
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fxapk.core import tools

logger = logging.getLogger(__name__)

# adb / frida 子命令的默认超时（秒）。设备无响应时不应卡死主流程。
_DEFAULT_TIMEOUT = 5.0
# `adb start-server` 冷启 / 版本不匹配重启较慢，给足超时（无设备也只是起 server，不卡等）。
_START_SERVER_TIMEOUT = 20.0
# `adb devices` 枚举超时：略宽于默认，吸收 server 刚就绪后的 USB 扫描尾延迟。
_DEVICES_TIMEOUT = 10.0
# `adb connect` 单端口超时（秒）：localhost 关闭端口 TCP RST 瞬间拒绝，给个小上界兜底。
_CONNECT_TIMEOUT = 3.0

# 常见 Android 模拟器的 adb 端口（adb server 重启后不在标准 5555-5585 扫描范围的需显式
# connect，否则设备掉线、命令 exit 1）。MuMu 12=16384 是最常见的坑。best-effort 连接：
# 已连/关闭端口都瞬间返回，不显著拖慢。
_EMULATOR_ADB_ENDPOINTS: tuple[str, ...] = (
    "127.0.0.1:16384",  # MuMu 12
    "127.0.0.1:7555",   # MuMu 6 / X
    "127.0.0.1:5555",   # 通用模拟器 / LDPlayer / MuMu Pro(macOS)
    "127.0.0.1:62001",  # 夜神 Nox
    "127.0.0.1:21503",  # 逍遥 Memu
)

# 合法 Android 包名形态：仅字母/数字/下划线/点。
_PACKAGE_RE = re.compile(r"^[A-Za-z0-9_.]+$")

_FRIDA_SERVER_REMOTE = "/data/local/tmp/frida-server"
_FRIDA_ATTACH_TIMEOUT = 5
_FRIDA_HELPER_SECONDS = 30


@dataclass(frozen=True)
class FridaServerProcess:
    """已确认由 fxapk 部署路径启动的 frida-server 进程。"""

    pid: int
    uid: int
    version: str


@dataclass(frozen=True)
class FridaServerProbe:
    """动态注入就绪探测结果。"""

    ok: bool
    detail: str
    pid: int = 0
    version: str = ""


#: 网络地址取得方式。``unknown`` = 读不出来，**不等于**有问题。
NET_ASSIGN_DHCP = "dhcp"
NET_ASSIGN_STATIC = "static"
NET_ASSIGN_UNKNOWN = "unknown"


@dataclass(frozen=True)
class DeviceNetworkState:
    """设备联网状态的只读快照。

    存在的理由：真机上「脱壳后全机断网」曾被当成样本反 Frida，实测根因却是 Wi-Fi 用了
    静态地址、Android 网络验证失败并临时拉黑 BSSID —— 与 Frida 无关。要区分这两者，
    唯一办法是在动作**之前**也测一次：基线本来就坏的，事后再坏也不能算到 Frida 头上。

    ``healthy`` 为 None 表示判不出来（设备不支持 dumpsys、解析失败等），
    调用方必须把它当"未知"而不是"有问题"。
    """

    connected: bool | None = None      # 有当前网络与默认路由
    validated: bool | None = None      # Android 认为该网络已通过联网验证
    assignment: str = NET_ASSIGN_UNKNOWN
    ipv4: str = ""
    detail: str = ""

    @property
    def healthy(self) -> bool | None:
        """网络是否健康。判不出来返回 None —— 绝不把"读不到"说成"坏了"。"""
        if self.connected is False:
            return False
        if self.validated is False:
            return False
        if self.connected is None and self.validated is None:
            return None
        return True


def is_valid_package(package: str) -> bool:
    """包名是否形态合法（仅字母/数字/下划线/点）。

    防御性校验：包名源自样本 manifest（attacker 可控输入）。下发 frida/adb 全走 argv 列表
    （无 shell、无经典注入），但仍校验形态以挡住异常字符（空格 / ``;&$`/`` 等），符合
    "样本输入不可信"的威胁模型——畸形包名直接拒绝，不下发到设备。
    """
    return bool(package) and _PACKAGE_RE.match(package) is not None


def _run(
    args: list[str], timeout: float = _DEFAULT_TIMEOUT, *, log_args: list[str] | None = None,
) -> subprocess.CompletedProcess | None:
    """运行外部命令并捕获输出。任何失败（缺命令/超时/非零退出/异常）返回 None，绝不抛。

    ``adb`` 走 tools.adb_path()（frozen 用同目录随包 adb.exe，源码用 PATH）；
    其它命令走 tools.safe_which（cwd 投放防护，同 adb 口径）。
    """
    if not args:
        exe = None
    elif args[0] == "adb":
        exe = tools.adb_path() or None
    else:
        exe = tools.safe_which(args[0])
    if exe is None:
        logger.debug("命令不在 PATH，跳过：%s", args[0] if args else "(空)")
        return None
    try:
        return subprocess.run(
            [exe, *args[1:]],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("命令超时（%ss）：%s", timeout, " ".join(log_args if log_args is not None else args))
        return None
    except Exception as exc:
        if log_args is not None:
            # Subprocess exceptions can carry the original argv in their traceback/message.
            logger.warning("命令执行异常（%s）：%s", type(exc).__name__, " ".join(log_args))
        else:
            logger.exception("命令执行异常：%s", " ".join(args))
        return None


# ---------------------------------------------------------------------------
# 设备（adb）
# ---------------------------------------------------------------------------


def ensure_adb_server() -> None:
    """同步确保 adb server 已启动并就绪（绝不抛）。

    为什么需要（真机实测 bug）：本工具结束时 ``kill-server`` 不留残留 → 每次 adb 操作
    多遇**冷 server**；且系统若另有不同版本 adb，会触发 server 版本不匹配的 kill+重启。
    这些都让紧接着的 ``adb devices`` 赶上 server 冷启/重启 → **空表，误判「无设备」**
    （而 ``adb shell`` 等后续命令因 server 已被前一条拉热而正常 → 出现「root/ABI/frida
    全 OK 但『在线设备』FAIL」的矛盾）。先同步 ``adb start-server``（给足超时）把 server
    拉起 / 版本重启完成，后续枚举才可靠。无设备时 start-server 也只是起 server，不卡等设备。

    并对常见模拟器 adb 端口做 best-effort ``adb connect``：MuMu 12（端口 16384）等模拟器
    挂在标准 5555-5585 扫描范围外，server 重启后不会被自动重连 → 设备掉线、命令 exit 1
    （MuMu 实测：手动 ``adb connect 127.0.0.1:16384`` 后一切恢复）。连一遍把它们拉回来
    （已连/关闭端口都瞬间返回，不显著拖慢）。
    """
    _run(["adb", "start-server"], timeout=_START_SERVER_TIMEOUT)
    # 已能看到在线设备 → 不再 connect：对已可见的 MuMu 重复 connect 会加一条重复 transport，
    # 导致后续无 -s 命令报 "more than one device" → getprop/push/ps 一连串 exit 1（实测坑）。
    # 仅在看不到设备时（server 重启后 MuMu 16384 掉线）才逐个 best-effort connect，**一连上即停**
    # （避免多端口同时连同一设备造成重复入口）。
    if _online_serials_quiet():
        return
    for endpoint in _EMULATOR_ADB_ENDPOINTS:
        _run(["adb", "connect", endpoint], timeout=_CONNECT_TIMEOUT)
        if _online_serials_quiet():
            return


def _parse_online_serials(stdout: str) -> list[str]:
    """从 `adb devices` 输出解析 **device 状态** 的序列号（忽略 offline/unauthorized）。不抛。"""
    serials: list[str] = []
    try:
        for raw in stdout.splitlines()[1:]:  # 首行是 "List of devices attached"
            line = raw.strip()
            if not line or "\t" not in line:
                continue
            serial, state = line.split("\t", 1)
            if serial.strip() and state.strip() == "device":
                serials.append(serial.strip())
    except Exception:
        logger.exception("解析 adb devices 输出失败")
        return []
    return serials


def _online_serials_quiet() -> list[str]:
    """跑一次 `adb devices` 解析在线序列号（**不经 ensure_adb_server，避免递归**）。失败 → []。"""
    proc = _run(["adb", "devices"], timeout=_DEVICES_TIMEOUT)
    if proc is None or proc.returncode != 0:
        return []
    return _parse_online_serials(proc.stdout)


def adb_devices() -> list[str]:
    """解析 `adb devices`，返回**在线**设备序列号列表（状态为 device 的行）。

    先 :func:`ensure_adb_server` 把 server 拉热 / 把掉线模拟器 connect 回来，避免冷启竞态空表。
    adb 缺失 / 未启动 / 解析失败 → 返回空列表（不抛）。
    """
    ensure_adb_server()
    proc = _run(["adb", "devices"], timeout=_DEVICES_TIMEOUT)
    if proc is None or proc.returncode != 0:
        if proc is not None:
            logger.debug("adb devices 非零退出：%s", proc.returncode)
        return []
    return _parse_online_serials(proc.stdout)


def has_device() -> bool:
    """是否有至少一台在线 adb 设备。"""
    return bool(adb_devices())


def _is_localhost_serial(serial: str) -> bool:
    """serial 是否为 localhost tcp transport（127.0.0.1:* / localhost:*）。"""
    s = serial.strip().lower()
    return s.startswith("127.0.0.1") or s.startswith("localhost")


def select_target_serial() -> str | None:
    """从在线设备里**钉定单台**目标 serial，下游一律带 ``-s <serial>`` / frida ``-D <serial>``。

    真机实测 P0 根因：模拟器（MuMu/夜神/雷电）常被 adb 列成**多条 transport**（如
    ``emulator-5554`` + ``127.0.0.1:7555`` 实为同一台），尤其 ``adb root`` 触发重连后。
    若下游 adb/frida 命令不指定设备 → ``more than one device/emulator`` → 代理/CA/reverse/
    getprop/frida 部署一连串 exit 1 → 脱壳/抓包全挂。本函数据此钉定一个 serial（**单设备
    假设**：fxapk 一次只调证一台），消解歧义。

    选择优先级（同一台的多条目里挑最稳的那条；多台真机里挑一台）：
      1. ``emulator-*`` 开头：模拟器原生 transport，比 tcp ``connect`` 上来的条目更稳。
      2. 非 ``127.0.0.1``/``localhost`` 的 USB 真机 serial。
      3. 兜底：排序后第一个（确定性，避免每次跑选到不同条目）。

    Returns:
        0 个在线 → None（下游 serial=None：照旧不带 -s、frida 用 -U，**完全向后兼容**）；
        1 个 → 它（不告警，单设备本就是常态）；
        多个 → 按上述优先级选定一个并 **log warning**（提示其余被忽略）。绝不抛。
    """
    serials = adb_devices()
    if not serials:
        return None
    if len(serials) == 1:
        return serials[0]

    ordered = sorted(serials)  # 确定性排序，作为兜底与组内稳定次序
    emulators = [s for s in ordered if s.startswith("emulator-")]
    usb_reals = [s for s in ordered if not s.startswith("emulator-") and not _is_localhost_serial(s)]
    if emulators:
        chosen = emulators[0]
    elif usb_reals:
        chosen = usb_reals[0]
    else:
        chosen = ordered[0]

    logger.warning(
        "检测到多个 adb 设备/transport（可能是同一模拟器的多条目）：%s；"
        "已钉定 %s，其余忽略（fxapk 单设备假设）",
        ", ".join(serials),
        chosen,
    )
    return chosen


def frida_spawn_hint(output: str) -> str:
    """frida spawn 失败输出 → 按具体特征返回可操作中文提示（区分两类常见根因）；无匹配 → 空串。

    - ``unable to find application``：目标 app **未安装**在设备上（``frida -f <包名>`` 要 spawn
      的是已安装的 app）。auto 会自动 ``adb install``；手动则装好再试。
    - ``need Gadget`` / ``jailed``：**frida-server 未以 root 运行**（su 型设备上非 root 实例
      先占了端口）；frida-ps 能列进程（故 doctor 误判 OK），但 spawn 注入必须 root。

    注意：不匹配过宽的 "failed to spawn"（它对上述两类都出现，无法区分根因）。
    """
    if not output:
        return ""
    low = output.lower()
    if "unable to find application" in low:
        return (
            "（目标 app 未安装在设备上：frida -f <包名> 要 spawn 的是已安装的 app。"
            "fxapk auto 现会自动 adb install；手动则 `adb install -r <apk>` 装好后重试）"
        )
    if "need gadget" in low or "jailed" in low:
        return (
            "（疑似 frida-server 未以 root 运行：spawn 注入必须 root frida-server。"
            "请先 `adb shell su -c 'pkill frida-server'` 杀掉非 root 实例再重跑"
            "（fxapk 会以 root 重启），或手动 "
            "`adb shell su -c '/data/local/tmp/frida-server >/dev/null 2>&1 &'`）"
        )
    return ""


# ---------------------------------------------------------------------------
# 工具是否安装（PATH 探测）
# ---------------------------------------------------------------------------


def has_frida() -> bool:
    """frida CLI 是否可用（frozen 看内置 frida_tools；源码看 PATH）。"""
    return tools.has_frida()


def has_frida_dexdump() -> bool:
    """frida-dexdump 是否可用（frozen 看内置 frida_dexdump；源码看 PATH）。"""
    return tools.has_frida_dexdump()


def has_mitmproxy() -> bool:
    """mitmproxy（或 mitmdump）是否可用（frozen 看内置 mitmproxy；源码看 PATH）。"""
    return tools.has_mitmproxy()


# ---------------------------------------------------------------------------
# frida-server 运行状态（best-effort）
# ---------------------------------------------------------------------------


def frida_ps_reachable(serial: str | None = None) -> bool:
    """``frida-ps -U``/``-D <serial>`` 能连上设备 frida-server（exit 0）→ 确认在跑且可达。

    比 ``adb shell ps`` 的进程名启发式**更可靠**：进程名可能被截断/改名导致 ps 漏判
    （正是 doctor --no-fix 曾误报「未运行」、以及 unpack/capture 误判「缺 frida-server」
    的根因）。frozen 时经 ``tools.frida_invocation`` 自调用内置 frida-ps；缺工具/异常 → False。
    """
    inv = tools.frida_invocation("frida-ps")
    if not inv:
        return False
    args = [*inv, "-D", serial] if serial else [*inv, "-U"]
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_DEFAULT_TIMEOUT,
            check=False,
        )
    except Exception:
        logger.debug("frida-ps 探测异常（按未连接处理）", exc_info=True)
        return False
    return proc.returncode == 0


def frida_server_is_root(serial: str | None = None) -> bool:
    """frida-server 是否**确认**以 root 运行（spawn 注入必须 root，否则 frida 判设备 jailed）。

    解析 ``adb shell ps`` 里 frida-server 行的 USER 列。**严格**：仅当明确解析到 root 属主
    才返回 True；ps 失败 / 找不到 frida-server 行（进程名被截断改名、MuMu 等 ps 格式不认）/
    非 root 属主 / 解析异常 —— 一律返回 **False**（= 未确认 root）。

    为什么严格而非保守：调用方（ensure_frida_server）据此决定「是否需要以 root 重启」。
    若保守判 True，MuMu 上 ps 看不到 frida-server 行就会误判已 root、跳过重启 → 非 root 实例
    一直 spawn 失败（jailed）。严格判 False 则触发 su -c 重启；用 su -c 起的即 root，重启后
    用 ``frida_server_running``（frida-ps 可达）验证即可——代价仅是「确认不了 root 时多重启
    一次」，对 su 可用的设备无害。
    """
    args = ["adb"]
    if serial:
        args += ["-s", serial]
    args += ["shell", "ps", "-A"]
    proc = _run(args)
    if proc is None or proc.returncode != 0:
        fallback = ["adb"]
        if serial:
            fallback += ["-s", serial]
        fallback += ["shell", "ps"]
        proc = _run(fallback)
    if proc is None or proc.returncode != 0:
        return False  # 探测不到 → 未确认 root
    try:
        for line in proc.stdout.splitlines():
            if "frida-server" not in line and "frida_server" not in line:
                continue
            parts = line.split()
            if not parts:
                continue
            # ps -A（toybox）首列为 USER；明确 root → True，其它属主 → False。
            return parts[0].strip().lower() == "root"
    except Exception:
        logger.exception("解析 ps 判定 frida-server 属主失败")
        return False
    return False  # 没找到 frida-server 行（进程改名/ps 不认）→ 未确认 root → 触发以 root 重启


def _shq(cmd: str) -> str:
    """POSIX 单引号包裹整条命令，使其经 adb shell 重拼 + 设备 shell 再分词后作为**单个参数**交给 ``su -c``。

    否则 ``su -c ls -l /proc/... 2>/dev/null`` 里的 ``-l`` / 路径 / 重定向会被 su 本身当成自己的选项/用户名
    （严格 su：Superuser.apk/KingUser）。与 provision._shq 同口径（device 为 core 层、不能反向 import dynamic）。
    """
    return "'" + cmd.replace("'", "'\\''") + "'"


#: 统一 root shell 执行形态优先级：adbd uid=0 → su 0 sh -c → su -c → su 0 -c → su root sh -c。
ROOT_SU_MODES: tuple[str, ...] = ("adbd", "su_0_sh", "su_c", "su_0_c", "su_root_sh")


def root_shell_command(cmd: str, mode: str) -> str:
    """按指定 root 形态组装传给 ``adb shell`` 的单条远端命令串。"""
    q = _shq(cmd)
    if mode == "adbd":
        return cmd
    if mode == "su_0_sh":
        return f"su 0 sh -c {q}"
    if mode == "su_c":
        return f"su -c {q}"
    if mode == "su_0_c":
        return f"su 0 -c {q}"
    if mode == "su_root_sh":
        return f"su root sh -c {q}"
    raise ValueError(f"unsupported root su mode: {mode!r}")


def _proc_has_uid0(proc: object) -> bool:
    if proc is None:
        return False
    if getattr(proc, "returncode", 1) != 0:
        return False
    out = (getattr(proc, "stdout", "") or "") + " " + (getattr(proc, "stderr", "") or "")
    return "uid=0" in out


def probe_root_su_mode(
    serial: str | None = None,
    *,
    runner: Callable[..., Any] | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
) -> str | None:
    """统一探测设备可用 root 执行形态，按 ``adbd -> su 0 sh -c -> su -c -> su 0 -c -> su root sh -c`` 顺序。

    仅在命令退出码为 0 且输出确含 ``uid=0`` 时认定该形态可用。绝不抛；全部失败返回 None。
    """
    base = ["adb"] + (["-s", serial] if serial else []) + ["shell"]
    exec_fn = runner if runner is not None else _run
    for mode in ROOT_SU_MODES:
        remote = root_shell_command("id", mode)
        try:
            proc = exec_fn(base + [remote], timeout=timeout) if runner is None else exec_fn(base + [remote])
        except Exception:
            logger.debug("[device] 探测 root 形态 %s 异常", mode, exc_info=True)
            continue
        if _proc_has_uid0(proc):
            return mode
    return None


def adb_root_shell(
    cmd: str,
    serial: str | None = None,
    *,
    timeout: float = 10.0,
    mode: str | None = None,
) -> subprocess.CompletedProcess | None:
    """统一以 root 执行设备 shell 命令。

    按 ``adbd uid=0 -> su 0 sh -c -> su -c -> su 0 -c -> su root sh -c`` 探测并执行；
    未探测到可用 root 形态时 fail-closed 返回 None（不退化为非 root 静默执行）。绝不抛。
    """
    if not isinstance(cmd, str) or not cmd.strip():
        return None
    chosen = mode if mode in ROOT_SU_MODES else probe_root_su_mode(serial, timeout=min(timeout, _DEFAULT_TIMEOUT))
    if chosen is None:
        return None
    base = ["adb"] + (["-s", serial] if serial else []) + ["shell"]
    return _run(base + [root_shell_command(cmd, chosen)], timeout=timeout)


def _adb_root_command(command: str, serial: str | None = None) -> subprocess.CompletedProcess | None:
    """以 root 跑一条设备命令并返回 CompletedProcess。

    先试 ``su -c '<cmd>'``（单引号整条包裹防 flags 外泄），若 su 缺失或失败无有效输出，
    依次回退直接 ``adb shell <cmd>``（adbd uid=0 设备）及其余统一 su 形态（``su 0 sh -c`` /
    ``su 0 -c`` / ``su root sh -c``）。
    """
    base = ["adb"] + (["-s", serial] if serial else []) + ["shell"]
    proc = _run(base + ["su", "-c", _shq(command)])
    if proc is not None and (proc.returncode == 0 or (proc.stdout or "").strip()):
        return proc
    direct = _run(base + [command])
    if direct is not None and (direct.returncode == 0 or (direct.stdout or "").strip()):
        return direct
    for mode in ("su_0_sh", "su_0_c", "su_root_sh"):
        alt = _run(base + [root_shell_command(command, mode)])
        if alt is not None and (alt.returncode == 0 or (alt.stdout or "").strip()):
            return alt
    return proc if proc is not None else direct


def resolve_package_uids(
    package: str,
    serial: str | None = None,
    *,
    pid: int | None = None,
) -> tuple[str, ...]:
    """解析目标包在设备上的全部有效 Android UID（支持主用户、工作资料 user 10+、MIUI 双开 user 999）。

    汇总三路来源（按优先顺序去重保序，绝不抛）：
      1. 活体 ``/proc/<pid>/status`` 的 ``Uid:`` 首列（显式 ``pid`` 及 ``pidof <package>``）。
      2. ``pm list packages -U --user all`` 的 ``package:<pkg> uid:<uid>``。
      3. ``dumpsys package <pkg>`` 的 ``userId=`` / ``appId=`` 结合 ``User <id>:`` 计算 ``user_id * 100000 + app_id``。
    """
    if not is_valid_package(package):
        return ()

    found: list[str] = []
    seen: set[str] = set()

    def _record_uid(raw: str) -> None:
        token = raw.strip()
        if token.isdigit() and token not in seen:
            seen.add(token)
            found.append(token)

    base = ["adb"] + (["-s", serial] if serial else []) + ["shell"]
    root_mode = probe_root_su_mode(serial)

    def _run_best_effort(cmd: str) -> str:
        proc: subprocess.CompletedProcess | None = None
        if root_mode is not None:
            proc = adb_root_shell(cmd, serial, timeout=_DEFAULT_TIMEOUT, mode=root_mode)
        if proc is None or (proc.returncode != 0 and not (proc.stdout or "").strip()):
            proc = _run(base + [cmd], timeout=_DEFAULT_TIMEOUT)
        if proc is None:
            return ""
        return proc.stdout or ""

    # 1) 活体 /proc/<pid>/status
    candidate_pids: list[int] = []
    if type(pid) is int and pid > 0:
        candidate_pids.append(pid)
    pidof_out = _run_best_effort(f"pidof {package}")
    for tok in pidof_out.split():
        if tok.isdigit():
            val = int(tok)
            if val > 0 and val not in candidate_pids:
                candidate_pids.append(val)
    for target_pid in candidate_pids[:8]:
        status_out = _run_best_effort(f"cat /proc/{target_pid}/status")
        uid_m = re.search(r"^Uid:\s*(\d+)", status_out, re.MULTILINE)
        if uid_m is not None:
            _record_uid(uid_m.group(1))

    # 2) pm list packages -U --user all
    pm_out = _run_best_effort("pm list packages -U --user all")
    if pm_out:
        pm_re = re.compile(rf"^package:{re.escape(package)}\s+uid:([0-9,]+)\b", re.MULTILINE)
        for m in pm_re.finditer(pm_out):
            for part in m.group(1).split(","):
                _record_uid(part)

    # 3) dumpsys package <package>：userId / appId + 多用户 User <N>:（含 MIUI 999 / 工作资料 10+）
    dumpsys_out = _run_best_effort(f"dumpsys package {package}")
    if dumpsys_out:
        app_ids: list[int] = []
        for m in re.finditer(r"\b(?:userId|appId)=(\d+)\b", dumpsys_out):
            uid_str = m.group(1)
            _record_uid(uid_str)
            val = int(uid_str)
            app_id = val % 100000
            if app_id > 0 and app_id not in app_ids:
                app_ids.append(app_id)
        if app_ids:
            user_matches = list(re.finditer(r"^\s*User\s+(\d+):", dumpsys_out, re.MULTILINE))
            for idx, um in enumerate(user_matches):
                user_id = int(um.group(1))
                block_start = um.end()
                block_end = user_matches[idx + 1].start() if idx + 1 < len(user_matches) else len(dumpsys_out)
                block = dumpsys_out[block_start:block_end]
                if re.search(r"\binstalled=false\b", block):
                    continue
                for app_id in app_ids:
                    _record_uid(str(user_id * 100000 + app_id))

    return tuple(found)


#: 默认路由的判据（``ip route show table all`` 输出里）。
_DEFAULT_ROUTE_RE = re.compile(r"^\s*default\s+via\s+", re.MULTILINE)
#: 输出确实像一张路由表（含 ``dev <iface>`` 或 ``via <ip>``）。
#: ★没有这道校验，adb 的错误输出（``error: no devices/emulators found``）会被当成
#:   "路由表里没有 default" → 判成断网。那正是本模块要避免的「把读不到当成坏了」。
_ROUTE_SHAPE_RE = re.compile(r"\bdev\s+\S+|\bvia\s+\d+\.\d+\.\d+\.\d+")
#: adb 侧的失败特征——出现即说明这次根本没读到设备。
_ADB_ERROR_RE = re.compile(
    r"no devices/emulators found|device .*not found|error:|adb:\s|不是内部或外部命令",
    re.IGNORECASE,
)
#: 设备 IPv4（排除回环与各类虚拟接口地址）。
_IPV4_ADDR_RE = re.compile(r"inet\s+(\d+\.\d+\.\d+\.\d+)/\d+")
#: Android 把当前网络标为已验证/未验证的痕迹（dumpsys connectivity）。
_VALIDATED_RE = re.compile(r"NET_CAPABILITY_VALIDATED", re.IGNORECASE)
_VALIDATION_FAILED_RE = re.compile(
    r"NETWORK_SELECTION_DISABLED_NO_INTERNET|REASON_NETWORK_VALIDATION_FAILURE"
    r"|NO_INTERNET_TEMPORARY",
    re.IGNORECASE,
)
#: Wi-Fi 是否用静态地址（dumpsys wifi）。静态本身**不判失败**，只作诊断信息。
_STATIC_IP_RE = re.compile(r"STATIC|ipAssignment\s*[:=]\s*STATIC", re.IGNORECASE)
_DHCP_IP_RE = re.compile(r"ipAssignment\s*[:=]\s*DHCP|DHCP\s+results", re.IGNORECASE)


def read_network_state(serial: str | None = None) -> DeviceNetworkState:
    """采集设备联网状态快照。**只读**：不改 Wi-Fi、代理、VPN、飞行模式，不重启任何东西。

    读不到就返回 unknown，绝不抛 —— 这是个诊断辅助，不该让它把主流程带崩。
    """
    def _run_shell(cmd: str) -> str:
        proc = _adb_root_command(cmd, serial)
        if proc is None:
            return ""
        return (proc.stdout or "") + "\n" + (getattr(proc, "stderr", "") or "")

    try:
        addr_out = _run_shell("ip -4 addr")
        route_out = _run_shell("ip route show table all")
        conn_out = _run_shell("dumpsys connectivity")
        wifi_out = _run_shell("dumpsys wifi")
    except Exception:  # noqa: BLE001 — 诊断项绝不抛
        logger.debug("[device] 采集网络状态失败", exc_info=True)
        return DeviceNetworkState(detail="采集失败，状态未知")

    def _usable(out: str) -> str:
        """adb 报错 / 空输出一律当作"没读到"，返回空串。"""
        if not out.strip() or _ADB_ERROR_RE.search(out):
            return ""
        return out

    addr_out, route_out = _usable(addr_out), _usable(route_out)
    conn_out, wifi_out = _usable(conn_out), _usable(wifi_out)

    if not any((addr_out, route_out, conn_out)):
        return DeviceNetworkState(detail="设备未响应网络状态查询，状态未知")

    ipv4 = ""
    for m in _IPV4_ADDR_RE.finditer(addr_out):
        cand = m.group(1)
        if not cand.startswith("127."):
            ipv4 = cand
            break

    connected: bool | None = None
    # ★只有当输出**确实是一张路由表**时，"没有 default" 才意味着断网。
    #   否则（adb 报错、命令不存在、输出被截断）一律 unknown。
    if route_out and _ROUTE_SHAPE_RE.search(route_out):
        connected = bool(_DEFAULT_ROUTE_RE.search(route_out))

    validated: bool | None = None
    if conn_out:
        if _VALIDATION_FAILED_RE.search(conn_out):
            validated = False
        elif _VALIDATED_RE.search(conn_out):
            validated = True

    assignment = NET_ASSIGN_UNKNOWN
    if wifi_out:
        if _DHCP_IP_RE.search(wifi_out):
            assignment = NET_ASSIGN_DHCP
        elif _STATIC_IP_RE.search(wifi_out):
            assignment = NET_ASSIGN_STATIC

    bits = [
        f"IPv4={ipv4 or '未知'}",
        f"默认路由={'有' if connected else ('无' if connected is False else '未知')}",
        f"网络验证={'通过' if validated else ('失败' if validated is False else '未知')}",
        f"地址方式={assignment}",
    ]
    return DeviceNetworkState(
        connected=connected,
        validated=validated,
        assignment=assignment,
        ipv4=ipv4,
        detail="；".join(bits),
    )


def _deployed_frida_server_process(serial: str | None = None) -> FridaServerProcess | None:
    """按 ``/proc/<pid>/exe`` 精确找 fxapk 部署的 server，并读取真实 UID/版本。"""
    proc = _adb_root_command("ls -l /proc/[0-9]*/exe 2>/dev/null", serial)
    # /proc 在枚举期间会有 PID 退出，toybox ls 因单个条目消失返回 1，但 stdout 中其余
    # 条目仍有效；这里只按可解析输出判断，不能因整体 returncode 丢掉真实 server。
    if proc is None or not proc.stdout:
        return None
    pids: list[int] = []
    for line in proc.stdout.splitlines():
        match = re.search(
            rf"/proc/(\d+)/exe\s+->\s+{re.escape(_FRIDA_SERVER_REMOTE)}(?:\s+\(deleted\))?$",
            line.strip(),
        )
        if match is not None:
            pids.append(int(match.group(1)))
    for pid in sorted(set(pids)):
        status = _adb_root_command(f"cat /proc/{pid}/status", serial)
        if status is None or status.returncode != 0:
            continue
        uid_match = re.search(r"^Uid:\s+(\d+)", status.stdout, re.MULTILINE)
        if uid_match is None:
            continue
        version_proc = _adb_root_command(f"/proc/{pid}/exe --version", serial)
        version_text = ""
        if version_proc is not None:
            text = (getattr(version_proc, "stdout", "") or "") + "\n" + (
                getattr(version_proc, "stderr", "") or ""
            )
            version_match = re.search(r"(\d+\.\d+\.\d+)", text)
            if version_match is not None:
                version_text = version_match.group(1)
        return FridaServerProcess(pid=pid, uid=int(uid_match.group(1)), version=version_text)
    return None


def _root_sleep_pids(serial: str | None = None) -> set[int]:
    proc = _adb_root_command("pidof sleep", serial)
    if proc is None or proc.returncode != 0:
        return set()
    root_pids: set[int] = set()
    for value in proc.stdout.split():
        if not value.isdigit():
            continue
        pid = int(value)
        status = _adb_root_command(f"cat /proc/{pid}/status", serial)
        if status is None or status.returncode != 0:
            continue
        if re.search(r"^Uid:\s+0\s", status.stdout, re.MULTILINE):
            root_pids.add(pid)
    return root_pids


def _start_root_attach_helper(
    serial: str | None = None,
) -> tuple[subprocess.Popen | None, int]:
    """启动一次性 root sleep，返回宿主 adb 进程和设备 PID。"""
    adb = tools.adb_path()
    if not adb:
        return None, 0
    before = _root_sleep_pids(serial)
    base_args = [adb] + (["-s", serial] if serial else []) + ["shell"]
    sleep_cmd = f"sleep {_FRIDA_HELPER_SECONDS}"

    def _try_spawn(remote_sleep: str) -> tuple[subprocess.Popen | None, int]:
        try:
            host = subprocess.Popen(
                base_args + [remote_sleep],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            logger.exception("启动 Frida attach 验收辅助进程失败")
            return None, 0
        for _ in range(20):
            new_pids = _root_sleep_pids(serial) - before
            if new_pids:
                return host, min(new_pids)
            if host.poll() is not None:
                break
            time.sleep(0.1)
        # ★复审 #1：未定位到 helper PID → best-effort 杀掉这期间新增的 root sleep（多为晚注册、没被 20 轮窗口
        #   抓到 PID 的本 helper），避免残留设备侧 root 进程（sleep 虽 30s 自愈，但不依赖自愈）。
        for leaked in _root_sleep_pids(serial) - before:
            _adb_root_command(f"kill -9 {leaked} 2>/dev/null || true", serial)
        try:
            host.terminate()
            host.wait(timeout=1.0)
        except Exception:
            logger.debug("清理未就绪的 Frida attach 辅助进程失败", exc_info=True)
        return None, 0

    # 先按最常见 su -c 启动（单次 Popen，不额外消耗探针）；若目标设备走 adbd uid=0 或 su 0 sh -c 等形态再切。
    host, pid = _try_spawn(root_shell_command(sleep_cmd, "su_c"))
    if host is not None and pid > 0:
        return host, pid
    detected_mode = probe_root_su_mode(serial)
    if detected_mode is not None and detected_mode != "su_c":
        return _try_spawn(root_shell_command(sleep_cmd, detected_mode))
    return None, 0


def _stop_root_attach_helper(host: object, pid: int, serial: str | None = None) -> None:
    if pid > 0:
        _adb_root_command(f"kill -9 {pid} 2>/dev/null || true", serial)
    if not isinstance(host, subprocess.Popen):
        return
    try:
        host.terminate()
        host.wait(timeout=1.0)
    except Exception:
        try:
            host.kill()
        except Exception:
            logger.debug("清理 Frida attach 辅助 adb 进程失败", exc_info=True)


def _frida_attach_smoke(serial: str | None = None) -> tuple[bool, str]:
    """对一次性 root 进程做真实 attach/detach；枚举进程不能替代这项验收。"""
    host, pid = _start_root_attach_helper(serial)
    if host is None or pid <= 0:
        return False, "无法启动 root 附加验收辅助进程"
    session = None
    try:
        import frida  # type: ignore[import-not-found]

        frida_device = (
            frida.get_device(serial, timeout=_FRIDA_ATTACH_TIMEOUT)
            if serial
            else frida.get_usb_device(timeout=_FRIDA_ATTACH_TIMEOUT)
        )
        session = frida_device.attach(pid)
        session.detach()
        session = None
        return True, ""
    except Exception as exc:
        logger.debug("Frida attach 验收失败", exc_info=True)
        return False, f"真实附加验收失败：{type(exc).__name__}: {exc}"
    finally:
        if session is not None:
            try:
                session.detach()
            except Exception:
                logger.debug("Frida attach 验收 session 分离失败", exc_info=True)
        _stop_root_attach_helper(host, pid, serial)


def frida_server_probe(
    serial: str | None = None,
    expected_version: str = "",
) -> FridaServerProbe:
    """严格验收动态注入：部署路径进程 + root + 版本 + 真实 attach，绝不抛。"""
    try:
        process = _deployed_frida_server_process(serial)
        if process is None:
            return FridaServerProbe(
                ok=False,
                detail=f"未找到 {_FRIDA_SERVER_REMOTE} 对应运行进程（仅能枚举不算通过）",
            )
        if process.uid != 0:
            return FridaServerProbe(
                ok=False,
                detail=f"frida-server PID {process.pid} 不是 root（uid={process.uid}）",
                pid=process.pid,
                version=process.version,
            )
        if not process.version:
            return FridaServerProbe(
                ok=False,
                detail=f"无法核实运行中 frida-server PID {process.pid} 的版本",
                pid=process.pid,
            )
        if expected_version and process.version != expected_version:
            return FridaServerProbe(
                ok=False,
                detail=(
                    f"运行中 frida-server 版本 {process.version} 与主机 {expected_version} 不一致"
                ),
                pid=process.pid,
                version=process.version,
            )
        attach_ok, attach_detail = _frida_attach_smoke(serial)
        if not attach_ok:
            return FridaServerProbe(
                ok=False,
                detail=attach_detail,
                pid=process.pid,
                version=process.version,
            )
        return FridaServerProbe(
            ok=True,
            detail=(
                f"frida-server PID {process.pid} 为 root，版本 {process.version}，真实附加验收通过"
            ),
            pid=process.pid,
            version=process.version,
        )
    except Exception as exc:
        logger.exception("严格验收 frida-server 异常")
        return FridaServerProbe(ok=False, detail=f"严格验收异常：{type(exc).__name__}: {exc}")


def frida_server_running(serial: str | None = None) -> bool:
    """判断目标设备上 frida-server 是否在跑（best-effort，绝不抛）。

    两段式（与 doctor 一致，避免 unpack/capture 漏判）：
      1. ``adb [-s serial] shell ps`` 进程名启发式（快）；命中即 True。
      2. ps 没命中（含探测失败 / 进程名被截断改名）→ 用 :func:`frida_ps_reachable`
         （``frida-ps -U``）权威兜底确认。两者都不确认才返回 False。
    """
    args = ["adb"]
    if serial:
        args += ["-s", serial]
    args += ["shell", "ps", "-A"]

    proc = _run(args)
    if proc is None or proc.returncode != 0:
        # 部分 Android 版本 `ps -A` 不支持，回退到 `ps`。
        fallback = ["adb"]
        if serial:
            fallback += ["-s", serial]
        fallback += ["shell", "ps"]
        proc = _run(fallback)

    if proc is not None and proc.returncode == 0:
        try:
            if "frida-server" in proc.stdout or "frida_server" in proc.stdout:
                return True
        except Exception:
            logger.exception("解析 ps 输出查找 frida-server 失败")

    # ps 没命中 / 探测失败 → frida-ps 权威兜底（进程名截断改名场景，或 adb shell ps 不可用）。
    return frida_ps_reachable(serial)


def frida_server_uid(serial: str | None = None) -> int | None:
    """跑着的 frida-server 实际以哪个 UID 运行。判不出来 → None（不猜）。绝不抛。

    ★"能被 frida-ps 枚举到"不等于"以 root 跑着"。实测踩过：Windows 侧把启动命令交给 adb 时
      引号被拆开，frida-server 实际以 ``UID=2000``（shell）起来了，进程在、能枚举，但 spawn/
      attach 目标应用一概失败——现象酷似样本反 Frida，实则是权限不足。
      判据取 ``/proc/<pid>/status`` 的 ``Uid:`` 首列（真实 UID），不看进程列表的显示名。
    """
    pid_out = _adb_root_command("pidof frida-server || pidof frida_server", serial)
    if pid_out is None:
        return None
    pids = [t for t in ((pid_out.stdout or "").strip().split()) if t.isdigit()]
    if not pids:
        return None
    status = _adb_root_command(f"cat /proc/{pids[0]}/status", serial)
    if status is None:
        return None
    m = re.search(r"^Uid:\s*(\d+)", status.stdout or "", re.MULTILINE)
    if m is None:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def force_stop_app(package: str, serial: str | None = None) -> None:
    """best-effort ``adb [-s serial] shell am force-stop <package>``：清掉目标 app（含 frida ``-f``
    spawn 残留的挂起态实例）。绝不抛、失败静默——仅用于清理，不影响主流程。

    背景：frida-dexdump ``-f`` 以**挂起态** spawn 目标；PC 端进程被超时杀掉时设备侧 app 会残留
    挂起，导致下次 ``-f`` spawn 冲突卡死、dump 全空，且模拟器里点不开该 app。脱壳前后各清一次
    可断此级联。包名形态非法（样本可控输入）直接拒绝、不下发到设备。
    """
    if not is_valid_package(package):
        logger.debug("[device] 包名形态非法，跳过 force-stop：%r", package)
        return
    args = ["adb"]
    if serial:
        args += ["-s", serial]
    args += ["shell", "am", "force-stop", package]
    _run(args)  # 失败返回 None，忽略（清理是 best-effort）
