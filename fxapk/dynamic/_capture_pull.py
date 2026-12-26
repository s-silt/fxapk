"""设备取证拉取：adb pull 落地、shared_prefs 凭据与应用数据库导出（自 ``fxapk.dynamic.capture`` 拆出）。"""

from __future__ import annotations

import importlib
import uuid
import logging
import os
import posixpath
import re
from pathlib import Path
from collections.abc import Mapping
from typing import Any
from fxapk.core import tools
from fxapk.dynamic import (
    cryptohook,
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
    d = Path(_facade().tempfile.mkdtemp(prefix="fxapk_pull_"))
    if _path_is_ascii(d):
        return d
    short = _facade()._short_path_if_ascii(d)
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
        return _facade()._adb(["pull", remote, str(dest)], serial)
    staging = _ascii_staging_dir()
    staged = staging / "pulled.bin"  # ASCII 占位名：暂存目录与文件名全 ASCII，adb 才拉得动
    try:
        if not (_facade()._adb(["pull", remote, str(staged)], serial) and staged.exists()):
            return False
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            logger.exception("[capture] adb pull：创建目标目录失败 %s", dest.parent)
            return False
        _facade().shutil.move(str(staged), str(dest))
        return True
    except Exception:
        logger.exception("[capture] adb pull 经 ASCII 暂存中转失败：%s → %s", remote, dest)
        return False
    finally:
        _facade().shutil.rmtree(staging, ignore_errors=True)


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
            raw_uids.extend(u for u in _facade()._resolve_target_uids(package, serial, pid=pid) if isinstance(u, str))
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
        _facade()._adb_capture(["shell", "run-as", package, "ls", prefs_dir], serial),
        _facade()._adb_root_capture(f"ls {prefs_dir}", serial),
        _facade()._adb_capture(["shell", "su", "-c", f"ls {prefs_dir}"], serial),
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
        _facade()._adb_capture(["shell", "run-as", package, "cat", path], serial),
        _facade()._adb_root_capture(f"cat {path}", serial),
        _facade()._adb_capture(["shell", "su", "-c", f"cat {path}"], serial),
    ):
        if out and "<map" in out:
            return out
    return ""


#: app 私有 databases 目录（<pkg> 占位）。
_DATABASES_DIR = "/data/data/{pkg}/databases"


#: 导出明文库的每轮隔离远端临时目录前缀（/data/local/tmp/fxapk_db_<16-hex>）。
_EXPORTED_DB_TMP_PREFIX = "/data/local/tmp/fxapk_db_"


_EXPORTED_DB_TMP_RE = re.compile(r"^/data/local/tmp/fxapk_db_[0-9a-f]{16}\Z")


_PLAIN_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]+\.plain\.db\Z")


def _new_exported_db_tmp() -> str:
    """生成本次采集专用的远端临时导出目录路径，隔离历史样本残留。"""
    return f"{_EXPORTED_DB_TMP_PREFIX}{uuid.uuid4().hex[:16]}"


def _cleanup_exported_db_tmp(remote_tmp_dir: str | None, serial: str | None = None) -> bool:
    """清理通过正则校验的每轮远端导出临时目录；返回清理命令是否成功。绝不抛。"""
    if not remote_tmp_dir or not _EXPORTED_DB_TMP_RE.fullmatch(remote_tmp_dir):
        return False
    try:
        return bool(_facade()._adb(["shell", "rm", "-rf", remote_tmp_dir], serial))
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
            local = _facade()._adb_pull_db(safe_path, dump_dir, serial)
            if local:
                ev["plain_path"] = str(local)
                pulled_any = True
        plain_map = _facade()._pull_plain_sqlite_databases(package, dump_dir, serial) or {}
        _bind_plain_sqlite_events(sqlcipher_events, plain_map)
        if active_tmp_dir is not None:
            _pull_exported_tmp_dir(dump_dir, serial, active_tmp_dir)
        if pulled_any:
            logger.info("[capture] 导出数据库已回拉至 %s（仅限本地隔离留存）", dump_dir)
    except Exception:  # noqa: BLE001 — 收尾落地库回拉绝不影响抓包/报告写出
        logger.exception("[capture] adb pull 落地库异常（已忽略）")
    finally:
        _facade()._cleanup_exported_db_tmp(active_tmp_dir, serial)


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
    size = _facade()._adb_db_size(device_path, serial)
    if size is not None and size > _facade()._DB_PULL_MAX_BYTES:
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
    if not (_facade()._adb_pull_to(device_path, local, serial) and local.exists()):
        logger.debug("[capture] adb pull 落地库失败（无 root/不存在）：%s", device_path)
        return None
    return local


def _adb_db_size(device_path: str, serial: str | None = None) -> int | None:
    """best-effort 取设备上 db 文件字节数（ls -l 第 5 列）；拿不到 → None（不阻断 pull）。"""
    out = _facade()._adb_capture(["shell", "ls", "-l", device_path], serial)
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
            _facade()._adb_capture(["shell", "run-as", package, "ls", db_dir], serial),
            _facade()._adb_root_capture(f"ls {db_dir}", serial),
            _facade()._adb_capture(["shell", "su", "-c", f"ls {db_dir}"], serial),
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
            local = _facade()._adb_pull_db(device_path, dump_dir, serial, local_name=local_name)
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
    out = _facade()._adb_capture(["shell", "ls", remote_tmp_dir], serial)
    if not out:
        return
    for line in out.splitlines():
        name = line.strip()
        if _is_safe_plain_db_name(name):
            _facade()._adb_pull_db(f"{remote_tmp_dir}/{name}", dump_dir, serial)
