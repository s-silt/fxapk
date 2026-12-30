"""自检诊断（AI 友好）：逐项报告**哪个能力通 / 不通 / 怎么修**，输出稳定 JSON。

供任意 AI agent（Codex / Claude / 其它）在驱动 fxapk 前先 ``fxapk selfcheck`` 自检：知道图谱串案、
解密、jadx、动态脱壳抓包、联网富化等可选能力哪些就绪、哪些缺、各自一句话修复指引——
agent 据此决定走哪条路 / 提示用户装什么，而非试错。纯结构化输出、绝不抛、不暴露任何敏感数据。
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import logging
import os
import re
import sys
import sysconfig
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# status 取值：ok（就绪）| missing（可选能力未装）| disabled（未配置/未开启）| unreachable（配了但连不上）| unavailable（插件发现/加载失败）。
_STATUS_OK = "ok"
_STATUS_MISSING = "missing"
_STATUS_DISABLED = "disabled"
_STATUS_UNREACHABLE = "unreachable"
_STATUS_UNAVAILABLE = "unavailable"

#: 可选 Python 依赖：(name, import 名, 修复, 用途)。
_OPTIONAL_DEPS = (
    ("decrypt", "cryptography", "pip install cryptography", "解密运行时 {data,timestamp} 加密信封"),
)

#: 可选 extras（pyproject.toml [project.optional-dependencies]）：(extra 名, 声明发行包名, 用途)。
#: 与单个外部可执行文件（jadx / adb / frida / mitmproxy）严格区分，固定使用 extra:<name> 键。
_OPTIONAL_EXTRAS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    (
        "jadx",
        ("tree-sitter", "tree-sitter-java"),
        "JADX 产出 Java 源码的 AST 结构后端（Python extra，不等于外部 jadx 可执行文件）",
    ),
    (
        "review",
        ("pyelftools", "capstone", "cryptography", "unicorn"),
        "离线定点证据复核依赖栈（ELF / 反汇编 / 密码学 / 有界指令模拟）",
    ),
    (
        "pcap",
        ("cryptography",),
        "PCAP 深度协议解析依赖（QUIC Initial / TLS 密钥派生，不等于外部抓包可执行文件）",
    ),
    (
        "ml",
        ("scikit-learn",),
        "语料库串案学习排序依赖（仅在独立标签门通过后惰性导入）",
    ),
)

#: 入口点插件除核心包/typer 外声明的非核心依赖。
_ENTRYPOINT_PLUGIN_DEPS: dict[str, tuple[str, ...]] = {
    "flutter": ("pyelftools",),
}

#: 无 fxapk.plugins entry point 的独立发行插件包：(短名, 发行包名, 声明依赖, 可选脚本入口契约)。
_METADATA_ONLY_PLUGINS: tuple[
    tuple[str, str, tuple[str, ...], tuple[str, str, str] | None], ...
] = (
    ("asc", "fxapk-asc", ("droidasc", "axml", "mutf8"), None),
    ("mcp", "fxapk-mcp", ("mcp",), ("console_scripts", "fxapk-mcp", "fxapk_mcp.server:main")),
)

#: 工具 / 动态能力：(cap 名, category, 修复, 用途)。状态由 detect_capabilities 或本地静态路径检查判定。
_CAP_COMPONENTS = (
    ("jadx", "tool", "下载 fxapk-jadx 插件包并启用，或装 jadx 到 PATH", "深度反编译补端点/密钥"),
    ("adb", "tool", "装 Android platform-tools，或用自包含发行包（内置 adb）", "设备通信（动态前置）"),
    ("frida", "dynamic", "pip install frida-tools", "脱壳 / 抓包的 Frida 注入"),
    ("frida-dexdump", "dynamic", "pip install frida-dexdump", "frida-dexdump 脱壳"),
    ("mitmproxy", "dynamic", "pip install mitmproxy", "抓包流量解析"),
    ("device", "dynamic", "USB 接好已 root 的真机/模拟器并 adb 连上", "真机脱壳 / 抓包"),
)


def _component(name: str, category: str, status: str, detail: str, fix: str = "") -> dict[str, str]:
    return {"name": name, "category": category, "status": status, "detail": detail, "fix": fix}


def build_credential_components() -> list[dict[str, str]]:
    """逐个需要凭据的富化源报「已配 / 未配」。**只看变量在不在，绝不读它的值**。

    为什么这一项必须有
    ------------------
    没配 key 的源会安静地不查。落到报告里，那条线索就成了"未发现"——而真相是
    **压根没查**。这两者的差别很实：前者可以写进结论，后者只是一条没做完的活。
    把凭据就绪度摆到台面上，"没查成"才有地方体现。

    绝不回显值：这里只判断 ``os.environ`` 里键在不在，连长度、前缀都不输出。
    """
    import os

    from fxapk.core.registry import discover_enrichers

    out: list[dict[str, str]] = []
    try:
        enrichers = discover_enrichers()
    except Exception:  # noqa: BLE001 — 自检自身绝不抛
        logger.exception("[selfcheck] 富化源发现异常，凭据项跳过")
        return out

    for enricher in sorted(enrichers, key=lambda e: e.name):
        # required_env / name 都是 BaseEnricher 上的声明字段，直接取。
        required = tuple(enricher.required_env or ())
        if not required:
            continue  # 无需凭据的源（whois/rdap/dns…）由 online-enrichment 一项统一覆盖
        name = enricher.name
        # ★.strip() 不可少：真正决定该源发不发查询的两处（enrichment._provider_configured 与
        #   multisource._credential）都是 strip 后判空。这里若不 strip，一个纯空白的
        #   FXAPK_XX_KEY="  " 会被自检说成「已配置」、还不给修复指引，而实际上那个源根本不查
        #   ——恰好是最坏的方向：人以为查过了。
        configured = any((os.environ.get(var) or "").strip() for var in required)
        out.append(_component(
            f"credential:{name}",
            "credential",
            _STATUS_OK if configured else _STATUS_DISABLED,
            f"{name} 富化源的访问凭据"
            + ("（已配置）" if configured else "（未配置 → 该源不会被查询，其结果缺失属"
                                              "「没查成」而非「查了没有」）"),
            "" if configured else f"在 .env 或环境里设 {' 或 '.join(required)}",
        ))
    return out


def _git_head(package_dir: str) -> str:
    """若包目录位于 git 工作树内，返回 HEAD 短哈希；否则空串。绝不抛。"""
    from pathlib import Path

    try:
        here = Path(package_dir).resolve()
    except Exception:  # noqa: BLE001 — 路径解析失败按"不在工作树"处理
        return ""
    for parent in [here, *here.parents]:
        git_dir = parent / ".git"
        if not git_dir.exists():
            continue
        try:
            head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
            if head.startswith("ref: "):
                ref_path = git_dir / head[5:].strip()
                if ref_path.exists():
                    return ref_path.read_text(encoding="utf-8").strip()[:12]
                packed = git_dir / "packed-refs"
                if packed.exists():
                    target = head[5:].strip()
                    for line in packed.read_text(encoding="utf-8").splitlines():
                        parts = line.split()
                        if len(parts) == 2 and parts[1] == target:
                            return parts[0][:12]
                return ""
            return head[:12]
        except Exception:  # noqa: BLE001 — 读不到就当没有，诊断项不该炸
            logger.debug("[selfcheck] 读 git HEAD 失败：%s", git_dir, exc_info=True)
            return ""
    return ""


def _runtime_detail(effective: str) -> str:
    from fxapk.core import tools

    environment = "venv" if sys.prefix != sys.base_prefix else "system"
    try:
        launcher = tools.executable_source(tools.safe_which("fxapk"))
    except (OSError, RuntimeError, ValueError):
        logger.warning("Cannot inspect the fxapk launcher", exc_info=True)
        launcher = "unknown"
    entry_check = {"environment": "match", "path": "conflict"}.get(launcher, "unverified")
    active = os.environ.get("VIRTUAL_ENV")
    active_check = "unset"
    if active:
        try:
            active_check = "match" if Path(active).resolve() == Path(sys.prefix).resolve() else "conflict"
        except (OSError, RuntimeError):
            logger.warning("Cannot compare virtual environment directories", exc_info=True)
            active_check = "unverified"
    try:
        roots = sorted({sysconfig.get_path("purelib"), sysconfig.get_path("platlib")})
        versions = {
            dist.version for dist in importlib.metadata.distributions(name="fxapk", path=roots)
            if dist.version
        }
    except (OSError, ValueError, TypeError):
        logger.warning("Cannot read environment distribution metadata", exc_info=True)
        version, check = "error", "unverified"
    else:
        version = ",".join(sorted(versions)) or "missing"
        check = ("match" if versions == {effective} else "conflict") if versions else "unverified"
    return (
        f"python={sys.version.split()[0]} environment={environment} active_venv={active_check} "
        f"launcher={launcher} entrypoint_check={entry_check} "
        f"environment_distribution={version} environment_check={check}"
    )


def build_version_component() -> dict[str, str]:
    """版本自诊断：报告实际导入的是哪份代码，并在被遮蔽时 fail-closed 告警。

    ★为什么需要它：在旧源码目录下跑 ``python -m fxapk.cli`` 时，当前目录的 ``fxapk``
    包会遮蔽 editable 安装的那份，报告写出的 ``tool_version`` 是旧版本号（实测写成
    0.10.0.dev0），而 ``pip show`` 与 ``fxapk --version`` 都显示新版本。这是 Python 的
    导入规则使然、不是算法错误，但读报告的人无从察觉自己看的是旧版结果——
    取证工具的"同版本同结果"承诺正是栽在这种地方。
    """
    from fxapk._version import resolve_version
    import fxapk

    imported_version = getattr(fxapk, "__version__", "") or ""
    # ★"源码树自称的版本"取同包 __init__ 的 _FALLBACK_VERSION（发版时与 pyproject 同步）。
    #   为什么读这个私有名而不是 pyproject.toml：pyproject 不进 wheel、site-packages 里没有，
    #   只有源码树才有；而 _FALLBACK_VERSION 随代码本体走，任何安装形态下都在。selfcheck 与它
    #   同属 fxapk 包，包内读私有名是刻意选择；getattr 兜底防未来改名时自检自身炸掉。
    fallback_version = getattr(fxapk, "_FALLBACK_VERSION", "") or ""
    import_path = ""
    try:
        import_path = str(Path(fxapk.__file__).resolve().parent)
    except Exception:  # noqa: BLE001
        logger.debug("[selfcheck] 解析 fxapk 包路径失败", exc_info=True)

    provenance = resolve_version(fallback_version, effective_version=imported_version)
    dist_version = provenance.distribution_version or ""
    dist_location = provenance.distribution_location

    # ★重装目标必须是**绝对路径**，不能给裸 `-e .`：核对 import_path 无误，不等于当前 shell
    #   就站在那棵树的根上（例：经 PYTHONPATH 导入 A 树，而 cwd 在 B 树——照 `-e .` 装的是 B，
    #   静默覆盖原安装）。import_path 是 <项目根>/fxapk，其父目录即项目根，直接算给调用方。
    #   ★仅当该目录确是源码树（有 pyproject.toml）才给 editable 重装命令：非 editable 安装时
    #   import_path 在 site-packages 下，给 `pip install -e "<site-packages>"` 是无意义命令。
    project_root = str(Path(import_path).parent) if import_path else ""
    _is_source_tree = bool(project_root) and (Path(project_root) / "pyproject.toml").is_file()
    if _is_source_tree:
        reinstall = (f'`python -m pip install -e "{project_root}"`（uv 建的 venv 不带 pip，'
                     f'用 `uv pip install -e "{project_root}"`）')
    elif project_root:
        reinstall = (f'import_path（{project_root}）不是源码树、其下无 pyproject.toml，'
                     f'不适用 editable 重装；这多半是正式发行包，请改按包名重装/升级到预期版本')
    else:
        reinstall = "`python -m pip install -e <该工作树的绝对路径>`（uv 建的 venv 用 `uv pip install -e <同上>`）"

    head = _git_head(import_path) if import_path else ""
    distribution_display = dist_version or {
        "missing": "未安装", "error": "读取失败", "invalid": "版本无效",
    }.get(provenance.distribution_status, "未知")
    detail = (
        f"version={imported_version or '未知'} "
        f"source_version={fallback_version or '未知'} "
        f"import_path={import_path or '未知'} "
        f"distribution={distribution_display} "
        f"distribution_location={dist_location or '-'} "
        f"git_head={head or '-'} "
        f"distribution_status={provenance.distribution_status} "
        f"consistency={provenance.consistency} {_runtime_detail(imported_version)}"
    )

    # 只有"两边都拿到了版本号且不一致"才算故障——未安装时对不上是正常的。
    if dist_version and imported_version and dist_version != imported_version:
        return _component(
            "version", "core", _STATUS_UNREACHABLE,
            detail + f"　★不一致：已安装 {dist_version}，实际导入 {imported_version}",
            "当前目录下有同名 fxapk 包遮蔽了已安装版本。★先核对 detail 里的 import_path "
            "是否为你预期的工作树：不是则换到预期目录再跑，**切勿在当前目录重装**——"
            "那会把这棵非预期的树装成 editable、静默覆盖原安装、自检假性转绿。"
            f"确认 import_path 无误后仍不一致，再按**绝对路径**重装刷新：{reinstall}。"
            "★不要用 `pip install -e .`：核对 import_path 无误不等于当前 shell 就在那棵树的根上。",
        )
    # ★第二条判据：源码树自称的版本 vs 安装元数据。上一条抓不住这类故障——__version__ 优先取
    #   importlib.metadata，只要装了包，imported 恒等于 dist，上面那条比对永远"一致"。而 editable
    #   安装后 pyproject 升版没重装时，元数据停在旧版号：跑的明明是新代码，报告 tool_version、
    #   corpus 主键四元组、integrity 指纹却全写旧版号（实测：pyproject 1.6.1 / 元数据 1.5.2，
    #   报告写 1.5.2 且自检报 ok）。"同样本同版本→同结果"正是从这个口子破掉。
    #   反方向（fallback 比元数据旧）＝发版时忘了同步 _FALLBACK_VERSION 与 pyproject，
    #   版本口径同样分裂，一并 fail-closed。
    #
    #   ★这条判据的 fail-open 边界（须如实把握，勿当成"任何形态都兜得住"）：
    #   两个版本源**任一为空即静默放行**。空的合法情形是「未安装、直接跑源码树」（dist 为空）——
    #   此时 __version__ 走 _FALLBACK_VERSION，报告写的版本本就正确，不报是对的。
    #   不合法情形是 _FALLBACK_VERSION 被改名/清空导致 fallback 为空：判据在生产环境静默失效，
    #   仅靠 test_fallback_version_contract_holds 与 test_stale_metadata_wiring_survives_rename
    #   在**测试阶段**拦截，已发布产物不会因此 fail-closed。要闭合这一点需产物级测试
    #   （wheel / sdist / editable / 冻结包各装一遍比对三源），本函数不承担。
    if dist_version and fallback_version and dist_version != fallback_version:
        return _component(
            "version", "core", _STATUS_UNREACHABLE,
            detail + f"　★不一致：安装元数据 {dist_version}，源码树声明 {fallback_version}",
            "版本口径分裂。★先核对 detail 里的 import_path 是否为你预期的工作树，据此分流——"
            "① 是：安装元数据滞后于源码树（pyproject 升版后没重装），报告 tool_version 会写成旧版号；"
            f"用运行本工具的解释器按**绝对路径**重装刷新：{reinstall}。"
            "★不要用 `pip install -e .`：核对 import_path 无误不等于当前 shell 就在那棵树的根上。"
            "② 否：是另一棵 fxapk 源码树遮蔽了已安装版本——换到预期目录再跑，"
            "★切勿在当前目录重装，否则会把这棵非预期的树装成 editable、静默覆盖原安装、自检假性转绿。"
            "若正式发行包报此故障，则是发版时 _FALLBACK_VERSION 未与 pyproject 同步。",
        )
    return _component("version", "core", _STATUS_OK, detail)


def _dep_component(label: str, module: str, fix: str, why: str) -> dict[str, str]:
    installed = importlib.util.find_spec(module) is not None
    return _component(
        label,
        "optional-dep",
        _STATUS_OK if installed else _STATUS_MISSING,
        f"{why}（依赖 {module}）",
        "" if installed else fix,
    )


def _normalize_dist_name(name: object) -> str:
    if not isinstance(name, str) or not name.strip():
        return ""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _lookup_distribution(dist_name: str) -> tuple[Any, str]:
    """按发行包名读取元数据；绝不触发插件或第三方运行时导入。"""
    try:
        return importlib.metadata.distribution(dist_name), ""
    except importlib.metadata.PackageNotFoundError:
        return None, "missing"
    except Exception:  # noqa: BLE001 — 单个损坏元数据不阻断自检
        logger.debug("[selfcheck] 读取发行包 %s 元数据失败", dist_name, exc_info=True)
        return None, "metadata_error"


def _dist_present(dist_name: str) -> bool:
    """发行包元数据是否真实存在且 Name/Version 基本可信，不导入目标模块，不校验版本约束。"""
    expected = _normalize_dist_name(dist_name)
    if not expected:
        return False
    dist, err = _lookup_distribution(dist_name)
    if dist is None or err:
        return False
    try:
        meta = getattr(dist, "metadata", None)
        if meta is None or not hasattr(meta, "get"):
            return False
        declared_name = meta.get("Name", "")
        if _normalize_dist_name(declared_name) != expected:
            return False
        version = getattr(dist, "version", "")
    except Exception:  # noqa: BLE001 — 损坏元数据按缺失处理，不阻断自检
        logger.debug("[selfcheck] 解析发行包 %s 元数据失败", dist_name, exc_info=True)
        return False
    return isinstance(version, str) and bool(version.strip())


def _missing_dists(dist_names: tuple[str, ...]) -> list[str]:
    return [name for name in dist_names if not _dist_present(name)]


def _check_script_entry(dist: Any, expected_script: tuple[str, str, str]) -> str:
    """校验独立插件的 console_scripts 入口契约：必须恰好存在一条精确匹配的入口。"""
    group_name, script_name, expected_target = expected_script
    try:
        eps = getattr(dist, "entry_points", None)
    except Exception:  # noqa: BLE001 — 读取入口元数据异常按损坏处理
        logger.debug("[selfcheck] 读取插件脚本入口属性失败", exc_info=True)
        return "plugin_entry_point_malformed"
    if eps is None:
        return "plugin_entry_point_missing"
    if isinstance(eps, (str, bytes, Mapping)) or not isinstance(eps, Iterable):
        return "plugin_entry_point_malformed"

    matched_values: list[str] = []
    try:
        for ep in eps:
            group = getattr(ep, "group", None)
            ep_name = getattr(ep, "name", None)
            value = getattr(ep, "value", None)
            if not (isinstance(group, str) and isinstance(ep_name, str) and isinstance(value, str)):
                return "plugin_entry_point_malformed"
            if group == group_name and ep_name == script_name:
                matched_values.append(value)
    except Exception:  # noqa: BLE001 — 入口元数据异常按损坏处理
        logger.debug("[selfcheck] 读取插件脚本入口失败", exc_info=True)
        return "plugin_entry_point_malformed"

    if not matched_values:
        return "plugin_entry_point_missing"
    if len(matched_values) > 1:
        return "duplicate_plugin_entry_point"
    if matched_values[0] != expected_target:
        return "plugin_entry_point_untrusted"
    return ""


def build_extra_components() -> list[dict[str, str]]:
    """逐项核验可选 Python extras（jadx/review/pcap/ml）的声明依赖，与外部可执行文件严格区分。

    核心 pyproject.toml 未直接声明 PEP 440 版本解析依赖（packaging 仅在 dev extra），
    此处仅核验静态发行包元数据是否存在，不校验版本约束，也不导入或验证运行时。
    """
    out: list[dict[str, str]] = []
    for extra_name, dist_names, why in _OPTIONAL_EXTRAS:
        fix = f'pip install "fxapk[{extra_name}]"'
        missing = _missing_dists(dist_names)
        if not missing:
            out.append(_component(
                f"extra:{extra_name}",
                "extra",
                _STATUS_OK,
                f"{why}（仅检测到声明依赖元数据存在：{', '.join(dist_names)}；未校验版本约束，未导入或验证运行时）",
                "",
            ))
        else:
            out.append(_component(
                f"extra:{extra_name}",
                "extra",
                _STATUS_MISSING,
                f"{why}（缺少声明依赖元数据：{', '.join(missing)}；仅检查元数据存在性，未校验版本约束）",
                fix,
            ))
    return out


def _build_entrypoint_plugin_component(
    name: str,
    expected_dist: str,
    expected_entry: str,
    matched_entries: list[Any],
    *,
    discovery_error: bool,
) -> dict[str, str]:
    """按入口点元数据构建单个入口点插件行（缺失/损坏/未开启均显式报告，绝不导入运行时）。"""
    if not matched_entries:
        if discovery_error:
            return _component(
                f"plugin:{name}",
                "plugin",
                _STATUS_MISSING,
                "plugin_entry_point_discovery_error",
                f"检查环境或重新安装受信的 {expected_dist} 发行包",
            )
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            f"plugin_not_installed（未检测到 {expected_dist} 入口点元数据）",
            f"如需使用，请安装受信的 {expected_dist} 发行包",
        )
    if len(matched_entries) != 1:
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            "duplicate_plugin_entry_point",
            f"清理重复入口并重新安装 {expected_dist}",
        )

    entry = matched_entries[0]
    try:
        entry_dist = getattr(entry, "dist", None)
        metadata = getattr(entry_dist, "metadata", None)
        raw_dist_name = metadata.get("Name", "") if metadata is not None and hasattr(metadata, "get") else ""
        entry_value = getattr(entry, "value", "")
    except Exception:  # noqa: BLE001 — 单个损坏入口点元数据只影响当前行
        logger.debug("[selfcheck] 读取插件 %s 元数据失败", name, exc_info=True)
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            "plugin_metadata_error",
            f"重新安装受信的 {expected_dist} 发行包",
        )

    if _normalize_dist_name(raw_dist_name) != expected_dist:
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            "plugin_distribution_untrusted",
            f"安装受信的 {expected_dist} 发行包",
        )
    if entry_value != expected_entry:
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            "plugin_entry_point_untrusted",
            f"重新安装受信的 {expected_dist} 发行包",
        )
    from fxapk.plugins.registry import is_plugin_disabled

    if name == "rea" and is_plugin_disabled("rea"):
        return _component(
            "plugin:rea",
            "plugin",
            _STATUS_DISABLED,
            "rea_disabled",
            "已显式禁用 REA；如需启用请取消 FXAPK_DISABLE_REA=1 / FXAPK_ENABLE_REA=0 或 --disable-rea",
        )
    if name == "ebpf" and is_plugin_disabled("ebpf"):
        return _component(
            "plugin:ebpf",
            "plugin",
            _STATUS_DISABLED,
            "ebpf_disabled",
            "已显式禁用离线 eBPF uprobe 静态偏移核验；如需启用请取消 FXAPK_DISABLE_EBPF=1 / FXAPK_ENABLE_EBPF=0 或 --disable-ebpf（不代表授权真机挂载）",
        )
    missing = _missing_dists(_ENTRYPOINT_PLUGIN_DEPS.get(name, ()))
    if missing:
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            f"missing_dependencies:{','.join(missing)}",
            f"安装或修复 {expected_dist} 及其声明依赖",
        )
    return _component(
        f"plugin:{name}",
        "plugin",
        _STATUS_OK,
        f"可选 fxapk 插件（仅静态发行包与入口点元数据就绪：{expected_dist}；未校验版本约束，未导入或验证运行时）",
        "",
    )


def _build_metadata_plugin_component(
    name: str,
    expected_dist: str,
    required_deps: tuple[str, ...],
    expected_script: tuple[str, str, str] | None,
) -> dict[str, str]:
    """按发行包元数据构建单个无入口点插件行（缺失/损坏均显式报告，绝不导入运行时）。"""
    dist, lookup_err = _lookup_distribution(expected_dist)
    if lookup_err == "missing":
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            f"plugin_not_installed（未检测到 {expected_dist} 发行包元数据）",
            f"如需使用，请安装受信的 {expected_dist} 发行包",
        )
    if dist is None:
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            "distribution_metadata_error",
            f"重新安装受信的 {expected_dist} 发行包",
        )

    try:
        metadata = getattr(dist, "metadata", None)
        declared_name = metadata.get("Name", "") if metadata is not None and hasattr(metadata, "get") else ""
        version = getattr(dist, "version", "")
    except Exception:  # noqa: BLE001 — 单个损坏元数据只影响当前行
        logger.debug("[selfcheck] 读取插件 %s 发行包元数据失败", name, exc_info=True)
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            "distribution_metadata_error",
            f"重新安装受信的 {expected_dist} 发行包",
        )

    if _normalize_dist_name(declared_name) != expected_dist:
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            "plugin_distribution_untrusted",
            f"安装受信的 {expected_dist} 发行包",
        )
    if not isinstance(version, str) or not version.strip():
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            "invalid_distribution_version",
            f"重新安装受信的 {expected_dist} 发行包",
        )
    if expected_script is not None:
        script_err = _check_script_entry(dist, expected_script)
        if script_err:
            return _component(
                f"plugin:{name}",
                "plugin",
                _STATUS_MISSING,
                script_err,
                f"重新安装受信的 {expected_dist} 发行包",
            )
    missing = _missing_dists(required_deps)
    if missing:
        return _component(
            f"plugin:{name}",
            "plugin",
            _STATUS_MISSING,
            f"missing_dependencies:{','.join(missing)}",
            f"安装或修复 {expected_dist} 及其声明依赖",
        )
    return _component(
        f"plugin:{name}",
        "plugin",
        _STATUS_OK,
        f"可选 fxapk 插件（仅静态发行包元数据就绪：{expected_dist}；未校验版本约束，未导入或验证运行时）",
        "",
    )


def build_plugin_components() -> list[dict[str, str]]:
    """通过发行包与入口点元数据核验全部 7 个可选插件就绪度，绝不导入重型插件运行时。"""
    from fxapk.plugins import registry

    by_name: dict[str, dict[str, str]] = {}
    grouped: dict[str, list[Any]] = {name: [] for name in registry._ALLOWED}
    discovery_error = False
    try:
        for item in registry._entry_points():
            try:
                item_name = getattr(item, "name", None)
            except Exception:  # noqa: BLE001 — 单个坏入口不影响其余插件枚举
                logger.debug("[selfcheck] 读取入口点名称失败，已跳过该条目", exc_info=True)
                continue
            if isinstance(item_name, str) and item_name in grouped:
                grouped[item_name].append(item)
    except Exception:  # noqa: BLE001 — 入口枚举异常不阻断自检
        logger.exception("[selfcheck] 插件入口元数据枚举异常")
        discovery_error = True

    for name, (expected_dist, expected_entry) in sorted(registry._ALLOWED.items()):
        by_name[name] = _build_entrypoint_plugin_component(
            name,
            expected_dist,
            expected_entry,
            grouped[name],
            discovery_error=discovery_error,
        )

    for name, expected_dist, required_deps, expected_script in _METADATA_ONLY_PLUGINS:
        by_name[name] = _build_metadata_plugin_component(
            name,
            expected_dist,
            required_deps,
            expected_script,
        )

    return [by_name[name] for name in sorted(by_name)]


def _local_tool_capabilities() -> set[str]:
    """仅检查本机静态可执行文件/脚本路径，零外部网络请求、零 adb/设备请求。"""
    from fxapk.core import device, tools

    checks = (
        ("adb", tools.has_adb),
        ("frida", device.has_frida),
        ("frida-dexdump", device.has_frida_dexdump),
        ("mitmproxy", device.has_mitmproxy),
    )
    caps: set[str] = set()
    for cap_name, check in checks:
        try:
            if check():
                caps.add(cap_name)
        except Exception:  # noqa: BLE001 — 单项本地探测异常不阻断自检
            logger.debug("[selfcheck] 本地工具检查异常：%s", cap_name, exc_info=True)
    return caps


def _build_discovered_plugin_components() -> list[dict[str, str]]:
    """通过 registry.discover_plugins() 报告实际发现的可选插件（保持既有运行时契约）。"""
    from fxapk.plugins import registry

    _, statuses = registry.discover_plugins()
    out: list[dict[str, str]] = []
    for item in statuses:
        name = str(item.get("name") or "unknown")
        status = str(item.get("status") or _STATUS_UNAVAILABLE)
        reason = str(item.get("reason") or "")
        if status == _STATUS_OK:
            out.append(_component(f"plugin:{name}", "plugin", _STATUS_OK, "可选 fxapk 插件"))
        elif status == _STATUS_DISABLED:
            if reason == "rea_disabled":
                fix = "已显式禁用 REA；如需启用请取消 FXAPK_DISABLE_REA=1 / FXAPK_ENABLE_REA=0 或 --disable-rea"
            elif reason == "ebpf_disabled":
                fix = "已显式禁用离线 eBPF uprobe 静态偏移核验；如需启用请取消 FXAPK_DISABLE_EBPF=1 / FXAPK_ENABLE_EBPF=0 或 --disable-ebpf（不代表授权真机挂载）"
            else:
                fix = ""
            out.append(
                _component(
                    f"plugin:{name}",
                    "plugin",
                    _STATUS_DISABLED,
                    reason or "disabled",
                    fix,
                )
            )
        else:
            out.append(
                _component(
                    f"plugin:{name}",
                    "plugin",
                    status,
                    reason or status,
                    "检查该可选插件的依赖与安装状态（核心功能不受影响）",
                )
            )
    return out


def _bgp_snapshot_component() -> dict[str, str]:
    from fxapk.core._offline_ip_intel import Snapshot, SnapshotError
    from fxapk.enrichers.bgp_topology import offline_snapshot_path

    path = offline_snapshot_path()
    if path is None:
        return _component("offline_bgp_snapshot", "local_data", _STATUS_DISABLED, "not configured")
    try:
        with Snapshot(path):
            return _component("offline_bgp_snapshot", "local_data", _STATUS_OK, "ready")
    except SnapshotError:
        return _component("offline_bgp_snapshot", "local_data", _STATUS_UNAVAILABLE, "validation failed")


def run_selfcheck(
    *,
    online: bool = True,
    probe_network: bool = True,
    _static_inventory: bool = False,
) -> dict[str, Any]:
    """逐项自检，返回 {components:[{name,category,status,detail,fix}], summary, ok}。绝不抛。"""
    allow_probes = bool(online and probe_network)
    if allow_probes:
        from fxapk.core.registry import detect_capabilities

        try:
            caps = detect_capabilities(online=True)
        except Exception:  # noqa: BLE001 — 探测异常按空能力处理，不阻断自检
            logger.exception("[selfcheck] 能力探测异常，按空集处理")
            caps = set()
    else:
        caps = _local_tool_capabilities()

    components: list[dict[str, str]] = [
        _component("core", "core", _STATUS_OK, "静态分析核心（零环境，always-on）"),
        # ★放在核心项之后、任何能力项之前：其它项全绿也挡不住"你跑的根本不是这份代码"。
        build_version_component(),
        _bgp_snapshot_component(),
    ]
    components += [_dep_component(label, mod, fix, why) for label, mod, fix, why in _OPTIONAL_DEPS]
    if _static_inventory:
        components += build_extra_components()
    for cap, category, fix, why in _CAP_COMPONENTS:
        if cap == "device" and not allow_probes:
            components.append(
                _component(
                    "device",
                    category,
                    _STATUS_DISABLED,
                    f"{why}（--offline 或 --no-probe 已跳过设备探测，零设备请求）",
                    "需探测在线设备时去掉 --offline / --no-probe，或授权后运行 fxapk doctor --no-fix",
                )
            )
            continue
        ok = cap in caps
        if cap == "jadx":
            from fxapk.core.tools import jadx_selection

            try:
                source, command = jadx_selection()
            except Exception:
                logger.exception("[selfcheck] 检查 JADX 路径失败")
                source, command = "error", None
            why = f"{why} source={source}"
            if source in {"invalid_config", "error"}:
                components.append(_component(
                    cap, category, _STATUS_UNREACHABLE, why,
                    "检查 FXAPK_TOOLCHAIN_FILE 和配置中的 jadx 绝对路径，显式配置失效时不回退。"
                    if source == "invalid_config" else "检查本机工具目录是否可访问。",
                ))
                continue
            ok = command is not None
        components.append(
            _component(cap, category, _STATUS_OK if ok else _STATUS_MISSING, why, "" if ok else fix)
        )

    net_ok = allow_probes and "online" in caps
    if not online:
        net_detail = "whois / rdap / ICP 备案 / ASN / DoH 归属富化（--offline 已跳过外部连通性探测，零网络请求）"
        net_fix = "需要联网富化连通性探测时去掉 --offline（且不使用 --no-probe）"
    elif not probe_network:
        net_detail = "whois / rdap / ICP 备案 / ASN / DoH 归属富化（--no-probe 已跳过外部连通性探测，零网络请求）"
        net_fix = "去掉 --no-probe 以发起出网连通性探测"
    else:
        net_detail = "whois / rdap / ICP 备案 / ASN / DoH 归属富化（喂主体归属 + 辖区分流）"
        net_fix = "" if net_ok else "确保本机可出网且用 --online（注意 whois 走 DNS，部分环境不可用）"
    components.append(
        _component(
            "online-enrichment", "network",
            _STATUS_OK if net_ok else _STATUS_DISABLED,
            net_detail,
            "" if net_ok else net_fix,
        )
    )

    # 凭据就绪度：紧跟联网项——两者一起才回答得了"某个源为什么没有结果"。
    components += build_credential_components()

    try:
        if _static_inventory:
            components += build_plugin_components()
        else:
            components += _build_discovered_plugin_components()
    except Exception:  # noqa: BLE001 - plugin discovery must not break selfcheck
        logger.exception("[selfcheck] 插件发现异常，插件项跳过")

    summary = Counter(c["status"] for c in components)
    # 整体 ok：核心就绪 + 无「配了却连不上」的硬故障（missing/disabled 是可选能力未启用，可接受）。
    ok = not any(c["status"] == _STATUS_UNREACHABLE for c in components)
    return {"components": components, "summary": dict(summary), "ok": ok}
