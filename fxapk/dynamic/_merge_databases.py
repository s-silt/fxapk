"""落地数据库：明文 SQLite 可信路径校验、按规则抽取、受害数据与降级线索（自 ``fxapk.dynamic.merge`` 拆出）。"""

from __future__ import annotations

import importlib
import logging
import re
from pathlib import Path
from typing import Any
from fxapk.dynamic.capture_provenance import (
    scoped_evidence, append_capture_ref,
)
from fxapk.core.models import (
    Confidence,
    Lead,
    LeadCategory,
    Report,
)
from fxapk.dynamic._merge_decrypt import _parse_envelope as _parse_envelope
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.dynamic.merge as _facade_module

logger = logging.getLogger("fxapk.dynamic.merge")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.merge``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.merge``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.merge")


# Lead.notes / 日志的合规提示（横切硬要求：含高敏个人信息，按合规要求留存处置）。
_VICTIM_DATA_COMPLIANCE_NOTE = (
    "运行时从落地库导出，含受害人/高敏个人信息（IM 账号/手机号/订单/商户号/话术），已脱敏截断；"  # leak-scan: allow 原样搬迁的运行时输出文本
    "原 .plain.db 已算 SHA256 留存（取证完整性）；按办案合规要求留存处置，不得外泄全文。"  # leak-scan: allow 原样搬迁的运行时输出文本
)


# 时序依赖诚实标注（核验坑）：sqlcipher_export 需库已被 app 打开，launch-only 抓不全。
_VICTIM_DATA_TIMING_NOTE = (
    "时序提示：落地库导出依赖 app 运行时已打开该库，launch-only 抓不全未触发的库——"
    "建议配合人工操作（登录/收消息/下单）触发后重抓。"
)


# 导出失败降级（key_only）时的人工解密 playbook（写进 Lead.notes，不崩、不假成功）。
_VICTIM_DATA_MANUAL_PLAYBOOK = (
    "自动导出失败（SQLCipher v3/v4 KDF 不匹配或库未就绪），已降级为仅回传库路径 + 密钥。"
    "人工解密：sqlcipher <db> 后 PRAGMA key=\"x'<keyhex>'\"（raw key）或 PRAGMA key='<key>'；"
    "v3 库先 PRAGMA cipher_compatibility = 3; 再 .dump / sqlcipher_export 导明文。"
)


#: 兜底表名关键词（rules/db_carve.yaml 不可用时用，保守圈高物证价值表）。
_FALLBACK_CARVE_TABLES: tuple[str, ...] = (
    "account", "user", "member", "contact", "friend", "message", "msg", "chat",
    "conversation", "order", "recharge", "deposit", "withdraw", "pay", "wallet",
    "bank", "customer",
)


#: 兜底列名关键词。
_FALLBACK_CARVE_COLUMNS: tuple[str, ...] = (
    "phone", "mobile", "tel", "account", "username", "nickname", "im", "uid",
    "openid", "wechat", "qq", "telegram", "whatsapp", "email", "idcard", "card",
    "bank", "mchid", "merchant", "token", "amount", "money", "balance", "content",
    "remark", "url", "domain", "host",
)


# 系统/sqlite 自身表（绝不抠，避免噪音）。
_DB_SYSTEM_TABLES: frozenset[str] = frozenset(
    {"android_metadata", "sqlite_sequence", "sqlite_master", "room_master_table"}
)


# 单值/单库抠值上限（保守，宁缺毋滥，避免把每行都当线索刷爆报告）。
_DB_MAX_TABLES = 40


_DB_MAX_ROWS = 50


_DB_MAX_VALUES_PER_COL = 20


# 抠出的单值脱敏后截断上限（不留全文聊天/话术）。
_DB_VALUE_MAX = 80


# 手机号打码（与 cryptohook 同口径：前 3 后 4 保留，中间 ****）。
_DB_PHONE_RE = re.compile(r"(?<!\d)(1\d{2})(\d{4})(\d{4})(?!\d)")


def _is_carve_table(table: str) -> bool:
    """表名是否命中物证价值关键词（子串、小写）；系统表一律排除。"""
    if not isinstance(table, str) or not table:
        return False
    low = table.strip().lower()
    if low in _DB_SYSTEM_TABLES or low.startswith("sqlite_"):
        return False
    keywords = _facade()._load_db_carve_rules()["tables"]
    return any(tok in low for tok in keywords)


def _is_carve_column(column: str) -> bool:
    """列名是否命中可调证关键词（子串、小写）。"""
    if not isinstance(column, str) or not column:
        return False
    low = column.strip().lower()
    if low == "id":  # 主键自增 id 无物证价值，显式排除
        return False
    keywords = _facade()._load_db_carve_rules()["columns"]
    return any(tok in low for tok in keywords)


def _mask_db_value(value: str) -> str:
    """落地库抠出的值脱敏：手机号中间打码 + 截断（不留全文聊天/话术）。绝不抛。"""
    try:
        masked = _DB_PHONE_RE.sub(lambda m: f"{m.group(1)}****{m.group(3)}", value)
    except Exception:  # noqa: BLE001
        logger.exception("[merge] db 值脱敏异常")
        masked = value
    masked = masked.strip()
    return masked[:_DB_VALUE_MAX]


def _path_log_tag(path: Any) -> str:
    """路径的单向短哈希：日志里可关联同一文件，又不落盘目录结构/用户名等敏感成分
    （CodeQL py/clear-text-logging-sensitive-data：设备侧路径属不可信输入）。"""
    import hashlib

    try:
        return hashlib.sha256(str(path).encode("utf-8", "replace")).hexdigest()[:12]
    except Exception:  # noqa: BLE001 — 打标失败不阻断日志
        return "?"


def _sha256_of_file(path: Any) -> str:
    """算文件 SHA256（取证完整性留存）；失败 → 空串（不抛）。"""
    import hashlib
    from pathlib import Path

    try:
        h = hashlib.sha256()
        with Path(path).open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        logger.exception("[merge] 计算 .plain.db SHA256 失败：%s", _path_log_tag(path))
        return ""


def _trusted_plain_db_path(plain_path: str, runtime_report_path: str) -> Path | None:
    r"""``plain_path`` 只允许解析到本 run ``out/dump_db/`` 内的常规文件，否则 None。

    ``plain_path`` 来自设备侧 Frida 事件（不可信）：不设防时 ``\\attacker\share\x``
    这类 UNC 路径会让分析机向攻击者服务器发起 NTLM 认证（登录哈希外泄），或打开任意
    本地文件。UNC（``\\``/``//``）、drive-relative（``C:foo``）在触碰文件系统前先拒；
    随后 ``resolve``（跟随符号链接）要求**直接**位于 runtime_report.json 同级
    ``dump_db/`` 目录内且为常规文件。
    """
    raw = plain_path.strip()
    if not raw:
        return None
    # UNC 与 Windows 设备路径（\\.\ \\?\ 同属 \\ 前缀）在 resolve 前拒掉。
    if raw.startswith(("\\\\", "//")):
        return None
    # drive-relative（C:foo / C:）不是绝对路径，先显式拒掉再交给 is_absolute 复核。
    if re.match(r"^[A-Za-z]:($|[^/\\])", raw):
        return None
    try:
        candidate = Path(raw)
        if not candidate.is_absolute():
            return None
        dump_db = (Path(runtime_report_path).resolve().parent / "dump_db").resolve()
        resolved = candidate.resolve()
        if resolved.parent != dump_db or not resolved.is_file():
            return None
        return resolved
    except (OSError, ValueError):
        return None


def _carve_plain_db(plain_path: str) -> list[tuple[str, str, str]]:
    """用标准库 sqlite3 **只读**打开 .plain.db，按 db_carve 启发式抠 (table, column, value)。

    返回脱敏/截断后的 (table, column, masked_value) 列表（去重、限量）。坏库/缺文件/锁/任何
    异常 → []（单库失败不影响其它，绝不抛）。
    """
    import sqlite3
    from pathlib import Path

    out: list[tuple[str, str, str]] = []
    p = Path(plain_path)
    if not p.exists() or not p.is_file():
        logger.info("[merge] .plain.db 不存在，跳过：%s", _path_log_tag(plain_path))
        return out
    conn: Any = None
    try:
        # 只读打开（uri mode=ro），避免误改物证库。
        conn = sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True, timeout=2.0)
        conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = [str(r[0]) for r in cur.fetchall() if r and r[0]]
        seen: set[tuple[str, str, str]] = set()
        tcount = 0
        for table in tables:
            if tcount >= _DB_MAX_TABLES:
                break
            if not _is_carve_table(table):
                continue
            tcount += 1
            _carve_table(cur, table, out, seen)
    except sqlite3.DatabaseError:
        # 非 sqlite / 损坏 / 加密未解 → 单库失败，不影响其它。
        logger.exception("[merge] sqlite 读取落地库失败（坏库/非 sqlite），跳过：%s", _path_log_tag(plain_path))
        return out
    except Exception:  # noqa: BLE001 — 单库任何异常都不应中断整体
        logger.exception("[merge] 读取落地库异常，跳过：%s", _path_log_tag(plain_path))
        return out
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                logger.debug("[merge] 关闭 sqlite 连接失败（忽略）", exc_info=True)
    return out


def _sql_quote_ident(name: str) -> str:
    """SQL 标识符引用：内嵌双引号按 SQL 规则成对转义（表名/列名来自库自身，防注入）。"""
    return '"' + name.replace('"', '""') + '"'


def _carve_table(
    cur: Any, table: str, out: list[tuple[str, str, str]], seen: set[tuple[str, str, str]]
) -> None:
    """抠单表命中关键词的列值（限行/限值、脱敏截断）。单表失败只记日志、不抛。"""
    import sqlite3

    try:
        # 表名/列名取自 sqlite_master（库自身，不可信），用 _sql_quote_ident 防御特殊字符。
        cur.execute(f"PRAGMA table_info({_sql_quote_ident(table)})")
        cols_info = cur.fetchall()
        carve_cols = [str(c[1]) for c in cols_info if c and len(c) > 1 and _is_carve_column(str(c[1]))]
        if not carve_cols:
            return
        col_list = ", ".join(_sql_quote_ident(c) for c in carve_cols)
        cur.execute(f"SELECT {col_list} FROM {_sql_quote_ident(table)} LIMIT {_DB_MAX_ROWS}")
        rows = cur.fetchall()
        per_col_count: dict[str, int] = {}
        for row in rows:
            for col, raw in zip(carve_cols, row):
                if raw is None:
                    continue
                value = str(raw).strip()
                if not value:
                    continue
                if per_col_count.get(col, 0) >= _DB_MAX_VALUES_PER_COL:
                    continue
                masked = _mask_db_value(value)
                key = (table, col, masked)
                if key in seen:
                    continue
                seen.add(key)
                per_col_count[col] = per_col_count.get(col, 0) + 1
                out.append((table, col, masked))
    except sqlite3.DatabaseError:
        logger.warning("[merge] 抠表失败（坏表/列），跳过：%s", table, exc_info=True)
    except Exception:  # noqa: BLE001 — 单表失败不影响其它表
        logger.exception("[merge] 抠表异常，跳过：%s", table)


def _add_victim_data_leads(
    report: Report,
    db_path: str,
    carved: list[tuple[str, str, str]],
    existing: set[tuple[str, str]],
) -> int:
    """把抠出的 (table, column, masked_value) 产成 VICTIM_DATA Lead，去重 append，返回新增数。"""
    db_name = db_path.rsplit("/", 1)[-1] if db_path else "db"
    added = 0
    for table, column, value in carved:
        lead_value = f"DB:{db_name}/{table}.{column}={value}"
        key = (LeadCategory.VICTIM_DATA.value, lead_value)
        if key in existing:
            append_capture_ref(report, LeadCategory.VICTIM_DATA, lead_value,
                scoped_evidence(source=_facade()._RUNTIME_SOURCE, location=db_path, snippet=f"{table}.{column}={value}"[:200]))
            continue
        existing.add(key)
        report.leads.append(
            Lead(
                category=LeadCategory.VICTIM_DATA,
                value=lead_value,
                where_to_request=_db_where_to_request(column),
                confidence=Confidence.HIGH,
                advice="建议调证",
                source_refs=[
                    scoped_evidence(
                        source=_facade()._RUNTIME_SOURCE,
                        location=db_path,
                        snippet=f"{table}.{column}={value}"[:200],
                    )
                ],
                notes=f"{_VICTIM_DATA_COMPLIANCE_NOTE} {_VICTIM_DATA_TIMING_NOTE}",
            )
        )
        added += 1
    return added


def _db_where_to_request(column: str) -> str:
    """按列语义给 where_to_request：手机号→运营商；商户号→支付机构；IM 账号→平台。"""
    low = column.lower()
    if any(tok in low for tok in ("phone", "mobile", "tel")):
        return "凭手机号向运营商调取号主实名/开户信息与通话记录（受害人/上下线身份核实）。"  # leak-scan: allow 原样搬迁的运行时输出文本
    if any(tok in low for tok in ("mchid", "merchant", "mch")):
        return "凭商户号向第三方支付/收单机构调取商户实名与结算主体（资金归集落点）。"
    if any(tok in low for tok in ("im", "wechat", "qq", "telegram", "whatsapp", "openid", "uid")):
        return "凭 IM 账号向对应平台调取账号实名、注册手机/IP 与登录记录（定位对接人/上线）。"
    if any(tok in low for tok in ("card", "bank")):
        return "凭卡号向开户银行调取户名/开户行/流水（资金流向）。"
    return "向落地库归属平台调取该字段对应主体实名与关联信息（受害人/对接人物证）。"  # leak-scan: allow 原样搬迁的运行时输出文本


#: 主用户普通存储（/data/data 与其别名 /data/user/0）下的应用数据库路径，捕获安全文件名。
_PRIMARY_USER_DB_PATH_RE = re.compile(
    r"/data/(?:data|user/0)/[A-Za-z0-9_.]+/databases/([A-Za-z0-9_.\-]+\.db)"
)


#: 回拉时为其余用户/设备加密存储加的本地前缀；形似该前缀的同名文件归属不明，不参与裸名回退。
_PREFIXED_LOCAL_DB_RE = re.compile(r"(?:u|de)\d+_")


def _is_plain_sqlite_event(ev: dict[str, Any]) -> bool:
    """无密钥且来源为 Android 平台 ``SQLiteDatabase``（非 SQLCipher）的明文库打开事件。"""
    where_low = str(ev.get("where") or "").lower()
    return (
        not ev.get("key")
        and "sqlcipher" not in where_low
        and "zetetic" not in where_low
        and "sqlite" in where_low
    )


def _add_db_plain_unpulled_lead(
    report: Report, db_path: str, existing: set[tuple[str, str]], event: dict[str, Any] | None = None
) -> int:
    """平台明文 SQLite 库已观测到打开但未回拉落地文件：产待核 VICTIM_DATA Lead（不冒充加密库）。"""
    db_name = db_path.rsplit("/", 1)[-1] if db_path else "db"
    lead_value = f"DB(明文库未回拉):{db_name}"
    snippet = "平台明文 SQLite 库，未回拉落地文件（无 root/非 debuggable 或路径不可达）"
    dedup = (LeadCategory.VICTIM_DATA.value, lead_value)
    if dedup in existing:
        append_capture_ref(report, LeadCategory.VICTIM_DATA, lead_value,
            scoped_evidence(source=_facade()._RUNTIME_SOURCE, location=db_path, snippet=snippet, runtime_event=event))
        return 0
    existing.add(dedup)
    report.leads.append(
        Lead(
            category=LeadCategory.VICTIM_DATA,
            value=lead_value,
            where_to_request="回拉该明文库后凭库内 IM 账号/手机号/商户号向对应平台/运营商/支付机构核查。",
            confidence=Confidence.MEDIUM,
            advice="待核",
            source_refs=[
                scoped_evidence(
                    source=_facade()._RUNTIME_SOURCE,
                    location=db_path,
                    snippet=snippet,
                    runtime_event=event,
                )
            ],
            notes=f"{_VICTIM_DATA_COMPLIANCE_NOTE} {_VICTIM_DATA_TIMING_NOTE}",
        )
    )
    return 1


def _add_db_degraded_lead(
    report: Report, db_path: str, key: str, existing: set[tuple[str, str]], event: dict[str, Any] | None = None
) -> int:
    """SQLCipher 导出失败降级（key_only）：产带人工解密 playbook 的 VICTIM_DATA Lead，去重 append。"""
    db_name = db_path.rsplit("/", 1)[-1] if db_path else "db"
    lead_value = f"DB(加密未导出):{db_name}"
    dedup = (LeadCategory.VICTIM_DATA.value, lead_value)
    export_note = ("未尝试导出（避免干扰应用）" if event and event.get("export_status") == "not_attempted_non_interference"
                   else "未取得明文导出")
    if dedup in existing:
        old_hint = f"（密钥已截断留存：{key}）" if key else ""
        append_capture_ref(report, LeadCategory.VICTIM_DATA, lead_value,
            scoped_evidence(source=_facade()._RUNTIME_SOURCE, location=db_path,
                            snippet=f"SQLCipher 加密库，{export_note}{old_hint}"[:200], runtime_event=event))
        return 0
    existing.add(dedup)
    key_hint = f"（密钥已截断留存：{key}）" if key else ""
    report.leads.append(
        Lead(
            category=LeadCategory.VICTIM_DATA,
            value=lead_value,
            where_to_request="解密后凭库内 IM 账号/手机号/商户号向对应平台/运营商/支付机构调证。",
            confidence=Confidence.MEDIUM,
            advice="待核",
            source_refs=[
                scoped_evidence(
                    source=_facade()._RUNTIME_SOURCE,
                    location=db_path,
                    snippet=f"SQLCipher 加密库，{export_note}{key_hint}"[:200],
                    runtime_event=event,
                )
            ],
            notes=(
                f"{_VICTIM_DATA_MANUAL_PLAYBOOK} {_VICTIM_DATA_COMPLIANCE_NOTE} "
                f"{_VICTIM_DATA_TIMING_NOTE}"
            ),
        )
    )
    return 1
