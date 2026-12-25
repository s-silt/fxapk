"""历史被动 DNS 的时间窗判定（C3）：纯函数，不读写 enrichment。

时间统一成 epoch 整数秒；日粒度日期按 UTC 日边界（当日 00:00:00Z）折算。一条历史解析记录只有
``[first_seen, last_seen]`` 完整覆盖 ``incident_at``、且区间不早于域名注册时间 ``created`` 时，才可作当前
案件证据；只有 ``last_seen``（VT 这类）构不成区间，恒为批次参考。
"""

from __future__ import annotations

from datetime import UTC, date, datetime
import re

from fxapk.core.models import EvidenceScope

#: 历史解析证据的来源标签（admission 受控集合之一）。
HISTORICAL_DNS_SOURCE = "historical-passive-dns"

_DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
_DIGITS_RE = re.compile(r"\d{1,12}\Z")
_MAX_EPOCH_SECONDS = 253402300799


def to_epoch_seconds(value: object) -> int | None:
    """把 epoch 秒 / ISO 日期 / ISO 时间折成 epoch 整数秒；认不出 → None。

    无时区的 ISO 时间按 UTC 解释。负数、布尔与超出 ``datetime`` 范围的值一律 None。
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= _MAX_EPOCH_SECONDS else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if _DIGITS_RE.fullmatch(text):
        return to_epoch_seconds(int(text))
    try:
        if _DAY_RE.fullmatch(text):
            day = date.fromisoformat(text)
            parsed = datetime(day.year, day.month, day.day, tzinfo=UTC)
        else:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00", 1) if text.endswith("Z") else text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
    except ValueError:
        return None
    delta = parsed - datetime(1970, 1, 1, tzinfo=UTC)
    if delta.days < 0:
        return None
    return to_epoch_seconds(delta.days * 86400 + delta.seconds)


def window_covers_incident(
    first_seen: int | None, last_seen: int | None, created: int | None, incident_at: int | None,
) -> bool:
    """四个时间都已知，且 ``created <= first_seen <= incident_at <= last_seen``。"""
    if first_seen is None or last_seen is None or created is None or incident_at is None:
        return False
    return created <= first_seen and first_seen <= incident_at and incident_at <= last_seen


def window_scope(
    first_seen: int | None, last_seen: int | None, created: int | None, incident_at: int | None,
) -> tuple[EvidenceScope, dict[str, object]]:
    """一条历史解析记录的证据作用域与 provenance。"""
    covers = window_covers_incident(first_seen, last_seen, created, incident_at)
    provenance: dict[str, object] = {
        "window_covers_incident": covers,
        "first_seen": first_seen,
        "last_seen": last_seen,
    }
    return (EvidenceScope.CASE_EVIDENCE if covers else EvidenceScope.BATCH_REFERENCE), provenance


def predates_registration(last_seen: int | None, created: int | None) -> bool:
    """``last_seen < created``：域名注册（或抢注）前的前任持有者记录。"""
    return last_seen is not None and created is not None and last_seen < created
