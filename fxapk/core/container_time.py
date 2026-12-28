"""样本容器（ZIP）中央目录条目时间摘要：构建流水线一次写出的条目时间可作为“构建时间”的印证基准。"""

from __future__ import annotations

import calendar
import datetime
import logging
import zipfile
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from fxapk.core.evidence_archive import ArchiveError, Limits, _directory_budget

logger = logging.getLogger(__name__)

PLACEHOLDER_BEFORE_YEAR = 2010
SINGLE_SESSION_SECONDS = 86400
MAX_DIRECTORY_ENTRIES = 200_000
_BASIS = "zip_central_directory_mtime"
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"


def summarize_entry_times(date_times: Iterable[Sequence[int]]) -> dict[str, Any] | None:
    entries = 0
    placeholders = 0
    stamps: list[datetime.datetime] = []
    for fields in date_times:
        entries += 1
        try:
            year, month, day, hour, minute, second = fields
            stamp = datetime.datetime(year, month, day, hour, minute, second)
        except (TypeError, ValueError):
            placeholders += 1
            continue
        if stamp.year < PLACEHOLDER_BEFORE_YEAR:
            placeholders += 1
        else:
            stamps.append(stamp)
    if not entries:
        return None
    earliest = min(stamps) if stamps else None
    latest = max(stamps) if stamps else None
    single_session = bool(
        earliest is not None and latest is not None
        and (latest - earliest).days * 86400 + (latest - earliest).seconds <= SINGLE_SESSION_SECONDS
    )
    return {
        "basis": _BASIS,
        "timezone": "unknown",
        "entries": entries,
        "placeholder_entries": placeholders,
        "earliest": earliest.strftime(_TIME_FORMAT) if earliest is not None else None,
        "latest": latest.strftime(_TIME_FORMAT) if latest is not None else None,
        "single_session": single_session,
    }


def container_entry_time(path: Path) -> dict[str, Any] | None:
    try:
        if not path.is_file():
            return None
        limits = Limits(members=MAX_DIRECTORY_ENTRIES)
        with path.open("rb") as stream:
            size = path.stat().st_size
            _directory_budget(stream, size, limits)
            stream.seek(0)
            with zipfile.ZipFile(stream) as archive:
                infos = archive.infolist()
        if len(infos) > MAX_DIRECTORY_ENTRIES:
            return None
        return summarize_entry_times(info.date_time for info in infos)
    except (OSError, zipfile.BadZipFile, ArchiveError, ValueError, EOFError, NotImplementedError) as exc:
        logger.debug("[container] 中央目录条目时间读取失败：%s", type(exc).__name__)
        return None


def container_build_epoch(summary: object) -> int | None:
    if not isinstance(summary, dict):
        return None
    if summary.get("basis") != _BASIS or summary.get("timezone") != "unknown" or summary.get("single_session") is not True:
        return None
    latest = summary.get("latest")
    if not isinstance(latest, str):
        return None
    try:
        stamp = datetime.datetime.strptime(latest, _TIME_FORMAT)
    except ValueError:
        return None
    return calendar.timegm(stamp.timetuple())
