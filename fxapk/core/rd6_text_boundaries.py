"""Clause-level anti-fraud/educational text exclusions shared by static extractors."""

import re


WARNING_MARKERS: tuple[str, ...] = (
    "反诈",
    "防诈",
    "警惕",
    "提醒",
    "防范",
    "防骗",
    "谨防",
    "勿信",
    "教育宣传",
    "案例警示",
)
WARNING_RE: re.Pattern[str] = re.compile(
    "|".join(re.escape(m) for m in WARNING_MARKERS)
)
_RE_CLAUSE_SPLIT: re.Pattern[str] = re.compile(r"[。！？!?；;\n]+")


def strip_warning_clauses(text: str) -> str:
    """Drop sentence/clause spans containing anti-fraud or educational warning markers."""
    if not text or WARNING_RE.search(text) is None:
        return text
    af_search = WARNING_RE.search
    kept: list[str] = []
    for raw_clause in _RE_CLAUSE_SPLIT.split(text):
        clause = raw_clause.strip()
        if not clause:
            continue
        if af_search(clause) is not None:
            continue
        kept.append(clause)
    return " ".join(kept)
