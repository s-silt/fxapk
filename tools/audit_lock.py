"""Check the selected root lock against both installed metadata and the live PyPI receipt."""
from __future__ import annotations

import argparse
from hashlib import sha256
from importlib import invalidate_caches
from importlib.metadata import distributions
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
from typing import Any

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from tools import audit_retry


class AuditError(ValueError):
    def __init__(self, reason: str, *packages: str):
        super().__init__(reason)
        self.packages = sorted(packages)


def read_lock(path: Path) -> tuple[dict[str, str], list[str]]:
    return _parse_lock(path.read_bytes())


def _parse_lock(content: bytes) -> tuple[dict[str, str], list[str]]:
    pins: dict[str, str] = {}
    skipped: set[str] = set()
    for line in content.decode("utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        req = Requirement(line)
        name = canonicalize_name(req.name)
        specs = list(req.specifier)
        if (name in pins or name in skipped or req.url or req.extras or len(specs) != 1
                or specs[0].operator != "==" or "*" in specs[0].version):
            raise AuditError("AUDIT_LOCK_INVALID", name)
        version = str(Version(specs[0].version))
        if req.marker and not req.marker.evaluate():
            skipped.add(name)
        else:
            pins[name] = version
    if not pins:
        raise AuditError("AUDIT_LOCK_EMPTY")
    return pins, sorted(skipped)


def _compare(expected: dict[str, str], actual: dict[str, str], stage: str) -> None:
    missing = expected.keys() - actual.keys()
    extra = actual.keys() - expected.keys()
    if missing:
        raise AuditError(f"AUDIT_{stage}_MISSING", *missing)
    if extra:
        raise AuditError(f"AUDIT_{stage}_UNEXPECTED", *extra)
    wrong = [name for name, version in expected.items() if Version(actual[name]) != Version(version)]
    if wrong:
        raise AuditError(f"AUDIT_{stage}_VERSION", *wrong)


def check_installed(site: Path, pins: dict[str, str]) -> list[str]:
    if not site.is_dir():
        raise AuditError("AUDIT_SITE_INVALID")
    invalidate_caches()
    installed: dict[str, str] = {}
    for dist in distributions(path=[str(site)]):
        if not dist.metadata.get("Name") or not dist.version:
            raise AuditError("AUDIT_SITE_INVALID")
        name = canonicalize_name(dist.metadata["Name"])
        if name in installed:
            raise AuditError("AUDIT_SITE_DUPLICATE", name)
        installed[name] = dist.version
    if not installed:
        raise AuditError("AUDIT_SITE_EMPTY")
    outside = (installed.keys() - pins.keys()) & {"pip", "wheel", "setuptools", "fxapk"}
    _compare(pins, {k: v for k, v in installed.items() if k not in outside}, "SITE")
    return sorted(outside)


def _group_ids(vulns: list[Any]) -> list[list[str]]:
    groups: list[set[str]] = []
    for item in vulns:
        if not isinstance(item, dict) or not isinstance(item.get("aliases"), list):
            raise AuditError("AUDIT_REPORT_INVALID")
        labels = [item.get("id"), *item["aliases"]]
        if not all(isinstance(label, str) and label.strip() for label in labels):
            raise AuditError("AUDIT_REPORT_INVALID")
        merged = set(labels)
        for group in groups.copy():
            if not group.isdisjoint(merged):
                merged.update(group)
                groups.remove(group)
        groups.append(merged)
    return sorted(sorted(group) for group in groups)


def verify_report(pins: dict[str, str], data: object) -> dict[str, Any]:
    rows = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not rows:
        raise AuditError("AUDIT_REPORT_INVALID")
    audited: dict[str, str] = {}
    findings = []
    raw = 0
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            raise AuditError("AUDIT_REPORT_INVALID")
        name = canonicalize_name(row["name"])
        if "skip_reason" in row:
            raise AuditError("AUDIT_REPORT_SKIPPED", name)
        if name in audited:
            raise AuditError("AUDIT_REPORT_DUPLICATE", name)
        if not isinstance(row.get("version"), str) or not isinstance(row.get("vulns"), list):
            raise AuditError("AUDIT_REPORT_INVALID", name)
        audited[name] = row["version"]
        raw += len(row["vulns"])
        findings.extend({"package": name, "ids": ids} for ids in _group_ids(row["vulns"]))
    _compare(pins, audited, "REPORT")
    return {"audited": len(audited), "raw_findings": raw, "findings": findings}


def _run(site: Path, lock: Path, receipt: dict[str, Any]) -> str:
    content = lock.read_bytes()
    pins, skipped = _parse_lock(content)
    receipt.update(lock_sha256=sha256(content).hexdigest(), selected=pins, excluded=skipped)
    receipt["outside_lock"] = check_installed(site, pins)
    output: list[tuple[str, str]] = []
    with TemporaryDirectory() as work:
        req = Path(work) / "installed.txt"
        req.write_text("".join(f"{k}=={v}\n" for k, v in sorted(pins.items())), encoding="utf-8")
        outcome = audit_retry.audit(
            str(site), requirements=str(req), invoke=audit_retry.invoke,
            clock=time.monotonic, sleep=time.sleep, log=lambda msg: print(msg, file=sys.stderr),
            emit=lambda stdout, stderr: output.append((stdout, stderr)),
        )
    receipt.update(attempts=outcome.attempts, tool_exit=outcome.code)
    if outcome.reason not in {"AUDIT_COMPLETED", "AUDIT_FAILED"}:
        return outcome.reason
    stdout, stderr = output[0]
    if outcome.code and not stdout.strip():
        if any(s in stderr for s in ("requests.exceptions.", "ServiceError", "ConnectionError", "PyPI")):
            return "AUDIT_SERVICE_ERROR"
        return "AUDIT_TOOL_ERROR"
    try:
        receipt.update(verify_report(pins, json.loads(stdout)))
    except AuditError:
        raise
    except ValueError as exc:
        raise AuditError("AUDIT_REPORT_INVALID") from exc
    if receipt["findings"]:
        return "AUDIT_FINDINGS"
    return "AUDIT_TOOL_ERROR" if outcome.code else "AUDIT_COMPLETED"


def main(site: Path, lock: Path) -> int:
    receipt: dict[str, Any] = {}
    try:
        reason = _run(site, lock, receipt)
    except AuditError as exc:
        reason = str(exc)
        receipt["packages"] = exc.packages
    except (OSError, ValueError) as exc:
        reason = "AUDIT_INPUT_ERROR"
        receipt["error"] = type(exc).__name__
    print(json.dumps({**receipt, "reason": reason}, sort_keys=True))
    return 0 if reason == "AUDIT_COMPLETED" else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--site", required=True)
    parser.add_argument("--lock", required=True, type=Path)
    args = parser.parse_args()
    if not args.site.strip():
        print(json.dumps({"reason": "AUDIT_SITE_INVALID"}))
        raise SystemExit(1)
    raise SystemExit(main(Path(args.site), args.lock))
