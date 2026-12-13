"""Attribute exact resources from a verified offline handoff to independent APK configuration records."""

from __future__ import annotations

import hashlib
import io
import re
import time
import zipfile
from collections import Counter
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from fxapk.config.decode import decode_config_blob
from fxapk.config.models import DecodeBudget
from fxapk.core import evidence_archive
from fxapk.core.appcrypto import CryptoRecipe
from fxapk.core.handoff_correlator import LIMIT, HandoffCorrelator, Observation
from fxapk.core.offline_review.common import json_value, read_bytes

POLICY_FILE_SHA256 = "89ed337246559597363c44026229e3a063f74748a99492cf53112811d88ac01d"
MAX_APP_BYTES = 64 * 1024**2
MAX_CONFIG = 65536
PUBLIC = frozenset((
    "apps.apple.com", "testflight.apple.com", "play.google.com",  # leak-scan: allow public app stores excluded from case attribution
    "pgyer.com", "fir.im",  # leak-scan: allow public application distribution services used only as exclusions
    "github.com", "githubusercontent.com", "drive.google.com", "pan.baidu.com",  # leak-scan: allow shared public hosting exclusions
    "1drv.ms", "bit.ly", "tinyurl.com",  # leak-scan: allow public shortening services excluded from resource attribution
))
NAMES = frozenset(("config", "settings", "update", "endpoints", "app-config", "appsettings", "app_config",
                   "configuration", "bootstrap"))
APP_FOLDERS = {("assets",), ("assets", "config"), ("res", "raw")}
TYPED = {"updateurl": "static_update", "updatebaseurl": "static_update", "configurl": "static_update",
         "hotupdateurl": "static_update", "gatewayurl": "decoded_config", "apiendpoint": "decoded_config",
         "apiurl": "decoded_config", "backendurl": "decoded_config", "apibaseurl": "decoded_config"}
DECODE_BUDGET = DecodeBudget(max_blob_bytes=MAX_CONFIG, max_depth=3, max_nodes_visited=12,
                             max_work_bytes=MAX_CONFIG*8, max_output_bytes=MAX_CONFIG*2)


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


@lru_cache(maxsize=1)
def _model() -> HandoffCorrelator:
    path = Path(__file__).resolve().parents[1] / "rules" / "handoff_correlator.v1.json"
    if _digest(read_bytes(path, 65536)) != POLICY_FILE_SHA256:
        raise ValueError("correlation_policy_integrity")
    return HandoffCorrelator(path)


def _expired(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise ValueError("intake_time_budget")


def _host(url: object) -> str:
    if not isinstance(url, str) or len(url) > 8192:
        return ""
    try:
        uri = urlsplit(url)
        if uri.scheme in {"http", "https"} and uri.hostname and uri.username is None and uri.port != 0:
            return uri.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except (ValueError, UnicodeError):
        return ""
    return ""


def _public(url: str, redirects: set[str]) -> bool:
    host = _host(url)
    return not host or host in redirects or any(host == suffix or host.endswith("." + suffix) for suffix in PUBLIC)


def _object_storage(url: str) -> bool:
    host = _host(url)
    provider = (
        r"(?:[a-z0-9.-]+\.)?(?:s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|"
        r"oss-[a-z0-9-]+\.aliyuncs\.com|cos\.[a-z0-9-]+\.myqcloud\.com|"
        r"obs\.[a-z0-9-]+\.myhuaweicloud\.com|[a-f0-9]{32}\.r2\.cloudflarestorage\.com)"
    )
    return re.fullmatch(provider, host) is not None


def _assets(raw: bytes, deadline: float) -> dict[str, bytes]:
    stream = io.BytesIO(raw)
    bounds = evidence_archive.Limits(archive_bytes=MAX_APP_BYTES, metadata_bytes=4*1024**2, members=40000)
    evidence_archive._directory_budget(stream, len(raw), bounds)
    found = {}
    with zipfile.ZipFile(stream) as archive:
        for item in archive.infolist():
            _expired(deadline)
            name = PurePosixPath(item.filename)
            if (name.parent.parts not in APP_FOLDERS or name.stem.casefold() not in NAMES
                    or name.suffix.casefold() not in {".json", ".b64", ".conf", ".cfg", ".dat"}):
                continue
            if (item.filename != name.as_posix() or item.filename in found or len(found) >= 12
                    or item.flag_bits & 1 or item.file_size > MAX_CONFIG or item.compress_size > MAX_CONFIG*2):
                raise ValueError("app_config_projection_budget")
            with archive.open(item) as member:
                data = member.read(MAX_CONFIG + 1)
            if len(data) != item.file_size:
                raise ValueError("app_config_size_mismatch")
            found[item.filename] = data
    return found


def _urls(raw: bytes, recipe: CryptoRecipe | None = None) -> list[tuple[str, str, str]]:
    decoded = decode_config_blob(raw, budget=DECODE_BUDGET, recipe=recipe)
    if not decoded.decoded or not decoded.text or (recipe is not None and "aes" not in decoded.decode_chain):
        return []
    try:
        obj = json_value(decoded.text)
    except ValueError:
        return []
    if not isinstance(obj, dict):
        return []
    result = []
    locations = [("", obj), *((k + ".", obj[k]) for k in ("app", "network", "endpoints", "update", "api")
                               if isinstance(obj.get(k), dict))]
    for prefix, fields in locations:
        for key, url in fields.items():
            role = TYPED.get(key.replace("_", "").replace("-", "").casefold())
            if role and isinstance(url, str) and _host(url) and len(key) <= 40:
                result.append((role, url, prefix + key))
    return result


def _verified_har(webroot: Path, handoff: Mapping[str, Any]) -> tuple[str, set[str], list[tuple[str, int, list[int], str]]]:
    meta = handoff.get("har")
    if not isinstance(meta, Mapping):
        return "", set(), []
    if meta.get("path") != "input/observed.har":
        return "", set(), []
    raw = read_bytes(webroot / "input/observed.har", 16*1024**2)
    digest = _digest(raw)
    if meta.get("sha256") != digest:
        raise ValueError("har_digest_mismatch")
    har_doc = json_value(raw)
    log = har_doc.get("log") if isinstance(har_doc, Mapping) else None
    entries = log.get("entries") if isinstance(log, Mapping) else None
    refs = meta.get("entries")
    if not isinstance(entries, list) or not isinstance(refs, list):
        raise ValueError("har_projection_budget")
    if len(entries) != len(refs) or len(entries) > 10000:
        raise ValueError("har_projection_budget")
    redirects = set()
    records = []
    for index, (entry, ref) in enumerate(zip(entries, refs, strict=True)):
        if not isinstance(entry, Mapping) or not isinstance(ref, Mapping):
            raise ValueError("har_pointer_mismatch")
        req = entry.get("request")
        resp = entry.get("response")
        if not isinstance(req, Mapping) or not isinstance(resp, Mapping):
            raise ValueError("har_pointer_mismatch")
        url = req.get("url")
        status = resp.get("status")
        pointer = f"web/observed.har#/log/entries/{index}"
        if ref.get("analysis_location") != pointer or type(status) is not int:
            raise ValueError("har_pointer_mismatch")
        if 300 <= status < 400:
            redirects.add(_host(url))
        if 200 <= status < 300:
            seqs = ref.get("observation_sequences")
            if not isinstance(url, str) or not isinstance(seqs, list):
                raise ValueError("har_pointer_mismatch")
            records.append((url, status, seqs, pointer))
    return digest, redirects, records


def _decoded_members(cfg: Mapping[str, Any], archive: str, sample: str) -> set[tuple[str, str]]:
    if not isinstance(cfg, Mapping):
        return set()
    if cfg.get("source_archive_sha256") != archive or cfg.get("online") is not False or cfg.get("runtime_observed") is not False:
        return set()
    items = cfg.get("items")
    if not isinstance(items, list):
        return set()
    return {(row["source_member"], row["sha256"]) for row in items
            if isinstance(row, Mapping)
            and row.get("state") == "ok" and row.get("decoded") is True and row.get("sample_sha256") == sample
            and row.get("runtime_observed") is False and row.get("source_archive_sha256") == archive
            and isinstance(row.get("source_member"), str) and isinstance(row.get("sha256"), str)}


def _response_rows(webroot: Path, handoff: Mapping[str, Any], archive: str, sample: str, cfg: Mapping[str, Any],
                   records: list, redirects: set[str], deadline: float) -> list[Observation]:
    decoded = _decoded_members(cfg, archive, sample)
    responses = {
        (url, seq)
        for url, _, seqs, _ in records
        for seq in seqs
        if isinstance(seq, (int, str)) and not isinstance(seq, bool)
    }
    materials = handoff.get("materials")
    if not isinstance(materials, list):
        return []
    result = []
    candidates = []
    for item in materials:
        if not isinstance(item, Mapping):
            continue
        src = item.get("source")
        provenance = item.get("provenance")
        if not isinstance(src, Mapping) or not isinstance(provenance, Mapping):
            continue
        url = src.get("source_url", "")
        seq = provenance.get("response_observation_sequence")
        if (not isinstance(url, str) or _public(url, redirects) or src.get("complete") is not True
                or src.get("request_association") != "known" or provenance.get("gaps")
                or not isinstance(seq, (int, str)) or isinstance(seq, bool)
                or (url, seq) not in responses):
            continue
        src_path = src.get("path")
        src_sha = src.get("sha256")
        if not isinstance(src_path, str) or not isinstance(src_sha, str):
            continue
        member_bind = (src_path, src_sha)
        if member_bind in decoded or provenance.get("media_type") in {"application/json", "text/json"}:
            candidates.append((item, member_bind in decoded))
    if len(candidates) > 32:
        raise ValueError("gateway_material_budget")
    for item, native_decoded in candidates:
        _expired(deadline)
        src = item["source"]
        url = src["source_url"]
        size = src.get("size")
        if not native_decoded:
            path = item.get("analysis_path", "")
            if (not isinstance(path, str) or not re.fullmatch(r"input/material-[0-9]{4,8}\.json", path)
                    or type(size) is not int or not 0 < size <= MAX_CONFIG):
                continue
            raw = read_bytes(webroot / path, MAX_CONFIG)
            if _digest(raw) != src["sha256"] or len(raw) != size:
                raise ValueError("saved_gateway_digest_mismatch")
            if not any(role == "decoded_config" and value == url for role, value, _ in _urls(raw)):
                continue
        result.append(Observation("gateway_response", url, src["sha256"], archive, src["path"], True, True, "dedicated"))
    return result


def _member_recipes(meta: Mapping[str, Any], sample: str) -> dict[str, CryptoRecipe]:
    if not isinstance(meta, Mapping):
        return {}
    from fxapk.core.fetch_intake import _extract_explicit_recipes

    candidates, rejected, reasons = _extract_explicit_recipes(
        meta.get("crypto_recipe"), pinned_sample_sha256=sample, provenance_scope="apk-report",
    )
    if rejected or reasons:
        return {}
    matched: dict[str, list[CryptoRecipe]] = {}
    for entry in candidates:
        if (entry.sample_sha256 != sample or entry.recipe.mode.upper() != "GCM"
                or entry.recipe.source_attribution_incomplete or entry.recipe.recipes_truncated):
            continue
        for member in entry.match_members:
            matched.setdefault(member, []).append(entry.recipe)
    return {member: recipes[0] for member, recipes in matched.items() if len(recipes) == 1}


def _app_rows(raw: bytes, archive: str, inherited: set[str], redirects: set[str], deadline: float,
              recipes: dict[str, CryptoRecipe]) -> list[Observation]:
    result = []
    for member, content in _assets(raw, deadline).items():
        digest = _digest(content)
        for kind, url, location in _urls(content, recipes.get(member)):
            if _public(url, redirects):
                continue
            scope = "inherited" if digest in inherited else "dedicated"
            result.append(Observation(kind, url, digest, archive, member + "#" + location, True, True, scope))
    return result


def project(output: Path, handoff: Mapping[str, Any], stages: list[dict], cfg: Mapping[str, Any], archive: str,
            reference: Path | None, deadline: float) -> dict[str, Any]:
    result: dict[str, Any] = {"schema_version": "fxapk.cross-stage-infrastructure.v1", "state": "partial",
        "source_archive_sha256": archive, "policy_file_sha256": POLICY_FILE_SHA256,
        "runtime_observed": False, "leads": [], "reason_codes": []}
    src_archive = handoff.get("source_archive") if isinstance(handoff, Mapping) else None
    if (not isinstance(handoff, Mapping) or not isinstance(stages, list)
            or not stages or not isinstance(stages[0], Mapping) or stages[0].get("state") != "ok"
            or handoff.get("state") != "completed"
            or not isinstance(src_archive, Mapping)
            or src_archive.get("sha256") != archive
            or src_archive.get("integrity_verified") is not True):
        result["reason_codes"] = ["verified_web_report_required"]
        return result
    model = _model()
    har_hash, redirects, records = _verified_har(output / "web", handoff)
    inherited = set()
    if reference is not None:
        raw = read_bytes(reference, MAX_APP_BYTES)
        inherited = {_digest(v) for v in _assets(raw, deadline).values()}
        result["reference_sha256"] = _digest(raw)
        del raw  # Keep only inherited digests while reading the first package.
    source_manifest = handoff.get("source_manifest")
    raw_packages = source_manifest.get("attachments") if isinstance(source_manifest, Mapping) else None
    packages = [p for p in raw_packages if isinstance(p, Mapping)] if isinstance(raw_packages, list) else []
    notes: set[str] = set()
    matches = [s for s in stages if isinstance(s, Mapping) and s.get("state") == "ok" and s.get("package_kind") == "apk"]
    counts = Counter(s.get("sha256") for s in matches if isinstance(s.get("sha256"), str))
    for stage in matches:
        _expired(deadline)
        sample = stage.get("sha256")
        stage_id = stage.get("id")
        if not isinstance(sample, str) or not isinstance(stage_id, str):
            notes.add("sample_binding_incomplete")
            continue
        pkg = next((p for p in packages if p.get("path") == stage.get("source_member") and p.get("sha256") == sample), {})
        pkg_validation = pkg.get("validation")
        if (counts[sample] != 1 or pkg.get("complete") is not True
                or not isinstance(pkg_validation, Mapping) or pkg_validation.get("status") != "passed"
                or stage.get("analysis_status") != "complete" or not re.fullmatch(r"package-[0-9]{3}", stage_id)):
            notes.add("sample_binding_incomplete")
            continue
        pkg_size = pkg.get("size")
        if type(pkg_size) is not int or not 0 < pkg_size <= MAX_APP_BYTES:
            notes.add("app_projection_budget")
            continue
        sample_dir = output / stage_id
        raw = read_bytes(sample_dir / "original.apk", MAX_APP_BYTES)
        if _digest(raw) != sample or len(raw) != pkg_size:
            raise ValueError("source_apk_changed")
        report_raw = read_bytes(sample_dir / "report/original.json")
        report_sha = _digest(report_raw)
        if report_sha != stage.get("json_report_sha256"):
            raise ValueError("static_report_digest_mismatch")
        report = json_value(report_raw)
        if not isinstance(report, Mapping):
            raise ValueError("static_report_sample_mismatch")
        meta = report.get("meta")
        if (not isinstance(meta, Mapping) or report.get("analysis_status") != "complete"
                or meta.get("sample_sha256") != sample or meta.get("online") is not False):
            raise ValueError("static_report_sample_mismatch")
        app = _app_rows(raw, archive, inherited, redirects, deadline, _member_recipes(meta, sample))
        # Do not retain this APK and report across web projection or the next bounded read.
        del raw, report_raw, report, meta
        if not app:
            notes.add("typed_apk_config_unavailable")
            continue
        web = _response_rows(output / "web", handoff, archive, sample, cfg, records, redirects, deadline)
        url = pkg.get("source_url", "")
        if isinstance(url, str) and pkg.get("request_association") == "known" and _object_storage(url) and not _public(url, redirects):
            unique = [p for u, _, _, p in records if u == url]
            if len(unique) == 1 and har_hash:
                web.append(Observation("download_bucket", url, har_hash, archive, unique[0], True, True, "dedicated"))
        if len(app) > LIMIT or len(web) > LIMIT:
            notes.add("observation_budget")
            continue
        for lead in model.correlate(web, app, archive):
            result["leads"].append({**lead, "sample_sha256": sample, "static_report_sha256": report_sha})
    result["leads"].sort(key=lambda row: (-row["score"], row["sample_sha256"], row["kind"], row["location_sha256"]))
    result["state"] = "ranked" if result["leads"] else "insufficient_evidence"
    result["reason_codes"] = sorted(notes)
    return result
