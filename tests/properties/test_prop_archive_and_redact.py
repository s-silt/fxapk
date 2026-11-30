"""Property tests: archive member/index validation, case-package path boundary, report/redact escaping.

All inputs are small synthetic strings; no content is executed. Only the case-package verify tests
write a tiny synthetic report/manifest, inside an owned TemporaryDirectory under the inherited temp dir.
Path resolution uses a non-existent root under the temp dir with ``strict=False`` (pure lexical).
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

import pytest

st = pytest.importorskip("hypothesis.strategies")
given = pytest.importorskip("hypothesis").given
settings = pytest.importorskip("hypothesis").settings

from fxapk.core import evidence_archive as ea  # noqa: E402
from fxapk.core import redact  # noqa: E402
from fxapk.core.case_package import (  # noqa: E402
    ArtifactPathVerdict,
    _has_unsafe_relative_artifact_path,
    create_case_package,
    resolve_package_artifact_path,
    verify_case_package,
)
from fxapk.core.models import Report  # noqa: E402
from fxapk.core.report_io import write_report  # noqa: E402
from fxapk.report.html import _web_lookup_url  # noqa: E402
from fxapk.report.ioc import _csv_safe  # noqa: E402
from fxapk.report.letters import _md_safe  # noqa: E402

_SAFE_SEGMENT = st.text("abcdefghijklmnopqrstuvwxyz0123456789_", min_size=1, max_size=8).filter(
    lambda s: s not in {"con", "prn", "aux", "nul"} and not s.startswith(("com", "lpt"))
)
_SAFE_NAME = st.lists(_SAFE_SEGMENT, min_size=1, max_size=4).map("/".join)
_ROOT = Path(tempfile.gettempdir()) / "fxapk-q1a-prop-root-never-created"


# --- evidence_archive._name -------------------------------------------------

@given(_SAFE_NAME)
def test_archive_name_accepts_plain_relative_names_unchanged(name: str) -> None:
    assert ea._name(name) == name


@given(st.lists(_SAFE_SEGMENT, max_size=3), st.sampled_from(["", ".", "..", "a\\b", "c:d", "x\x00", "e.", "f ", "NUL", "com1.txt"]),
       st.lists(_SAFE_SEGMENT, max_size=3))
def test_archive_name_rejects_any_unsafe_segment(head: list[str], bad: str, tail: list[str]) -> None:
    with pytest.raises(ea.ArchiveError) as info:
        ea._name("/".join([*head, bad, *tail]))
    assert info.value.code == "archive_member_path_invalid"


@given(st.one_of(st.none(), st.integers(), st.binary(), st.just(""), st.just("a" * 4097)))
def test_archive_name_rejects_non_string_empty_and_oversize(value: object) -> None:
    with pytest.raises(ea.ArchiveError):
        ea._name(value)


# --- evidence_archive._json in-memory index duplicate check ---------------

@given(st.dictionaries(st.text(max_size=6), st.integers(), min_size=1, max_size=5), st.data())
def test_index_duplicate_key_always_rejected(unique: dict[str, int], data: st.DataObject) -> None:
    rows = [(k, v) for k, v in unique.items()]
    dup_key = data.draw(st.sampled_from(sorted(unique)))
    rows.insert(data.draw(st.integers(0, len(rows))), (dup_key, 0))
    raw = "{" + ",".join(f"{json.dumps(k)}:{json.dumps(v)}" for k, v in rows) + "}"
    with pytest.raises(ea.ArchiveError) as info:
        ea._json(raw.encode())
    assert info.value.code == "archive_index_duplicate_key"


@given(st.dictionaries(st.text(max_size=6), st.integers(), max_size=5))
def test_index_unique_keys_roundtrip(unique: dict[str, int]) -> None:
    assert ea._json(json.dumps(unique).encode()) == unique


# --- case_package path boundary --------------------------------------------

@given(st.text(max_size=6), st.characters(max_codepoint=31), st.text(max_size=6))
def test_control_characters_make_artifact_path_unsafe(a: str, ctrl: str, b: str) -> None:
    assert _has_unsafe_relative_artifact_path(a + ctrl + b)
    verdict, resolved = resolve_package_artifact_path(_ROOT, a + ctrl + b)
    assert (verdict, resolved) == (ArtifactPathVerdict.UNSAFE, None)


@given(st.sampled_from(["/", "\\", "C:\\", "C:", "c:/", "\\\\srv\\share\\"]), _SAFE_NAME)
def test_absolute_or_anchored_paths_are_unsafe_by_default(anchor: str, name: str) -> None:
    assert _has_unsafe_relative_artifact_path(anchor + name)
    assert resolve_package_artifact_path(_ROOT, anchor + name)[0] is ArtifactPathVerdict.UNSAFE


@given(st.one_of(st.none(), st.integers(), st.binary(), st.just("")))
def test_non_string_or_empty_artifact_path_unsafe(value: object) -> None:
    assert resolve_package_artifact_path(_ROOT, value) == (ArtifactPathVerdict.UNSAFE, None)


@given(_SAFE_NAME)
def test_plain_relative_artifact_path_stays_inside(name: str) -> None:
    verdict, resolved = resolve_package_artifact_path(_ROOT, name)
    assert verdict is ArtifactPathVerdict.INSIDE
    assert resolved is not None and resolved.is_relative_to(_ROOT.resolve())


@given(st.lists(_SAFE_SEGMENT, max_size=3), st.integers(1, 3), _SAFE_SEGMENT)
def test_parent_traversal_past_root_escapes(inner: list[str], extra: int, leaf: str) -> None:
    rel = "/".join([*inner, *([".."] * (len(inner) + extra)), leaf])
    assert resolve_package_artifact_path(_ROOT, rel) == (ArtifactPathVerdict.ESCAPES, None)


def _synthetic_package(root: Path, segments: list[str]) -> Path:
    report_path = root.joinpath(*segments, "report.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report = Report(
        package_name="com.example.synthetic",
        meta={
            "sample_sha256": "a" * 64,
            "tool_version": "1.5.4",
            "ruleset_digest": "b" * 16,
            "closure": {"schema_version": "1.0", "status": "partial"},
        },
        leads=[], endpoints=[], findings=[], analyzer_status=[], analysis_status="complete",
    )
    write_report(report, report_path, render_existing_html=False)
    manifest = root / "case-package.json"
    create_case_package(report_path, manifest, case_id="case-001", producer="analyst-a")
    return manifest


def _rewrite_manifest(manifest: Path, payload: dict) -> None:
    body = {key: value for key, value in payload.items() if key != "package_id"}
    payload["package_id"] = hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    manifest.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


@settings(max_examples=15, deadline=None)
@given(st.lists(_SAFE_SEGMENT, max_size=2), st.integers(0, 8))
def test_verify_rejects_duplicate_resolved_artifact_path_with_index(segments: list[str], pos: int) -> None:
    with tempfile.TemporaryDirectory(dir=tempfile.gettempdir()) as tmp:
        manifest = _synthetic_package(Path(tmp), segments)
        payload = json.loads(manifest.read_text(encoding="utf-8"))
        artifacts = payload["artifacts"]
        original = artifacts[0]
        artifacts.insert(pos % (len(artifacts) + 1), dict(original))
        second = [i for i, item in enumerate(artifacts) if item == original][1]
        _rewrite_manifest(manifest, payload)

        result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert f"artifact[{second}] duplicates an earlier artifact path" in result["issues"]


@settings(max_examples=5, deadline=None)
@given(st.lists(_SAFE_SEGMENT, max_size=2))
def test_verify_unique_artifact_paths_report_no_duplicate(segments: list[str]) -> None:
    with tempfile.TemporaryDirectory(dir=tempfile.gettempdir()) as tmp:
        result = verify_case_package(_synthetic_package(Path(tmp), segments))

    assert not any("duplicates an earlier artifact path" in issue for issue in result["issues"])


_PARENT_SEPARATORS = ["/", "\\"] if os.sep == "\\" else ["/"]


def _append_artifact(manifest: Path, entry: dict) -> int:
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["artifacts"].append(entry)
    index = len(payload["artifacts"]) - 1
    _rewrite_manifest(manifest, payload)
    return index


@settings(max_examples=8, deadline=None, derandomize=True)
@given(st.lists(_SAFE_SEGMENT, max_size=2), st.sampled_from(_PARENT_SEPARATORS))
def test_verify_rejects_parent_segment_even_when_normalizing_inside_root(
    segments: list[str], sep: str
) -> None:
    with tempfile.TemporaryDirectory(dir=tempfile.gettempdir()) as tmp:
        root = Path(tmp)
        manifest = _synthetic_package(root, segments)
        (root / "inner").mkdir(exist_ok=True)
        payload = json.loads(manifest.read_text(encoding="utf-8"))
        report_entry = next(a for a in payload["artifacts"] if a["kind"] == "report")
        report_rel = str(report_entry["path"])
        report_bytes = (root / report_rel).read_bytes()
        copy = root / "inner" / "copy-report.json"
        copy.write_bytes(report_bytes)
        entry = {
            "path": sep.join(["inner", "..", "inner", "copy-report.json"]),
            "kind": "evidence",
            "scope": "case_evidence",
            "size": len(report_bytes),
            "sha256": hashlib.sha256(report_bytes).hexdigest(),
        }
        rel = entry["path"]
        index = _append_artifact(manifest, entry)

        result = verify_case_package(manifest)

    assert result["status"] == "failed"
    assert f"artifact[{index}] has unsafe path" in result["issues"]
    assert all(rel not in issue for issue in result["issues"])


@settings(max_examples=8, deadline=None, derandomize=True)
@given(st.lists(_SAFE_SEGMENT, max_size=2), st.binary(min_size=1, max_size=64))
def test_verify_accepts_dotted_component_that_is_not_a_parent(
    segments: list[str], content: bytes
) -> None:
    with tempfile.TemporaryDirectory(dir=tempfile.gettempdir()) as tmp:
        root = Path(tmp)
        manifest = _synthetic_package(root, segments)
        dotted = root / "a..b"
        dotted.mkdir(exist_ok=True)
        blob = dotted / "blob.bin"
        blob.write_bytes(content)
        entry = {
            "path": "a..b/blob.bin",
            "kind": "reference",
            "scope": "batch_reference",
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        }
        index = _append_artifact(manifest, entry)

        result = verify_case_package(manifest)

    assert not any(f"artifact[{index}]" in issue for issue in result["issues"])


# --- report escaping --------------------------------------------------------

@given(st.one_of(st.none(), st.integers(), st.text(max_size=12)))
def test_csv_safe_neutralizes_formula_triggers(value: object) -> None:
    out = _csv_safe(value)
    plain = "" if value is None else str(value)
    assert out in (plain, "'" + plain)
    if plain.startswith(("\t", "\r", "\n")) or plain.lstrip().startswith(("=", "+", "-", "@")):
        assert out == "'" + plain
    else:
        assert out == plain


_MD_SPECIAL = set("\\`*_{}[]()#+-.!|>&<")


@given(st.text(max_size=24))
def test_md_safe_single_line_and_every_special_escaped(value: str) -> None:
    out = _md_safe(value)
    assert not any(ch.isspace() and ch != " " for ch in out)
    assert "  " not in out and out == out.strip(" ")
    i = 0
    while i < len(out):
        if out[i] == "\\":
            assert i + 1 < len(out) and out[i + 1] in _MD_SPECIAL
            i += 2
        else:
            assert out[i] not in _MD_SPECIAL
            i += 1


@given(st.text(max_size=24))
def test_web_lookup_url_returns_value_or_none(value: str) -> None:
    out = _web_lookup_url(value)
    assert out is None or out == value
    if out is not None:
        assert value.startswith(("http://", "https://")) or value.lower().startswith(("http:", "https:"))
        assert not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)
        assert "\\" not in value


@given(st.sampled_from(["javascript", "data", "file", "vbscript", "ftp"]), st.text("abc:/.", max_size=10))
def test_web_lookup_url_rejects_non_http_schemes(scheme: str, rest: str) -> None:
    assert _web_lookup_url(f"{scheme}:{rest}") is None


# --- redact -----------------------------------------------------------------

_SECRET = st.text("ABCDEFGHIJKLMNOPQRSTUVWXY", min_size=8, max_size=16).map(lambda s: "Z" + s)


@given(st.sampled_from(sorted(redact.SENSITIVE_CATEGORIES)), _SECRET)
def test_sensitive_value_plaintext_never_survives(category: str, secret: str) -> None:
    out = redact.redact_value(category, secret)
    assert isinstance(out, str) and secret not in out


@given(st.sampled_from(sorted(redact.SENSITIVE_CATEGORIES)),
       st.dictionaries(st.just("key"), _SECRET, min_size=1))
def test_sensitive_non_string_value_is_stringified_and_masked(category: str, value: dict) -> None:
    out = redact.redact_value(category, value)
    assert isinstance(out, str) and value["key"] not in out


@given(st.text(max_size=12).filter(lambda c: c not in redact.SENSITIVE_CATEGORIES),
       st.one_of(st.none(), st.text(max_size=12), st.integers()))
def test_non_sensitive_value_passes_through(category: str, value: object) -> None:
    assert redact.redact_value(category, value) is value


@given(_SECRET, _SECRET, _SECRET, _SECRET, st.booleans())
def test_redact_url_drops_userinfo_query_fragment(user: str, pw: str, query: str, frag: str,
                                                  fingerprint: bool) -> None:
    out = redact.redact_url(f"https://{user}:{pw}@example.com/p?q={query}#{frag}",
                            include_fingerprint=fingerprint)
    for secret in (user, pw, query, frag):
        assert secret not in out
    assert out.startswith("https://example.com/p?***#***")


@given(st.text(max_size=16))
def test_redact_url_never_echoes_query_of_arbitrary_input(noise: str) -> None:
    secret = "ZQSECRETQZ"
    out = redact.redact_url(f"{noise}?{secret}", include_fingerprint=False)
    assert secret not in out
