"""Property tests: Phase2 inventory dedup / survey provenance, and low decompression budget parity.

All inputs are small synthetic values. Case packages are written to per-test temp dirs; ZIP
entries are tiny inert in-memory archives decoded through the real bounded extractor.
"""

from __future__ import annotations

import io
import json
import pickle
import struct
import tempfile
import zipfile
from pathlib import Path

import pytest

st = pytest.importorskip("hypothesis.strategies")
hypothesis = pytest.importorskip("hypothesis")
given, settings, HealthCheck = hypothesis.given, hypothesis.settings, hypothesis.HealthCheck

from fxapk.core import apk as apk_mod  # noqa: E402
from fxapk.core import parallel  # noqa: E402
from fxapk.core.models import AnalysisConfig, AnalyzerResult, ComponentSet  # noqa: E402
from fxapk.core.phase2.inventory import build_inventory  # noqa: E402
from fxapk.core.phase2.survey import load_survey  # noqa: E402
from fxapk.core.snapshot import SnapshotContext  # noqa: E402
from tests.phase2_fixtures import write_verified_package  # noqa: E402
from tests.test_phase2_survey import _case  # noqa: E402

_SETTINGS = settings(max_examples=8, deadline=None, derandomize=True,
                     suppress_health_check=[HealthCheck.too_slow])


# --- Phase2 inventory: equal duplicates merge, every location kept ---------

_EVIDENCE_IDS = st.sampled_from(["ev-a", "ev-b", "ev-c"])
_FINDINGS = st.lists(st.lists(_EVIDENCE_IDS, min_size=1, max_size=3), min_size=1, max_size=3)


@_SETTINGS
@given(_FINDINGS)
def test_inventory_dedups_equal_parents_and_keeps_every_location(layout: list[list[str]]) -> None:
    findings = [
        {"id": "RULE-1", "title": "t", "description": "d", "severity": "low",
         "evidences": [{"evidence_id": ev, "scope": "case_evidence", "file": f"f{i}_{j}.java"}
                       for j, ev in enumerate(row)]}
        for i, row in enumerate(layout)
    ]
    expected: dict[str, set[tuple[str, str]]] = {}
    for i, row in enumerate(layout):
        for j, ev in enumerate(row):
            expected.setdefault(ev, set()).add((f"findings[{i}]", f"evidences[{j}]"))
    with tempfile.TemporaryDirectory() as tmp:
        case = Path(tmp) / "case"
        write_verified_package(case, "pkg", findings=findings)
        inventory = build_inventory(case)
        assert not inventory.issues
        assert len(inventory.candidates) == len(expected)
        by_evidence = {c.evidence_id: c for c in inventory.candidates}
        assert set(by_evidence) == set(expected)
        for ev, locations in expected.items():
            actual = by_evidence[ev].evidence_locations
            assert len(actual) == len(set(actual)) == len(locations)
            assert {tuple(loc.rsplit(":", 2)[-2:]) for loc in actual} == locations
        assert build_inventory(case).fingerprint == inventory.fingerprint


# --- Phase2 survey: reset/unknown rows kept one for one with window -------

_ANY_STATE = st.sampled_from(["established", "established_then_reset", "syn_only", "reset", "unknown"])
_NON_POSITIVE_STATE = st.sampled_from(["syn_only", "reset", "unknown"])
_WINDOW = st.sampled_from([None, "w1", "w2"])
_ENDPOINTS = (("100.64.1.1:443", "100.64.1.1", _ANY_STATE),
              ("[2001:db8:0::1]:80", "2001:db8::1", _NON_POSITIVE_STATE))


def _observations(state):  # type: ignore[no-untyped-def]
    return st.lists(st.tuples(state, _WINDOW), min_size=1, max_size=4)


def test_survey_keeps_every_non_established_row_with_window_provenance(tmp_path: Path) -> None:
    case_dir, _, base = _case(tmp_path, captures=2)
    inventory = build_inventory(case_dir)
    source = tmp_path / "survey-input.json"

    @_SETTINGS
    @given(_observations(_ENDPOINTS[0][2]), _observations(_ENDPOINTS[1][2]))
    def check(first: list[tuple[str, str | None]], second: list[tuple[str, str | None]]) -> None:
        survey = dict(base, status="partial", endpoints=[])
        expected = []
        for index, ((ip, peer, _), rows) in enumerate(zip(_ENDPOINTS, (first, second))):
            observations = []
            for row_index, (state, window) in enumerate(rows):
                observations.append({"state": state} if window is None
                                    else {"state": state, "capture_window": window})
                if state != "established":
                    expected.append({
                        "location": f"endpoints[{index}].observations[{row_index}]", "peer": peer,
                        "state": state, "capture_window": window,
                        "capture_window_recorded": window is not None,
                    })
            survey["endpoints"].append({"ip": ip, "observations": observations})
        source.write_text(json.dumps(survey), encoding="utf-8")
        assessed = load_survey(source, inventory=inventory, case_dir=case_dir)
        # Existing contract: summary rows are one for one in original row order.
        assert [c.to_dict() for c in assessed.connections] == expected
        positive = any(state.startswith("established") for state, _ in first)
        assert assessed.established_hosts == (frozenset({"100.64.1.1"}) if positive else frozenset())

    check()


# --- Low decompression budget: serial == worker/snapshot, byte for byte ---

_PATHS = ("a.txt", "b.bin", "c.dat")


def _zip_bytes(files: dict[str, tuple[bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, (data, method) in files.items():
            zf.writestr(name, data, compress_type=method)
    return buffer.getvalue()


class _ZipReader:
    """Owned in-memory ZIP decoded by the real ``_bounded_extract_file_based_on_header_info``."""

    def __init__(self, raw: bytes) -> None:
        self.raw = raw
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            self.infos = {info.filename: info for info in zf.infolist()}

    def get_file(self, path: str) -> bytes:
        info = self.infos[path]
        offset = info.header_offset
        fields = struct.unpack_from("<4sHHHHHIIIHH", self.raw, offset)
        local = {"compression_method": fields[3], "compressed_size": fields[7],
                 "uncompressed_size": fields[8], "file_name_length": fields[9],
                 "extra_field_length": fields[10]}
        # Mirror the real central directory: the extractor falls back to these sizes
        # whenever the local header reports a zero size (e.g. empty entries).
        central = {"filename": path, "relative_offset_of_local_file_header": offset,
                   "compressed_size": info.compress_size, "uncompressed_size": info.file_size}
        data, _ = apk_mod._bounded_extract_file_based_on_header_info(io.BytesIO(self.raw), local, central)
        return data

    def get_files(self) -> list[str]:
        return list(self.infos)


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
@pytest.mark.parametrize("data", [b"", b"\x00", b"ab"])
def test_zip_reader_decodes_tiny_entries_like_zipfile(data: bytes, method: int) -> None:
    raw = _zip_bytes({"e": (data, method)})
    reader = _ZipReader(raw)
    assert reader.infos["e"].compress_type == method
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        assert zf.read("e") == data
    assert reader.get_file("e") == data


class _ReadAnalyzer:
    def __init__(self, name: str, paths: list[str]) -> None:
        self.name = name
        self.paths = paths

    def analyze(self, ctx) -> AnalyzerResult:  # type: ignore[no-untyped-def]
        rows = []
        for path in self.paths:
            data = ctx.read_file(path)
            rows.append(data.hex() if data is not None else ["denied", ctx.file_read_ledger.failure_for(path)])
        return AnalyzerResult(analyzer=self.name, meta={"reads": rows})


def _canonical(rows) -> bytes:  # type: ignore[no-untyped-def]
    return json.dumps([(name, result.meta, result.input_gaps, error) for name, result, error in rows],
                      ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def _worker(raw: bytes, cached: dict[str, bytes]) -> SnapshotContext:
    snapshot = SnapshotContext(
        package_name="com.example.synthetic", manifest_xml="", platform="android",
        config=AnalysisConfig(online=False), apk_path="", extra_dex_paths=[],
        jadx_cache_root=None, jadx_baseline_index=None, permissions=[],
        components=ComponentSet(), dex_strings=(), file_list=list(_PATHS),
        native_libs=[], certificates=[], files=dict(cached),
    )
    clone = pickle.loads(pickle.dumps(snapshot))
    clone._worker_apk = _ZipReader(raw)
    return clone


_ENTRY = st.tuples(st.binary(max_size=6), st.sampled_from([zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED]))
_TASKS = st.lists(st.lists(st.sampled_from(_PATHS), min_size=1, max_size=3), min_size=1, max_size=3)


def test_low_budget_admission_matches_across_serial_and_worker_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    @_SETTINGS
    @given(st.tuples(_ENTRY, _ENTRY, _ENTRY), _TASKS, st.integers(1, 12), st.sampled_from(_PATHS))
    def check(entries, task_paths, limit, prefetched) -> None:  # type: ignore[no-untyped-def]
        monkeypatch.setattr(apk_mod, "_OTHER_TOTAL_LIMIT_BYTES", limit)
        files = dict(zip(_PATHS, entries))
        raw = _zip_bytes(files)
        tasks = [(f"t{i}", _ReadAnalyzer(f"t{i}", paths)) for i, paths in enumerate(task_paths)]

        serial = parallel._analyze_serial(apk_mod.ApkContext(_ZipReader(raw), [], AnalysisConfig(online=False)), tasks)
        same_worker = parallel._analyze_serial(_worker(raw, {}), tasks)
        split = [parallel._invoke_analyzer(_worker(raw, {}), name, analyzer) for name, analyzer in tasks]
        prefetch = parallel._analyze_serial(_worker(raw, {prefetched: files[prefetched][0]}), tasks)

        expected = _canonical(serial)
        assert _canonical(same_worker) == expected
        assert _canonical(split) == expected
        assert _canonical(prefetch) == expected
        for (_, analyzer), (_, result, _) in zip(tasks, serial):
            admitted = 0
            for path, value in zip(analyzer.paths, result.meta["reads"]):
                if isinstance(value, str):
                    assert bytes.fromhex(value) == files[path][0]
                    admitted += len(files[path][0])
                else:
                    assert value == ["denied", "decompression_budget"]
            assert admitted <= limit
        assert apk_mod._other_extract_total_bytes.get() is None

    check()
