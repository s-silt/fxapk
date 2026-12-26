import hashlib
import json
import multiprocessing
import os
import pickle
import subprocess
import sys
import warnings
import struct
from dataclasses import asdict
from pathlib import Path
from zipfile import ZipFile

import pytest

from fxapk.analyzers.unity_il2cpp import (
    METADATA_PATH,
    UnityIL2CPPAnalyzer,
    inspect_literal_table,
)
from fxapk.analyzers.cloaking_fence import CloakingFenceAnalyzer
from fxapk.analyzers.hybrid_container import HybridContainerAnalyzer
from fxapk.core import appframework
from fxapk.core.meta_contract import allowed_meta_keys
from fxapk.report.digest import build_digest
from tests.conftest import FakeContext
from tests.fixtures.dex_query.dexgen import build_dex, sample_classes


def _metadata(version: int) -> bytes:
    # Synthetic layout, not a Unity project or a claim about minor versions.
    header = 272 if version == 24 else 256
    payload = b"https://fixture.test/"
    return (
        struct.pack("<IIIIII", 0xFAB11BAF, version, header, 8, header + 8, len(payload))
        .ljust(header, b"\0")
        + struct.pack("<II", len(payload), 0)
        + payload
    )


def _write_apk(path: Path, metadata: bytes, *, dex: bool = False) -> None:
    with ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b'<manifest package="test.fixture.app"/>')
        archive.writestr(METADATA_PATH, metadata)
        archive.writestr("assets/capacitor.config.json", '{"webDir":"public"}')
        if dex:
            archive.writestr("classes.dex", _dex("invite_required", "Ljava/util/Locale;"))
            archive.writestr("classes2.dex", _dex("getCountry"))


def _dex(*tokens: str) -> bytes:
    return build_dex(sample_classes(), extra_strings=tokens).data


class BoundFake(FakeContext):
    def __init__(self, path: Path, files: dict[str, bytes] | None = None) -> None:
        super().__init__(apk_path=str(path), files={METADATA_PATH: b""} if files is None else files)
        self.sample_sha256 = hashlib.sha256(path.read_bytes()).hexdigest()

    def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
        raise AssertionError("unverified bounded context read")

    def read_file(self, path: str) -> bytes | None:
        raise AssertionError("unverified context read")


@pytest.mark.parametrize("version", [24, 27, 29, 31])
def test_supported_versions(version: int, tmp_path: Path) -> None:
    sample = tmp_path / "test.apk"
    _write_apk(sample, _metadata(version))
    result = UnityIL2CPPAnalyzer().analyze(BoundFake(sample))
    assert allowed_meta_keys(result.analyzer) == {"unity_il2cpp", "unity_il2cpp_literals"}
    assert result.meta["unity_il2cpp"] == {
        "basis": "derived_static",
        "status": "parsed",
        "version": version,
        "literal_count": 1,
        "literal_data_bytes": len(b"https://fixture.test/"),
    }
    # C2 有界字面量回灌：单个合法网络 URL 字面量回灌为端点；清点回执本身仍不携带字面量。
    assert [ep.value for ep in result.endpoints] == ["https://fixture.test/"]
    assert not result.leads and not result.findings
    assert result.meta["unity_il2cpp_literals"]["url_literals"] == 1
    assert build_digest({"meta": result.meta})["static_detection"] == {"unity_il2cpp": result.meta["unity_il2cpp"]}


@pytest.mark.parametrize(("offset", "value"), [(0, 0), (8, 24), (12, 7), (16, 256), (260, 999)])
def test_rejects_bad_literal_spans(offset: int, value: int) -> None:
    raw = bytearray(_metadata(31))
    struct.pack_into("<I", raw, offset, value)
    assert inspect_literal_table(bytes(raw)) == {"status": "invalid"}


def test_unsupported_version_and_truncation() -> None:
    assert inspect_literal_table(_metadata(25)) == {"status": "unsupported_version"}
    assert inspect_literal_table(_metadata(27)[:-1]) == {"status": "invalid"}


def test_no_fallback_no_decoys_and_declaration_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyzer = UnityIL2CPPAnalyzer()
    assert not analyzer.analyze(FakeContext(files={"/" + METADATA_PATH: b""})).meta
    no_cap = analyzer.analyze(FakeContext(files={METADATA_PATH: b""}))
    assert no_cap.meta["unity_il2cpp"]["status"] == "unreadable"

    sample = tmp_path / "test.apk"
    _write_apk(sample, _metadata(29))
    ctx = BoundFake(sample)
    monkeypatch.setattr("fxapk.analyzers.unity_il2cpp.MAX_METADATA_BYTES", 16)
    assert analyzer.analyze(ctx).meta["unity_il2cpp"]["status"] == "over_budget"


@pytest.mark.parametrize("isolated", [False, True])
def test_entrypoint_static_apk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated: bool) -> None:
    from typer.testing import CliRunner

    from fxapk.cli import app

    monkeypatch.setenv("FXAPK_NO_PARALLEL", "1")
    if isolated:
        if sys.platform == "darwin":
            pytest.skip("parser memory enforcement is fail-closed on macOS")
        monkeypatch.setenv("FXAPK_PARSER_TIMEOUT_SEC", "30")
        monkeypatch.setenv("FXAPK_PARSER_MEMORY_MB", "512")
    sample = tmp_path / "sample.apk"
    _write_apk(sample, _metadata(29), dex=True)
    runner = CliRunner()
    output = tmp_path / "reports"
    run = runner.invoke(
        app, ["analyze", str(sample), "--offline", "--no-companion", "--out", str(output)]
    )
    assert run.exit_code == 0, run.output
    reports = list(output.glob("*.json"))
    assert len(reports) == 1
    meta = json.loads(reports[0].read_bytes())["meta"]
    if isolated:
        assert meta["parser_execution"]["status"] == "completed_under_limits"
    run = runner.invoke(app, ["digest", str(reports[0])])
    assert run.exit_code == 0, run.output
    projected = json.loads(run.output)["static_detection"]
    assert projected == {
        "unity_il2cpp": meta["unity_il2cpp"],
        "hybrid_container": meta["hybrid_container"],
        "cloaking_fence": meta["cloaking_fence"],
    }
    assert projected["unity_il2cpp"]["literal_count"] == 1
    assert projected["cloaking_fence"]["indicators_by_source"] == {"packaged_dex": ["invite"]}


def test_spawn_parity_and_replaced_apk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.core import parallel
    from fxapk.core.apk import load_apk
    from fxapk.core.models import AnalysisConfig
    from fxapk.core.snapshot import build_snapshot

    analyzers = [UnityIL2CPPAnalyzer(), CloakingFenceAnalyzer(), HybridContainerAnalyzer()]
    entries = [(analyzer.name, analyzer) for analyzer in analyzers]
    names = [name for name, _ in entries]
    monkeypatch.setattr(parallel, "multiprocessing", multiprocessing.get_context("spawn"))

    def run_worker(snapshot, selected):
        return parallel._run_pool(snapshot, selected, workers=1)

    def run_fresh_interpreter(snapshot, selected):
        # No Pool transport here. Exercise the same worker initializer and dispatch
        # with an actual independent interpreter and a pickled fixture snapshot.
        request = tmp_path / "worker-request.pkl"
        response = tmp_path / "worker-response.pkl"
        request.write_bytes(pickle.dumps((snapshot, selected)))
        subprocess.run([
            sys.executable, "-B", "-c",
            "import pickle, sys; from pathlib import Path; "
            "from fxapk.core.parallel import _worker_init, _worker_analyze; "
            "snapshot, names = pickle.loads(Path(sys.argv[1]).read_bytes()); "
            "_worker_init(snapshot); "
            "Path(sys.argv[2]).write_bytes(pickle.dumps([_worker_analyze(n) for n in names]))",
            str(request), str(response),
        ], check=True, timeout=30)
        return pickle.loads(response.read_bytes())

    extra = tmp_path / "provided.dex"
    extra.write_bytes(_dex("getCountry", "vpn_required"))
    reference_root = os.getenv("FXAPK_TEST_W0B_UNITY_DIR")
    snapshots = []
    for version in (24, 27, 29, 31):
        if reference_root:
            # Optional coordinator-provided benign sources, verified before the run.
            raw = (Path(reference_root) / f"global-metadata-{version}.0.dat").read_bytes()
        else:
            raw = _metadata(version)
        sample = tmp_path / f"unity-{version}.apk"
        _write_apk(sample, raw, dex=True)
        ctx = load_apk(str(sample), AnalysisConfig(online=False), extra_dex=[str(extra)])
        serial = parallel._analyze_serial(ctx, entries)
        snapshot = build_snapshot(ctx)
        try:
            spawned = run_worker(snapshot, names)
        except PermissionError as exc:
            if sys.platform != "win32" or getattr(exc, "winerror", None) != 5:
                raise
            warnings.warn("Windows denied Pool IPC; verifying a fresh process without Pool transport", stacklevel=1)
            run_worker = run_fresh_interpreter
            spawned = run_worker(snapshot, names)

        def encoded(rows):
            assert all(error is None and result is not None for _, result, error in rows)
            # 回灌端点的 Evidence 含枚举字段：按 str 编码，串行与 spawn 两边编码方式一致。
            return json.dumps([asdict(result) for _, result, _ in rows], sort_keys=True, default=str).encode()

        assert encoded(serial) == encoded(spawned)
        assert spawned[0][1].meta["unity_il2cpp"]["version"] == version
        assert spawned[1][1].meta["cloaking_fence"]["indicators_by_source"] == {
            "packaged_dex": ["invite"], "supplied_dex": ["vpn"],
        }
        snapshots.append((sample, snapshot))

    sample, snapshot = snapshots[0]
    _write_apk(sample, _metadata(31), dex=True)
    spawned = run_worker(snapshot, [names[0], names[2]])
    assert spawned[0][2] is None
    assert spawned[0][1].meta["unity_il2cpp"] == {"basis": "derived_static", "status": "unreadable"}

    assert spawned[1][2] is None
    assert spawned[1][1].meta["hybrid_container"]["observations"][0]["status"] == "unreadable"


def test_rejects_nonregular_replacement(tmp_path: Path) -> None:
    sample = tmp_path / "test.apk"
    _write_apk(sample, _metadata(29))
    ctx = BoundFake(sample)
    sample.unlink()
    if hasattr(os, "mkfifo"):
        os.mkfifo(sample)
    else:
        sample.mkdir()
    assert UnityIL2CPPAnalyzer().analyze(ctx).meta["unity_il2cpp"]["status"] == "unreadable"


def test_apk_and_directory_budgets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sample = tmp_path / "test.apk"
    _write_apk(sample, _metadata(29))
    ctx = BoundFake(sample)
    analyzer = UnityIL2CPPAnalyzer()
    with monkeypatch.context() as patch:
        patch.setattr(appframework, "MAX_STATIC_APK_BYTES", sample.stat().st_size - 1)
        assert analyzer.analyze(ctx).meta["unity_il2cpp"]["status"] == "over_budget"
    monkeypatch.setattr(appframework, "_STATIC_DIRECTORY_LIMITS", appframework.Limits(members=1))
    assert analyzer.analyze(ctx).meta["unity_il2cpp"]["status"] == "over_budget"
