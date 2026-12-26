"""用隔离 venv 里的真实 ASC 跑合成 DEX。没有该 venv 时跳过，不把替身当成 ASC。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from fxapk.core import dex_query as dq
from fxapk.core.dex_query import DexQueryLimits, query_apk
from tests.fixtures.dex_query.dexgen import build_dex, sample_classes, wide_classes, zip_bytes
from tests.test_dex_query_versions import _ASC_RELEASES

_VENV = Path(os.environ.get("FXAPK_ASC_TEST_PYTHON", sys.executable))


def _missing_asc_live(detail: str) -> None:
    """缺 ASC 真跑件时 skip；FXAPK_REQUIRE_ASC_LIVE=1 时 fail。"""
    if os.environ.get("FXAPK_REQUIRE_ASC_LIVE") == "1":
        pytest.fail(f"{detail}——本环境声明必须真跑、缺件是 CI 配置错误")
    pytest.skip(detail)


def _require_worker() -> list[str]:
    if not _VENV.exists():
        _missing_asc_live("隔离 ASC venv 不存在")
    probe = subprocess.run(
        [str(_VENV), "-I", "-c", "import droidasc, fxapk_asc.worker"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        _missing_asc_live("隔离 venv 里没有 droidasc 或 fxapk-asc")
    return [str(_VENV), "-I", "-m", "fxapk_asc.worker"]


def _apk_handler_names(apk: Path) -> list[str]:
    script = (
        "import json, mmap, sys\n"
        "try:\n"
        "    from droidasc.asc_client.apk.loader import _parse_cd_dex_entries\n"
        "except ModuleNotFoundError as exc:\n"
        "    if exc.name != 'droidasc.asc_client.apk':\n"
        "        raise\n"
        "    from droidasc.asc_client.apk_handler import _parse_cd_dex_entries\n"
        "with open(sys.argv[1], 'rb') as handle:\n"
        "    mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)\n"
        "    print(json.dumps([item[0] for item in _parse_cd_dex_entries(mapped)]))\n"
    )
    result = subprocess.run(
        [str(_VENV), "-I", "-c", script, str(apk)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _asc_on_041(directory: Path) -> dict[str, object]:
    dex = build_dex(sample_classes(), version="041").data
    script = (
        "import json, sys\n"
        "from droidasc.asc_core.findrefs.findrefs_manager import FindRefManager\n"
        "from droidasc.asc_core.utils.tinydex import DEX\n"
        "data = open(sys.argv[1], 'rb').read()\n"
        "try:\n"
        "    dex = DEX(data)\n"
        "    FindRefManager(dex).find_ref({'string': 'xref-token-example'})\n"
        "    print(json.dumps({'raised': False}))\n"
        "except Exception as exc:\n"
        "    print(json.dumps({'raised': True, 'type': type(exc).__name__}))\n"
    )
    path = directory / "a0-dex041.bin"
    path.write_bytes(dex)
    result = subprocess.run(
        [str(_VENV), "-I", "-c", script, str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    payload = json.loads(result.stdout) if result.stdout else {"raised": True, "type": "no-stdout"}
    payload["returncode"] = result.returncode
    return payload


def test_live_asc_matches_independent_offsets_for_every_zip_location(tmp_path: Path) -> None:
    worker = _require_worker()
    sample = build_dex(sample_classes())
    wide = build_dex(wide_classes())
    unsupported = build_dex(sample_classes(), version="041")
    apk = tmp_path / "members.apk"
    apk.write_bytes(zip_bytes([
        ("classes.dex", sample.data),
        ("classes2.dex", sample.data),
        ("extra.dex", wide.data),
        ("assets/payload.dex", wide.data),
        ("future.dex", unsupported.data),
        ("broken.dex", b"not-a-dex"),
    ]))
    upstream = _apk_handler_names(apk)
    assert "classes.dex" in upstream
    assert "classes2.dex" in upstream
    assert "extra.dex" not in upstream
    assert "assets/payload.dex" not in upstream
    started = time.perf_counter()
    receipt = query_apk(
        apk,
        ["xref-token-example", "xref-token-\U0001F4A1", "missing-token-example"],
        worker_argv=worker,
        limits=DexQueryLimits(timeout_sec=60),
    )
    elapsed_ms = (time.perf_counter() - started) * 1000
    by_name = {item["name"]: item for item in receipt["members"]}
    for name in ("classes.dex", "classes2.dex"):
        row = by_name[name]
        assert row["status"] == "hit"
        assert [(hit["descriptor"], hit["file_offset"], hit["offset"]) for hit in row["hits"]] == [
            (hit.descriptor, hit.file_offset, hit.code_unit_offset) for hit in sample.hits
        ]
    for name in ("extra.dex", "assets/payload.dex"):
        row = by_name[name]
        assert row["status"] == "hit"
        assert [(hit["descriptor"], hit["file_offset"], hit["offset"]) for hit in row["hits"]] == [
            (hit.descriptor, hit.file_offset, hit.code_unit_offset) for hit in wide.hits
        ]
    assert by_name["future.dex"]["status"] == "unsupported"
    assert by_name["future.dex"]["hits"] == []
    assert by_name["broken.dex"]["status"] == "failed"
    assert by_name["broken.dex"]["hits"] == []
    assert receipt["consumption"]["memory_limit_enforced"] is True
    evidence = {
        "provider_version": receipt["provider_version"],
        "provider_revision": receipt["provider_revision"],
        "elapsed_ms": round(elapsed_ms, 3),
        "peak_job_memory_bytes": receipt["consumption"]["peak_memory_bytes"],
        "memory_limit_enforced": True,
        "process_limit_enforced": receipt["consumption"]["process_limit_enforced"],
        "platform": sys.platform,
        "apk_handler_names": upstream,
        "dex041_asc_attempt": _asc_on_041(tmp_path),
        "jadx": "not available",
        "members": {
            name: {
                "status": row["status"],
                "reason": row["reason"],
                "precision": row["precision"],
                "hits": row["hits"],
            }
            for name, row in by_name.items()
        },
    }
    (tmp_path / "a0-members.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def test_live_asc_queries_dex_040_member(tmp_path: Path) -> None:
    """dex\\n040 成员经真实 ASC worker 查询命中，命中位置与独立生成器一致；041 仍判不支持。"""
    worker = _require_worker()
    sample = build_dex(sample_classes(), version="040")
    assert sample.data[:8] == b"dex\n040\x00"
    unsupported = build_dex(sample_classes(), version="041")
    apk = tmp_path / "dex040.apk"
    apk.write_bytes(zip_bytes([("classes.dex", sample.data), ("future.dex", unsupported.data)]))
    receipt = query_apk(
        apk,
        ["xref-token-example"],
        worker_argv=worker,
        limits=DexQueryLimits(timeout_sec=60),
    )
    by_name = {item["name"]: item for item in receipt["members"]}
    row = by_name["classes.dex"]
    assert row["status"] == "hit"
    assert row["hits"]
    assert [(hit["descriptor"], hit["file_offset"], hit["offset"]) for hit in row["hits"]] == [
        (hit.descriptor, hit.file_offset, hit.code_unit_offset) for hit in sample.hits
    ]
    assert by_name["future.dex"]["status"] == "unsupported"
    assert by_name["future.dex"]["hits"] == []


def test_live_installed_provider_matches_independent_manifest() -> None:
    worker = _require_worker()
    script = (
        "import hashlib, importlib.metadata, json\n"
        "import droidasc.asc_core.findrefs.findrefs_manager as findrefs\n"
        "digest = hashlib.sha256(open(findrefs.__file__, 'rb').read()).hexdigest()\n"
        "print(json.dumps({'version': importlib.metadata.version('droidasc'),"
        " 'findrefs_sha256': digest}))\n"
    )
    result = subprocess.run(
        [str(_VENV), "-I", "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    version = payload["version"]
    assert version == dq.PINNED_VERSION
    assert payload["findrefs_sha256"] == _ASC_RELEASES[version]["findrefs_sha256"]
    caps = dq.capabilities(worker_argv=worker)
    assert caps["available"] is True
    assert caps["reason"] is None
    assert caps["provider_version"] == dq.PINNED_VERSION
    assert caps["provider_revision"] == _ASC_RELEASES[version]["revision"]


def test_asc_worker_accepts_dex_040_and_enforces_regular_file_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """fxapk_asc/worker.py 必须接受 dex\\n040\\x00 魔数并对成员/请求执行常规文件与大小上限检查。"""
    import importlib.util

    worker_path = Path(__file__).parents[1] / "plugins/fxapk-asc/src/fxapk_asc/worker.py"
    spec = importlib.util.spec_from_file_location("fxapk_asc_worker_unit", worker_path)
    assert spec is not None and spec.loader is not None
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)

    assert b"040" in worker._SUPPORTED_MAGIC
    assert worker._query_member(b"dex\n041\x00" + b"\x00" * 16, [], 10)["reason"] == "dex_unsupported"

    imported: list[str] = []

    class _FakeDex:
        def __init__(self, _data: bytes) -> None:
            raise RuntimeError("sentinel-reached")

    class _FakeMod:
        DEX = _FakeDex
        FindRefManager = object

    def _fake_import(name: str):  # noqa: ANN202
        imported.append(name)
        return _FakeMod

    monkeypatch.setattr(worker.importlib, "import_module", _fake_import)
    res_040 = worker._query_member(b"dex\n040\x00" + b"\x00" * 16, [], 10)
    assert res_040["reason"] == "input_rejected"
    assert "droidasc.asc_core.utils.tinydex" in imported

    regular = tmp_path / "m.dex"
    regular.write_bytes(b"dex\n040\x00")
    assert worker._read_regular_file(regular, 16) == b"dex\n040\x00"
    with pytest.raises(ValueError, match="input_rejected"):
        worker._read_regular_file(regular, 4)
    with pytest.raises(ValueError, match="input_rejected"):
        worker._read_regular_file(tmp_path, 1024)
