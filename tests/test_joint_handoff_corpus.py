"""Replay the shared synthetic producer inventory from the consumer repository."""

import hashlib
import json
import os
import shutil
import zipfile
from pathlib import Path

import pytest

from fxapk.core.fetch_intake import run

ROOT = Path(__file__).parent / "fixtures" / "fxbridge_v1"


@pytest.mark.parametrize("case", json.loads((ROOT / "index.json").read_bytes()), ids=lambda row: row["case"])
def test_sealed_handoff_inventory(case, tmp_path):
    archive = ROOT / case["file"]
    assert archive.stat().st_size == case["size"]
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == case["sha256"]
    tail = archive.read_bytes()[-22:]
    has_final_directory = tail.startswith(b"PK\x05\x06") and tail[-2:] == b"\x00\x00"
    assert has_final_directory is case["valid_task_archive"]
    if case["valid_task_archive"]:
        with zipfile.ZipFile(archive) as package:
            assert package.testzip() is None
    if os.getenv("FX2_REQUIRE_PUBLISHED") != "1":
        return
    producer = shutil.which("fxfetch")
    assert producer, "The joint published check requires the local fxfetch CLI."
    receipt = run(archive, tmp_path / "intake", fxfetch=producer, timeout=120)
    assert receipt["source_sha256"] == case["sha256"] and receipt["online"] is False
    stages = {row["id"]: row["state"] for row in receipt["stages"]}
    if not case["valid_task_archive"]:
        assert receipt["state"] == "failed" and stages["web"] == "failed"
        return
    assert stages["web"] == "ok"
    if case["case"] == "web_only":
        assert stages["packages"] == "not_run"
    elif case["case"] == "broken_apk":
        assert stages["package-001"] != "ok"
    else:
        assert stages["package-001"] == "ok"
    projected = receipt["cross_stage_infrastructure"]
    assert projected["runtime_observed"] is False
    for lead in projected["leads"]:
        assert lead["disposition"] == "infrastructure_lead" and lead["web_source"] == "saved_web_capture"
