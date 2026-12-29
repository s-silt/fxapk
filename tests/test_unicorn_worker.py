"""Direct emulation, worker diagnostics and genuine child-process failures."""

from __future__ import annotations

import faulthandler
import sys
from enum import IntEnum
from pathlib import Path

import pytest

from fxapk.core.offline_review import emulate, runner
from fxapk.core.proctree import run_owned


def _options() -> dict:
    return {
        "format": "raw_aarch64",
        "entry": 0,
        "vectors": [
            {"args": [10, 2], "expected_return": 12},
            {"args": [20, 7], "expected_return": 27},
        ],
    }


def test_direct_emulation_runs_real_vectors_and_preserves_host_diagnostics() -> None:
    enabled = faulthandler.is_enabled()
    options = _options()
    # Extra manifest keys may neither choose a reviewer nor bypass the owned job.
    options.update(kind="trace", id="../untrusted", _artifact_dir="untrusted")
    detail = emulate.review(bytes.fromhex("0000018bc0035fd6"), options)  # add x0,x0,x1; ret
    assert detail["state"] == "ok" and detail["emulation_executed"]
    assert [row["instructions"] for row in detail["vectors"]] == [2, 2]
    assert all(row["returned"] and row["output_matches"] for row in detail["vectors"])
    assert faulthandler.is_enabled() is enabled
    if sys.platform == "win32":
        assert detail["process_isolation"] == {
            "ownership_complete": True,
            "termination_complete": True,
            "memory_limit_enforced": True,
            "returncode": 0,
            "timed_out": False,
            "forced_tree_kill": False,
        }


def test_guest_fault_is_distinct_from_a_worker_exit() -> None:
    detail = emulate.review(bytes.fromhex("000040f9c0035fd6"), _options())  # ldr x0,[x0]; ret
    assert detail["state"] == "failed"
    assert detail["reason_codes"] == ["emulation_fault"]
    assert all(row["fault_code"] and not row["returned"] for row in detail["vectors"])
    if sys.platform == "win32":
        assert detail["process_isolation"]["returncode"] == 0


def test_direct_input_error_remains_a_value_error() -> None:
    with pytest.raises(ValueError, match="^emulation_expected_output_required$"):
        emulate.review(bytes.fromhex("c0035fd6"), {**_options(), "vectors": [{"args": [1]}]})


@pytest.mark.parametrize(("field", "reason"), [
    ({"vectors": ({"args": [1], "expected_return": 1},)}, "emulation_vectors_required"),
    ({"stubs": ()}, "emulation_stub_budget"),
    ({"vectors": [{"args": (1,), "expected_return": 1}]}, "emulation_argument_budget"),
])
def test_direct_json_transport_does_not_coerce_invalid_tuples(field: dict, reason: str) -> None:
    with pytest.raises(ValueError, match=reason):
        emulate.review(bytes.fromhex("c0035fd6"), {**_options(), **field})


class _Number(IntEnum):
    ZERO = 0
    ONE = 1
    TWO = 2
    PAGE = 4096


@pytest.mark.parametrize("field", [
    {"entry": _Number.ZERO},
    {"base": _Number.PAGE},
    {"instruction_limit": _Number.PAGE},
    {"timeout_ms": _Number.PAGE},
    {"vectors": [{"args": [_Number.ONE, 1], "expected_return": 2}]},
    {"vectors": [{"args": [1, 1], "expected_return": _Number.TWO}]},
    {"vectors": [{"args": [{"hex": "00", "size": _Number.ONE, "expected_hex": "00"}]}]},
    {"stubs": [{"address": _Number.PAGE, "return_value": 1, "reason": "fixture"}]},
    {"stubs": [{"address": 4096, "return_value": _Number.ONE, "reason": "fixture"}]},
])
def test_direct_transport_preserves_strict_integer_validation(field: dict) -> None:
    with pytest.raises(ValueError, match="^invalid_integer$"):
        emulate.review(bytes.fromhex("0000018bc0035fd6"), {**_options(), **field})


@pytest.mark.parametrize(("code", "vectors"), [
    ("0000018bc0035fd6", [
        {"args": [3, 4], "expected_return": 7},
        {"args": ["0x03", "0x4"], "expected_return": "0x07"},
    ]),
    ("c0035fd6", [
        {"args": [{"hex": "AB", "size": "0x2", "expected_hex": "ab00"}]},
        {"args": [{"hex": "ab00", "expected_hex": "AB00"}]},
    ]),
])
def test_equivalent_arguments_do_not_count_as_distinct_inputs(code: str, vectors: list) -> None:
    detail = emulate.review(bytes.fromhex(code), {**_options(), "vectors": vectors})
    assert detail["state"] == "partial"
    assert detail["reason_codes"] == ["distinct_validation_inputs_required"]
    assert len(detail["vectors"]) == 2
    assert all(row["returned"] and row["output_matches"] for row in detail["vectors"])


def test_direct_buffer_vectors_can_exceed_manifest_limit() -> None:
    # Five pairs of full-size hexadecimal buffers exceed the 1 MiB manifest cap.
    vectors = []
    for value in range(5):
        data = f"{value:02x}" * 65536
        vectors.append({"args": [{"hex": data, "expected_hex": data}]})
    detail = emulate.review(bytes.fromhex("c0035fd6"), {**_options(), "vectors": vectors})
    assert detail["state"] == "ok"
    assert len(detail["vectors"]) == 5
    assert all(row["outputs"][0]["matches"] for row in detail["vectors"])
    assert len({row["outputs"][0]["sha256"] for row in detail["vectors"]}) == 5


def test_direct_elf_file_size_is_distinct_from_guest_mapping_budget() -> None:
    from tests.test_recovery_pipeline import elf

    # Only the eight bytes of the PT_LOAD segment are mapped into the guest.
    data = elf(bytes.fromhex("0000018bc0035fd6")) + bytes(32 * 1024**2)
    detail = emulate.review(data, {**_options(), "format": "elf", "entry": 0x4000})
    assert detail["state"] == "ok" and all(row["output_matches"] for row in detail["vectors"])
    with pytest.raises(ValueError, match="^emulation_memory_budget$"):
        emulate.review(data, _options())  # A raw image would map all of the bytes.


def test_real_child_nonzero_exit_preserves_logs_and_rejects_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    destination = tmp_path / "result.json"
    code = """
import json, sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({"state": "ok"}), encoding="utf-8")
print("worker started")
print("worker failed after writing", file=sys.stderr)
sys.exit(23)
"""
    execution = run_owned(
        [sys.executable, "-I", "-B", "-c", code, str(destination)],
        timeout=30,
    )
    assert execution.returncode == 23 and destination.is_file()
    detail = runner._worker_receipt(execution, destination, relay_output=True)
    captured = capsys.readouterr()
    assert detail["state"] == "failed" and "review_worker_exit" in detail["reason_codes"]
    assert detail["process_isolation"]["returncode"] == 23
    assert captured.out.strip() == "worker started"
    assert captured.err.strip() == "worker failed after writing"
    assert (tmp_path / "worker.stdout.log").read_text().strip() == captured.out.strip()
    assert (tmp_path / "worker.stderr.log").read_text().strip() == captured.err.strip()


def test_real_child_timeout_cannot_pass_as_guest_failure(tmp_path: Path) -> None:
    execution = run_owned(
        [sys.executable, "-I", "-B", "-c", "import time; time.sleep(60)"],
        timeout=2,
    )
    assert execution.timed_out
    detail = runner._worker_receipt(execution, tmp_path / "result.json", relay_output=True)
    assert detail["state"] == "failed" and "review_worker_timeout" in detail["reason_codes"]
    assert detail["process_isolation"]["timed_out"] is True
    assert "emulation_fault" not in detail["reason_codes"]
