"""Owned Windows processes must preserve the native DWORD exit value."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from fxapk.core import proctree


@pytest.mark.skipif(os.name != "nt", reason="Windows DWORD exit codes")
@pytest.mark.parametrize("code", [0, 23, 250, 0x7FFFFFFF, 0x80000000, 0xC0000005, 0xFFFFFFFF])
def test_owned_windows_dword_matches_child(code: int) -> None:
    # Deliberate process exit only. No memory fault is triggered.
    signed = int.from_bytes(code.to_bytes(4, "little"), "little", signed=True)
    cmd = [sys.executable, "-I", "-c", f"import sys;sys.exit({signed})"]
    direct = subprocess.run(cmd, check=False, timeout=15)
    assert direct.returncode == code
    result = proctree.run_owned(cmd, timeout=15)
    assert result.ownership_complete and result.termination_complete
    assert not result.timed_out and not result.forced_tree_kill
    assert result.returncode == direct.returncode and not result.reason_codes


@pytest.mark.skipif(os.name != "nt", reason="Windows DWORD exit codes")
@pytest.mark.parametrize("session", [False, True])
def test_gate_preserves_native_exit_and_refuses_empty_input(session: bool) -> None:
    exe = getattr(sys, "_base_executable", None) or sys.executable
    child = [exe, "-I", "-c", "import sys;sys.exit(-1073741819)"]
    gate = [exe, "-I", "-c", proctree._SESSION_GATE_SOURCE if session else proctree._GATE_SOURCE]
    payload = json.dumps({"cmd": child} if session else child).encode() + b"\n"
    assert subprocess.run(gate, input=payload, check=False, timeout=15).returncode == 0xC0000005
    assert subprocess.run(gate, input=b"", check=False, timeout=15).returncode == 250
