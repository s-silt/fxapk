"""Public, inert inputs only. No dynamic loader is used by this suite."""

import json
from pathlib import Path
import struct

import pytest

from tools import train_a_fixture_factory as factory


def test_source_matches_reviewed_checkout():
    root = Path(__file__).resolve().parents[1]
    assert (root / "tests/fixtures/w21_compiled/fixture.c").read_bytes().replace(b"\r\n", b"\n") == factory.SOURCE


def test_toy_header_fails_closed():
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, 3, 183, 1)
    good = bytes(header) + b"toy_fixture_native\0"
    assert len(factory.inspect_elf(good)) == 64
    for bad in (b"", good[:64], b"x" + good[1:], good[:18] + b"xx" + good[20:], good + bytes(factory.LIMIT)):
        with pytest.raises(ValueError):
            factory.inspect_elf(bad)


def test_unavailable_cli_is_not_a_pass(monkeypatch, capsys):
    monkeypatch.setattr(factory.shutil, "which", lambda *a, **kw: None)
    assert factory.main() == 2
    assert json.loads(capsys.readouterr().out) == {"status": "unavailable", "scope": "toy_elf_only"}

def test_rd6_smoke_keeps_production_unmodified(monkeypatch, capsys):
    from tools import rd6_sealed_cpu as rd6

    model = Path(__file__).resolve().parents[1] / "fxapk/rules/app_type_calibrated_weights.v1.json"
    monkeypatch.setattr("sys.argv", ["rd6", "--samples-per-family", "2", "--verify-model", str(model)])
    rd6.main()
    result = json.loads(capsys.readouterr().out)
    assert result["device"] == "CPU"
    assert result["fit_samples"] == 2000
    assert result["production_promoted"] is False
    assert result["family_ranges"] == {"train": [0, 999], "holdout_a": [1000, 1199], "holdout_b": [1200, 1399]}