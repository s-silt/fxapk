"""Packaged static review models stay separate from decoding and evidence."""
import base64
from pathlib import Path
from types import SimpleNamespace

from pytest import MonkeyPatch, importorskip

from fxapk.config.decode import blob_shape_for_review
from fxapk.core.offline_review import _rd1_scorer, _rd4_preclassifier, _rd4_ranker, dex, native


def test_static_weights_have_their_original_hashes() -> None:
    for kernel in (_rd1_scorer, _rd4_preclassifier, _rd4_ranker):
        assert kernel.load_pinned_model() is not None


def test_native_hint_does_not_expose_address(monkeypatch: MonkeyPatch) -> None:
    def score(code: bytes, _entry: int, _abi: str, **_kwargs: object) -> dict[str, object]:
        assert len(code) == 512
        return {"is_crypto_candidate": True, "predicted_primitive": "AES", "confidence": 0.9}

    monkeypatch.setattr(_rd1_scorer, "load_pinned_model", lambda: SimpleNamespace(score_function=score))
    result = native._entry_primitive_hint(
        bytes(1024), [{"flags": 1, "elf_va": 32, "file_offset": 0, "file_size": 1024}],
        "EM_AARCH64", 48,
    )
    assert result == {"evidence_level": "heuristic_candidate", "primitive": "AES", "confidence": 0.9}


def test_blob_advisory_is_bounded_and_does_not_return_decoded_bytes() -> None:
    assert blob_shape_for_review(b"x") is None
    assert blob_shape_for_review(bytes(65_537)) is None
    result = blob_shape_for_review(bytes(range(256)))
    if result is not None:
        assert set(result) == {"evidence_level", "shape", "confidence"}
        assert result["evidence_level"] == "heuristic_candidate"


def test_dex_review_publishes_advisory_for_decoded_targets_only(monkeypatch: MonkeyPatch) -> None:
    importorskip("androguard")
    data = base64.b64decode((Path(__file__).parent / "fixtures/recovery/synthetic.dex.b64").read_bytes())
    options = {"targets": ["LRecoveryFixture;->add(I)I", "LRecoveryFixture;->add(II)I"]}
    result = dex.review(data, options)
    priority = result.pop("dex_review_priority")
    assert priority == {
        "evidence_level": "heuristic_candidate",
        "method": "opcode_metadata_only",
        "target_indices": [1],
        "max_opcodes_per_target": 64,
    }
    assert [row["state"] for row in result["targets"]] == ["missing", "decoded"]
    monkeypatch.setattr(_rd4_ranker, "load_pinned_model", lambda: None)
    assert dex.review(data, options) == result
