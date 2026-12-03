"""Packaged static review models stay separate from decoding and evidence."""
from types import SimpleNamespace

from pytest import MonkeyPatch

from fxapk.config.decode import blob_shape_for_review
from fxapk.core.offline_review import _rd1_scorer, _rd4_preclassifier, _rd4_ranker, native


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

