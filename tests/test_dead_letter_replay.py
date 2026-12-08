"""Only inert public fixtures are used for replay verification."""

import base64
from hashlib import sha256

import pytest

from fxapk.config.dead_letter_replay import Frame, replay_dead_letter


END = b"replay:end:v1"


def ref(data: bytes) -> bytes:
    return b"ref:sha256:" + sha256(data).hexdigest().encode("ascii")


def test_nested_chain_binds_exact_next_encoded_frame():
    tail = Frame(base64.b64encode(END), ("base64",))
    middle = Frame(ref(tail.encoded).hex().encode(), ("hex",))
    inner = base64.b64encode(ref(middle.encoded))
    head = Frame(inner.hex().encode(), ("hex", "base64"))
    result = replay_dead_letter((head, middle, tail))
    assert result.status == "complete"
    assert [r.frame_sha256 for r in result.hops] == [
        sha256(f.encoded).hexdigest() for f in (head, middle, tail)
    ]
    x, y = result.hops[0].layers
    assert x.input_sha256 == result.hops[0].frame_sha256
    assert x.output_sha256 == y.input_sha256 == sha256(inner).hexdigest()
    assert y.output_sha256 == sha256(ref(middle.encoded)).hexdigest()
    assert "ref:sha256:" not in repr(result)
    assert replay_dead_letter((head, tail)).status == "next_frame_mismatch"
    assert replay_dead_letter((head,)).status == "missing_next_frame"


@pytest.mark.parametrize(("frame", "status"), [
    (Frame(b"", ()), "frame_size_gap"),
    (Frame(b"x" * 8193, ()), "frame_size_gap"),
    (Frame(END, ("hex",) * 5), "layer_count_gap"),
    (Frame(b"unexpected", ()), "unsupported_payload"),
    (Frame(b"ref:sha256:" + b"G" * 64, ()), "unsupported_payload"),
    (Frame(b"!", ("base64",)), "invalid_layer"),
    (Frame(b"Zh==", ("base64",)), "noncanonical_layer"),
    (Frame(b"FF", ("hex",)), "noncanonical_layer"),
    (Frame(END, ("unknown",)), "unsupported_codec"),
])
def test_fails_closed(frame, status):
    assert replay_dead_letter((frame,)).status == status


def test_boundaries_do_not_clip_to_success():
    end = Frame(END, ())
    assert replay_dead_letter(()).status == "frame_count_gap"
    assert replay_dead_letter((end,) * 9).status == "frame_count_gap"
    assert replay_dead_letter((end, end)).status == "unexpected_trailing_frames"


def test_partial_layer_evidence_and_no_unbound_next_hop():
    partial = Frame(b"21", ("hex", "base64"))
    result = replay_dead_letter((partial,))
    assert result.status == "invalid_layer"
    assert [layer.codec for layer in result.hops[0].layers] == ["hex"]
    unbound = replay_dead_letter((Frame(ref(END), ()), Frame(b"other", ())))
    assert unbound.status == "next_frame_mismatch"
    assert len(unbound.hops) == 1