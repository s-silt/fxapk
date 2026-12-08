"""Verify a declared, offline dead-letter replay. Never discover or fetch the next hop.

The public replay format uses an explicit codec list per captured frame. A decoded
`ref:sha256:<hex>` refers to the exact *encoded bytes* of the next frame. The
fixed end marker establishes replay completeness only, not authorship or intent.
No decoded values are returned; unsupported formats remain coverage gaps.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from hashlib import sha256


_MAX_HOPS = 8
_MAX_LAYERS = 4
_MAX_BYTES = 8192
_END = b"replay:end:v1"
_REF = b"ref:sha256:"


@dataclass(frozen=True)
class Frame:
    encoded: bytes
    codecs: tuple[str, ...]


@dataclass(frozen=True)
class Layer:
    codec: str
    input_sha256: str
    output_sha256: str


@dataclass(frozen=True)
class Hop:
    frame_sha256: str
    layers: tuple[Layer, ...]


@dataclass(frozen=True)
class Replay:
    status: str
    hops: tuple[Hop, ...]


def replay_dead_letter(frames: tuple[Frame, ...]) -> Replay:
    """Verify at most eight captured frames; only confirmed predecessor edges may advance."""
    hops: list[Hop] = []
    if type(frames) is not tuple or not 1 <= len(frames) <= _MAX_HOPS:
        return Replay("frame_count_gap", ())
    expected: bytes | None = None
    seen: set[str] = set()
    for index, frame in enumerate(frames):
        if type(frame) is not Frame or type(frame.encoded) is not bytes:
            return Replay("frame_type_gap", tuple(hops))
        data = frame.encoded
        if not 0 < len(data) <= _MAX_BYTES:
            return Replay("frame_size_gap", tuple(hops))
        first = sha256(data).hexdigest()
        if expected is not None and first.encode("ascii") != expected:
            return Replay("next_frame_mismatch", tuple(hops))
        if first in seen:
            return Replay("repeated_frame", tuple(hops))
        seen.add(first)
        if type(frame.codecs) is not tuple or len(frame.codecs) > _MAX_LAYERS:
            return Replay("layer_count_gap", tuple(hops))
        digest = first
        layers: list[Layer] = []

        def gap(status: str) -> Replay:
            return Replay(status, (*hops, Hop(first, tuple(layers))))

        for codec in frame.codecs:
            if type(codec) is not str or len(codec) > 6 or codec not in ("base64", "hex"):
                return gap("unsupported_codec")
            try:
                if codec == "base64":
                    decoded = base64.b64decode(data, validate=True)
                    canonical = base64.b64encode(decoded)
                else:
                    decoded = binascii.unhexlify(data)
                    canonical = binascii.hexlify(decoded)
            except (binascii.Error, ValueError):
                return gap("invalid_layer")
            if canonical != data:
                return gap("noncanonical_layer")
            result = sha256(decoded).hexdigest()
            layers.append(Layer(codec, digest, result))
            data, digest = decoded, result
        hops.append(Hop(first, tuple(layers)))
        if data == _END:
            status = "complete" if index == len(frames) - 1 else "unexpected_trailing_frames"
            return Replay(status, tuple(hops))
        if (len(data) != len(_REF) + 64 or not data.startswith(_REF)
                or any(ch not in b"0123456789abcdef" for ch in data[len(_REF):])):
            return Replay("unsupported_payload", tuple(hops))
        expected = data[len(_REF):]
    return Replay("missing_next_frame", tuple(hops))