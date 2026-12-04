"""Synthetic capture coverage accounting is bounded and deterministic."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from json import dumps
import pytest

from fxapk.dynamic.pcap_ingest import parse_pcap_bytes
from tests.test_pcap_ingest import _wk01_capture

hypothesis = pytest.importorskip("hypothesis")
st = pytest.importorskip("hypothesis.strategies")


@hypothesis.given(st.integers(8, 128), st.integers(2, 12))
@hypothesis.settings(max_examples=12, database=None)
def test_wk01_serial_and_parallel_parse_bytes_match(length: int, packets: int) -> None:
    capture = _wk01_capture(length, packets)

    def rendered(data: bytes) -> bytes:
        summary = asdict(parse_pcap_bytes(data))
        return dumps(summary, sort_keys=True, default=sorted).encode()

    inputs = [capture, capture[: len(capture) // 2], capture]
    assert len(parse_pcap_bytes(capture).flows) == 2
    expected = list(map(rendered, inputs))
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(rendered, inputs)) == expected
    assert expected[0] == expected[2]
