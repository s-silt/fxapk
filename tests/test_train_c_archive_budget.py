"""Normal tiny ZIP members exercise aggregate-budget boundaries without malformed archives."""
from __future__ import annotations

from io import BytesIO
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

import pytest

from fxapk.core import apk


def _extract(stream: BytesIO, member: ZipInfo) -> tuple[bytes, str]:
    # This fixture only uses ASCII names and ordinary headers without extras.
    local = {
        "file_name_length": len(member.filename),
        "extra_field_length": 0,
        "compressed_size": member.compress_size,
        "uncompressed_size": member.file_size,
        "compression_method": member.compress_type,
    }
    central = {
        "filename": member.filename,
        "relative_offset_of_local_file_header": member.header_offset,
    }
    return apk._bounded_extract_file_based_on_header_info(stream, local, central)


@pytest.mark.parametrize(
    ("method", "indicator"),
    [(ZIP_STORED, "STORED"), (ZIP_DEFLATED, "DEFLATED")],
)
def test_normal_members_spend_exact_aggregate_budget(
    monkeypatch: pytest.MonkeyPatch, method: int, indicator: str
) -> None:
    monkeypatch.setattr(apk, "_OTHER_TOTAL_LIMIT_BYTES", 5)
    with BytesIO() as stream, ZipFile(stream, "w") as archive:
        archive.writestr("first", b"ab", compress_type=method)
        archive.writestr("second", b"cde", compress_type=method)
        archive.writestr("third", b"f", compress_type=method)
        first, second, third = archive.infolist()
        stream.seek(0)
        with apk._measure_other_decoding(0) as work:
            assert _extract(stream, first) == (b"ab", indicator)
            assert _extract(stream, second) == (b"cde", indicator)
            with pytest.raises(apk.ZipEntryTooLargeError) as failure:
                _extract(stream, third)
            assert failure.value.resource_budget
        assert work.bytes_used == 5

        # An independent measurement has no carry-over from the exhausted read.
        with apk._measure_other_decoding(0) as independent:
            assert _extract(stream, third) == (b"f", indicator)
        assert independent.bytes_used == 1
