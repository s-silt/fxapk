"""Constructor stops, static continuations and independent guest block witnesses."""

from __future__ import annotations

import importlib.util
import sys
from types import SimpleNamespace

import pytest

from fxapk.core.proctree import run_owned
from fxapk.core.upload_config import ios
from fxapk.core.upload_config.ios_boundary import observed_boundary, review_boundary
from fxapk.core.upload_config.macho import Image, Segment
from fxapk.core.upload_config.model import Gap, Row
from tests.test_upload_initializers import ENTRY, LOAD, PAGE_X1, RET, ROOT, STORE, _call, _image

_IMPORT = 0x1B00
_SINGLETON = 0x1A20
_TRAP = 0x5000000


def _review_image(words: list[int]) -> Image:
    image = Image(_image([ENTRY], {ENTRY: words}))
    image.function_starts = [ENTRY, ENTRY + 4 * len(words)]
    image.sections["__cstring"] = (0x2200, 32)
    image.sections["__objc_classrefs"] = (0x2288, 8)
    image.bindings[0x2288] = "_OBJC_CLASS_$_UIApplication"
    image.blob = image.blob.replace(
        b"JSONObjectWithData:options:error:",
        b"sharedApplication\0".ljust(len(b"JSONObjectWithData:options:error:"), b"\0"),
    )
    return image


def _lifecycle_image(*, tail: bool = False) -> Image:
    # CBNZ X3, +24; class reference; direct transfer to the Objective-C stub.
    transfer = _call(ENTRY + 12, _SINGLETON)
    return _review_image(
        [
            0xB5000003 | (6 << 5),
            PAGE_X1,
            LOAD | (0x288 << 7),
            transfer & 0x7FFFFFFF if tail else transfer,
            _call(ENTRY + 16, 0x1A00),
            RET,
            RET,
        ]
    )


def _lifecycle_row(image: Image) -> Row:
    blocks = [
        (ENTRY, ENTRY),
        (ENTRY + 4, ENTRY + 12),
        (_SINGLETON, _SINGLETON + 16),
        (_TRAP, _TRAP),
    ]
    return {
        "started": True,
        "completed": False,
        "stop": "application_state_unavailable",
        "stop_site": hex(ENTRY + 12),
        "runtime_boundary": "application_lifecycle",
        "boundary_observation": observed_boundary(image, blocks, _TRAP, ENTRY + 12),
    }


def _registration_image(words: list[int]) -> tuple[Image, Row]:
    # Static fixture only. Do not load an external service or call it.
    image = _review_image(words)
    image.bindings[0x2298] = "_method_setImplementation"
    blocks = [(ENTRY, ENTRY), (_IMPORT, _IMPORT + 8), (_TRAP, _TRAP)]
    return image, {
        "started": True,
        "completed": False,
        "stop": "external_runtime_registration",
        "stop_site": hex(ENTRY),
        "runtime_boundary": "method_registration",
        "boundary_observation": observed_boundary(image, blocks, _TRAP, ENTRY),
    }


def test_separate_static_alternative_from_observed_branch():
    image = _lifecycle_image()
    row = _lifecycle_row(image)
    proof = row["boundary_observation"]
    assert proof["branch_site"] == hex(ENTRY) and proof["branch_taken"] is False
    assert proof["branch_next"] == hex(ENTRY + 4) and proof["branch_target"] == hex(ENTRY + 24)
    result = review_boundary(image, ENTRY, row, set())
    assert result["status"] == "analyzed" and result["issues"] == []
    assert result["instruction_count"] == 7 and result["after_stop_instructions"] == 2
    assert result["branch_around_stop"] and result["conditionals"] == 1
    assert result["application_calls"] == result["resource_calls"] == 1
    assert not result["runtime_observed"] and result["reachability"] == "unknown"
    assert result["call_sites"][1]["after_stop"] and not row["completed"]


def test_direct_import_and_tail_counts_do_not_claim_external_success():
    image, row = _registration_image(
        [
            _call(ENTRY, _IMPORT),
            _call(ENTRY + 4, _IMPORT),
            _call(ENTRY + 8, _IMPORT) & 0x7FFFFFFF,
        ]
    )
    result = review_boundary(image, ENTRY, row, set())
    assert result["direct_calls"] == 2 and result["registrations"] == 3
    assert result["registrations_after_stop"] == 2 and result["registration_tail_calls"] == 1
    assert result["after_stop_calls"] == 1 and result["after_stop_instructions"] == 2
    assert [c["transfer"] for c in result["call_sites"]] == ["bl", "bl", "b"]
    assert not row["completed"] and "return_kind" not in row


def test_address_operand_is_not_target_or_guest_access():
    image, row = _registration_image(
        [
            _call(ENTRY, _IMPORT),
            PAGE_X1,
            0x91000022 | (8 << 10),
            PAGE_X1,
            STORE,
            PAGE_X1,
            0x91000022 | (0x100 << 10),
            RET,
        ]
    )
    result = review_boundary(image, ENTRY, row, {0x2000})
    assert result["destination_refs"] == result["candidate_refs"] == result["address_literals"] == 1
    assert [(q["kind"], q["access"]) for q in result["data_sites"]] == [
        ("candidate", "address"),
        ("destination", "write"),
        ("address_literal", "address"),
    ]
    assert result["runtime_observed"] is False
    assert "url" not in result and "192.0.2." not in str(result)


def test_indirect_branch_truncates_following_control_flow_and_preserves_unknowns():
    image, row = _registration_image(
        [
            _call(ENTRY, _IMPORT),
            0xD61F0000,
            _call(ENTRY + 8, _IMPORT),
            RET,
        ]
    )
    result = review_boundary(image, ENTRY, row, set())
    assert result["status"] == "partial" and result["unresolved_transfers"] == 1
    assert result["unresolved_sites"] == [hex(ENTRY + 4)]
    assert result["registrations"] == 2 and result["registrations_after_stop"] == 0
    assert result["after_stop_instructions"] == 1


def test_unreachable_call_after_return_is_not_in_continuation():
    image, row = _registration_image([_call(ENTRY, _IMPORT), RET, _call(ENTRY + 8, _IMPORT), RET])
    result = review_boundary(image, ENTRY, row, set())
    assert result["after_stop_calls"] == 0 and result["registrations_after_stop"] == 0
    assert result["after_stop_instructions"] == 1 and result["direct_calls"] == 2


@pytest.mark.parametrize(
    "fault", ["caller", "service", "receiver", "overlap", "link", "bounds", "site", "state"]
)
def test_boundary_mismatch_has_no_clean_status(fault):
    image = _lifecycle_image()
    row = _lifecycle_row(image)
    if fault == "caller":
        row["boundary_observation"]["site"] = hex(ENTRY)
    elif fault == "service":
        image.bindings[0x2280] = "_unmodeled"
    elif fault == "receiver":
        image.bindings[0x2288] = "_OBJC_CLASS_$_Other"
    elif fault == "overlap":
        image.initializers.append(ENTRY + 4)
    elif fault == "link":
        row.pop("boundary_observation")
    elif fault == "bounds":
        image.function_starts.clear()
    elif fault == "site":
        row.pop("stop_site")
    elif fault == "state":
        row["completed"] = True
    result = review_boundary(image, ENTRY, row, set())
    assert result["status"] in ("partial", "unavailable") and result["issues"]
    assert not result["runtime_observed"]


def test_static_record_budget_and_cycle():
    seq = [_call(ENTRY + 4 * i, _IMPORT) for i in range(65)]
    image, row = _registration_image([*seq, 0x14000000])  # B to itself
    result = review_boundary(image, ENTRY, row, set())
    assert result["status"] == "partial" and "call_sites_limit" in result["issues"]
    assert len(result["call_sites"]) == 64 and result["registrations"] == 65
    assert result["after_stop_instructions"] == 65


def test_oversized_body_is_not_silently_clipped():
    image = _lifecycle_image()
    row = _lifecycle_row(image)
    image.sections["__text"] = (ENTRY, 4100)
    image.function_starts = [ENTRY, ENTRY + 4100]
    image.segments = [Segment(0x1000, 8192, 0, 8192, 5)]
    result = review_boundary(image, ENTRY, row, set())
    assert result["status"] == "unavailable" and result["issues"] == ["function_window_limit"]
    assert "after_stop_calls" not in result


def test_invalid_url_prefix_is_not_an_address():
    image, row = _registration_image(
        [_call(ENTRY, _IMPORT), PAGE_X1, 0x91000022 | (0x100 << 10), RET]
    )
    image.blob = image.blob.replace(b"https://192.0.2.3/submit", b"https://                ")
    result = review_boundary(image, ENTRY, row, set())
    assert result["address_literals"] == 0 and result["data_sites"] == []


def test_stale_site_and_wrong_import_block_are_rejected():
    image = _lifecycle_image()
    blocks = [(ENTRY + 4, ENTRY + 12), (_SINGLETON, _SINGLETON + 16), (_TRAP, _TRAP)]
    assert observed_boundary(image, blocks, _TRAP, ENTRY + 16) is None
    assert observed_boundary(image, blocks, _TRAP + 4, ENTRY + 12) is None
    blocks[1] = (0x1A00, 0x1A10)
    assert observed_boundary(image, blocks, _TRAP, ENTRY + 12) is None


def test_conflicting_slot_bindings_are_rejected():
    blob = bytearray(_image([ENTRY], {ENTRY: [RET]}))
    first = blob.index(b"\x71\x80\x05\x40_objc_msgSend")
    # Rewind the dyld binding position before the next symbol.
    pos = blob.index(b"\x40_OBJC_CLASS_$_NSData", first)
    blob[pos : pos + 3] = b"\x71\x80\x05"
    blob[pos + 3] = 0x40
    with pytest.raises(Gap, match="ambiguous_import_binding"):
        Image(bytes(blob))


def test_conflicting_import_sections_are_rejected():
    blob = _image([ENTRY], {ENTRY: [RET]})
    with pytest.raises(Gap, match="ambiguous_import_section"):
        Image(blob.replace(b"__objc_stubs", b"__stubs\0\0\0\0\0"))


@pytest.mark.parametrize(
    "msg,expected",
    [
        ("unicorn_runtime_separate_test_detail", "unicorn_runtime_unavailable"),
        ("unrelated_test_detail", "initializer_or_image_unsupported"),
    ],
)
def test_runtime_failure_detail_is_never_exported(msg, expected, monkeypatch):
    def fail(*_args):
        raise ValueError(msg)

    monkeypatch.setitem(
        sys.modules, "fxapk.core.upload_config.initializer", SimpleNamespace(Initializer=fail)
    )
    result: Row = {"libraries": [], "gaps": [], "targets": []}
    ios.inspect_dylib(
        result, ROOT + "fixture.dylib", _image([ENTRY], {ENTRY: [RET]}), ROOT, "org.example", {}
    )
    assert result["gaps"] == [expected, "additional_initializers_not_run", "initializer_incomplete"]
    row = result["libraries"][0]["initializer_runs"][0]
    assert msg not in str(result) and row["stop"] == expected and not row["started"]


def _guest_lifecycle():
    from fxapk.core.upload_config.initializer import Initializer

    for tail in (False, True):
        image = _lifecycle_image(tail=tail)
        guest = Initializer(image, ROOT, "org.example", {})
        out = guest.run(allow_empty=True)
        (first,) = out["initializer_runs"]
        assert first["started"] and not first["completed"]
        assert first["stop"] == "application_state_unavailable" and first["stop_site"] == hex(
            ENTRY + 12
        )
        assert first["boundary_observation"]["branch_taken"] is False
        assert not out["reads"] and not out["observations"] and "return_kind" not in first
        scan = review_boundary(image, ENTRY, first, set())
        assert scan["status"] == "analyzed"
        assert scan["after_stop_instructions"] == (0 if tail else 2)
    image = _lifecycle_image()
    image.bindings[0x2288] = "_OBJC_CLASS_$_Other"
    run = Initializer(image, ROOT, "org.example", {}).run(allow_empty=True)["initializer_runs"][0]
    assert run["stop"] == "objc_selector_not_modeled" and "runtime_boundary" not in run


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_lifecycle_stops_before_any_post_call_and_tracks_tail_site():
    if importlib.util.find_spec("unicorn") is None:
        pytest.skip("optional review dependency unavailable")
    child = run_owned(
        [
            sys.executable,
            "-c",
            "from tests.test_upload_boundaries import _guest_lifecycle; _guest_lifecycle()",
        ],
        timeout=20,
        memory_bytes=3 * 1024**3,
        max_stdout_bytes=1024,
        max_stderr_bytes=4096,
    )
    assert child.returncode == 0 and not child.reason_codes, child.stderr
