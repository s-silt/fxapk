"""Synthetic, unencrypted arm64 dylibs. The native emulator runs only in a bounded child."""

from __future__ import annotations

import importlib.util
import struct
import sys

import pytest

from fxapk.core.proctree import run_owned
from fxapk.core.upload_config import ios
from fxapk.core.upload_config.macho import Image
from fxapk.core.upload_config.model import Gap, Row

ROOT = "Payload/Example.app/"
RET = 0xD65F03C0
ENTRY = 0x1600
PAGE_X1 = 0xB0000001  # ADRP x1, 0x2000 from the test's text segment
STORE = 0xF9000020  # STR x0, [x1]
LOAD = 0xF9400020  # LDR x0, [x1]


def _segment(name: bytes, va: int, prot: int, sections: list[tuple[bytes, int, int, int]]) -> bytes:
    command = struct.pack(
        "<II16s4Q4I",
        0x19,
        72 + len(sections) * 80,
        name,
        va,
        4096,
        va - 4096,
        4096,
        prot,
        prot,
        len(sections),
        0,
    )
    for key, address, size, kind in sections:
        command += struct.pack(
            "<16s16sQQ8I", key, name, address, size, address - 4096, 0, 0, 0, kind, 0, 0, 0
        )
    return command


def _image(
    entries: list[int],
    code: dict[int, list[int]],
    *,
    offsets: bool = False,
    table_kind: int | None = None,
) -> bytes:
    data = bytearray(8192)
    width = 4 if offsets else 8
    kind = (0x16 if offsets else 9) if table_kind is None else table_kind
    text = _segment(
        b"__TEXT",
        0x1000,
        5,
        [
            (b"__text", ENTRY, 0x400, 0),
            (b"__objc_stubs", 0x1A00, 0x80, 0),
            (b"__stubs", 0x1B00, 0x10, 0),
            (b"__objc_methname", 0x1C00, 0x80, 0),
        ],
    )
    writable = _segment(
        b"__DATA",
        0x2000,
        3,
        [
            (b"__data", 0x2000, 16, 0),
            (b"__cfstring", 0x2100, 96, 0),
            (b"__objc_selrefs", 0x2260, 16, 0),
            (b"__got", 0x2280, 32, 0),
            (
                b"__init_offsets" if offsets else b"__mod_init_func",
                0x2400,
                width * len(entries),
                kind,
            ),
        ],
    )
    names = b"\0_uploadMnemonicUrl\0_uploadPrivateKeyUrl\0"
    for i, name in enumerate((b"_uploadMnemonicUrl", b"_uploadPrivateKeyUrl")):
        struct.pack_into(
            "<IBBHQ", data, 0x1C00 + 16 * i, names.index(name), 0xE, 5, 0, 0x2000 + 8 * i
        )
    data[0x1D00 : 0x1D00 + len(names)] = names
    imports = [
        b"_objc_msgSend",
        b"_OBJC_CLASS_$_NSData",
        b"_OBJC_CLASS_$_NSJSONSerialization",
        b"_unknown_service",
    ]
    bindings = b"\x71\x80\x05" + b"".join(b"\x40" + name + b"\0\x90" for name in imports) + b"\0"
    data[0x1E00 : 0x1E00 + len(bindings)] = bindings
    commands = (
        text
        + writable
        + struct.pack("<6I", 2, 24, 0x1C00, 2, 0x1D00, len(names))
        + struct.pack("<12I", 0x22, 48, 0, 0, 0x1E00, len(bindings), 0, 0, 0, 0, 0, 0)
    )
    struct.pack_into("<8I", data, 0, 0xFEEDFACF, 0x100000C, 0, 6, 4, len(commands), 0, 0)
    data[32 : 32 + len(commands)] = commands
    for i, entry in enumerate(entries):
        struct.pack_into(
            "<I" if offsets else "<Q", data, 0x1400 + i * width, entry - 4096 if offsets else entry
        )
    for i, (p, literal) in enumerate(
        [
            (0x2200, b"https://192.0.2.3/submit"),
            (0x2240, b"https://192.0.2.4/submit"),
            (0x2300, ("/" + ROOT + "demo.bin").encode()),
        ]
    ):
        struct.pack_into("<4Q", data, 0x1100 + 32 * i, 0, 0, p, len(literal))
        data[p - 4096 : p - 4096 + len(literal)] = literal
    for i, selector in enumerate(
        [b"dataWithContentsOfFile:", b"JSONObjectWithData:options:error:"]
    ):
        offset = 0xC00 + i * 64
        data[offset : offset + len(selector)] = selector
        struct.pack_into("<Q", data, 0x1260 + i * 8, 4096 + offset)
        # Load the selector and branch to the guest's synthetic objc_msgSend.
        struct.pack_into(
            "<5I",
            data,
            0xA00 + 32 * i,
            PAGE_X1,
            0xF9400021 | ((0x2260 + i * 8 - 8192) << 7),
            0xB0000010,
            0xF9400210 | (0x280 << 7),
            0xD61F0200,
        )
    struct.pack_into("<3I", data, 0xB00, 0xB0000010, 0xF9400210 | (0x298 << 7), 0xD61F0200)
    for address, words in code.items():
        struct.pack_into(f"<{len(words)}I", data, address - 4096, *words)
    return bytes(data)


def _call(site: int, dest: int) -> int:
    return 0x94000000 | ((dest - site) // 4)


def _write(value: int = 0x2100) -> list[int]:
    return [0xD2800000 | (value << 5), PAGE_X1, STORE]


@pytest.mark.parametrize("offsets", [False, True])
def test_loader_order_skips_unmapped_nontext_and_unaligned_entries(offsets):
    entries = [ENTRY + 8, ENTRY, 0x2000, ENTRY + 1, 0x1B00, 0x4000]
    image = Image(_image(entries, {}, offsets=offsets))
    assert image.initializers == [ENTRY + 8, ENTRY, None, None, None, None]


def test_invalid_and_excessive_tables_fail_closed():
    with pytest.raises(Gap, match="unsupported_initializer_table"):
        Image(_image([ENTRY], {}, table_kind=0))
    with pytest.raises(Gap, match="initializer_table_bounds"):
        Image(_image([ENTRY] * 65, {}))
    image = Image(_image([ENTRY], {}))
    with pytest.raises(Gap, match="initializer_table_bounds"):
        image._initializers([(0x2400, 7, 8)])


def test_static_scan_has_no_observation_side_effects_and_stops_at_boundaries():
    code = {ENTRY: [PAGE_X1, LOAD, _call(ENTRY + 8, 0x1A00), RET, *_write()], ENTRY + 32: [RET]}
    image = Image(_image([ENTRY, ENTRY + 32], code))
    row = ios._entry_scan(image, ENTRY, None)
    assert row["scope"] == "entry_linear_static" and row["instruction_count"] == 4
    assert row["stop"] == "return" and row["resource_references"] == ["0x1608"]
    assert row["target_references"] == [{"site": "0x1604", "slot": "0x2000", "access": "read"}]
    assert ios._entry_scan(image, None, None)["status"] == "unavailable"
    assert (
        ios._entry_scan(Image(_image([ENTRY, ENTRY + 8], code)), ENTRY, None)["stop"]
        == "next_entry"
    )


def test_repeated_static_hints_have_a_hard_limit():
    image = Image(_image([ENTRY], {ENTRY: [PAGE_X1, LOAD] * 17 + [RET]}))
    row = ios._entry_scan(image, ENTRY, None)
    assert row["references_truncated"] and len(row["target_references"]) == 16
    assert row["instruction_count"] == 35 and row["stop"] == "return"


def _inspect(entries: list[int], code: dict[int, list[int]]) -> tuple[Row, Row]:
    result: Row = {"libraries": [], "gaps": [], "targets": [{"prior": True}]}
    ios.inspect_dylib(
        result,
        ROOT + "Example.dylib",
        _image(entries, code),
        ROOT,
        "org.example.demo",
        {ROOT + "demo.bin": b'{"example": 1}'},
    )
    return result, result["libraries"][0]


def _check_guest(scenario: str):
    if scenario == "sequential":
        result, lib = _inspect(
            [ENTRY, ENTRY + 32, ENTRY + 64],
            {
                ENTRY: [*_write(), RET],
                ENTRY + 32: [RET],
                ENTRY + 64: [PAGE_X1, LOAD, STORE | (1 << 10), RET],
            },
        )
        runs = lib["initializer_runs"]
        assert lib["initializers_started"] == lib["initializers_completed"] == 3, lib
        assert [r["context"] for r in runs] == ["initial", "sequential", "sequential"]
        assert [r["target_indices"] for r in runs] == [[1], [], [2]]
        assert [t["initializer_index"] for t in result["targets"][1:]] == [0, 2]
        assert [t["slot"] for t in result["targets"][1:]] == ["0x2000", "0x2008"]
        assert all(t["runtime_observed"] is False for t in result["targets"][1:])
    elif scenario == "repeat":
        result, lib = _inspect(
            [ENTRY, ENTRY + 32, ENTRY + 64],
            {ENTRY: [*_write(), RET], ENTRY + 32: [RET], ENTRY + 64: [*_write(), RET]},
        )
        assert [r["target_indices"] for r in lib["initializer_runs"]] == [[1], [], [1]]
        assert lib["destinations_observed"] == 1 and len(result["targets"]) == 2
        assert result["targets"][1]["additional_writes"] == [
            {"initializer_index": 2, "write": "0x1648"}
        ]
    elif scenario == "unknown_object":
        _, lib = _inspect(
            [ENTRY],
            {ENTRY: [*_write(), 0xD2800000 | (0x2A00 << 5), _call(ENTRY + 16, 0x1A00), RET]},
        )
        row = lib["initializer_runs"][0]
        assert row["started"] and not row["completed"] and row["target_indices"] == [1]
        assert row["stop"] == "objc_object_not_modeled" and row["stop_site"] == "0x1610"
        assert row["static_scan"]["stop_call"]["kind"] == "objc_stub"
        assert not row["read_indices"] and not lib["reads"]
    elif scenario == "fault":
        result, lib = _inspect(
            [ENTRY, ENTRY + 32, ENTRY + 64],
            {
                ENTRY: [*_write(), _call(ENTRY + 12, 0x1B00), _call(ENTRY + 16, 0x1A00), RET],
                ENTRY + 32: [PAGE_X1, LOAD, STORE | (1 << 10), RET],
                ENTRY + 64: [*_write(0x2120), RET],
            },
        )
        first, second, third = lib["initializer_runs"]
        assert lib["initializers_started"] == 3 and lib["initializers_completed"] == 2, lib
        assert first["stop"] == "unsupported_system_service" and first["stop_site"] == "0x160c"
        assert first["static_scan"]["stop_call"]["kind"] == "external_stub"
        assert first["static_scan"]["resource_references"] == ["0x1610"]
        assert not lib["reads"] and not first["read_indices"]
        assert first["target_indices"] == [1] and third["target_indices"] == [2]
        assert second["context"] == "fresh_after_failure" and not second["target_indices"]
        assert lib["destinations_observed"] == 1
        assert result["targets"][1]["url"] != result["targets"][2]["url"]
        assert "initializer_incomplete" in result["gaps"] and lib["status"] == "observed"
    elif scenario == "limits":
        entries = [ENTRY + 4 * i for i in range(9)]
        entries[1] = 0x2000
        result, lib = _inspect(entries, {ENTRY: [RET] * 9})
        runs = lib["initializer_runs"]
        assert lib["initializers_started"] == lib["initializers_completed"] == 7, lib
        assert not runs[1]["started"] and runs[1]["stop"] == "unsupported_initializer"
        assert not runs[8]["started"] and runs[8]["stop"] == "initializer_budget"
        assert runs[8]["static_scan"]["stop"] == "return"
        assert lib["status"] == "incomplete" and lib["reason"] == "no_observed_destination"
        assert "additional_initializers_not_run" in result["gaps"]
    elif scenario == "resources":
        # Preserve LR, call Foundation data and JSON models, restore LR.
        entry = ENTRY + 16
        code = [
            0xAA1E03F3,
            PAGE_X1,
            LOAD | (0x288 << 7),
            0xD2800002 | (0x2140 << 5),
            _call(entry + 16, 0x1A00),
            0xAA0003E2,
            PAGE_X1,
            LOAD | (0x290 << 7),
            _call(entry + 32, 0x1A20),
            0xAA1303FE,
            RET,
        ]
        _, lib = _inspect([ENTRY, entry], {ENTRY: [RET], entry: code})
        first, second = lib["initializer_runs"]
        assert lib["initializers_completed"] == 2, lib
        assert first["read_indices"] == first["document_indices"] == []
        assert second["read_indices"] == second["document_indices"] == [0]
        assert lib["reads"][0]["initializer_index"] == lib["documents"][0]["initializer_index"] == 1
        assert lib["documents"][0]["last_file_read"] == ROOT + "demo.bin"
        assert lib["documents"][0]["field_count"] == 1
    else:
        raise AssertionError(scenario)


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
@pytest.mark.parametrize(
    "scenario", ["sequential", "repeat", "unknown_object", "fault", "limits", "resources"]
)
def test_bounded_guest(scenario):
    if importlib.util.find_spec("unicorn") is None:
        pytest.skip("optional review dependency unavailable")
    child = run_owned(
        [
            sys.executable,
            "-c",
            "import sys; from tests.test_upload_initializers import _check_guest; _check_guest(sys.argv[1])",
            scenario,
        ],
        timeout=20,
        memory_bytes=3 * 1024**3,
        max_stdout_bytes=1024,
        max_stderr_bytes=4096,
    )
    assert child.returncode == 0 and not child.reason_codes, child.stderr
