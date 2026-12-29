"""Real synthetic arm64 execution and report tampering checks for return evidence."""
from __future__ import annotations

import importlib.util
import struct
import sys

import pytest

from fxapk.core.proctree import run_owned
from fxapk.core.upload_config.macho import Image
from fxapk.core.upload_config.model import Gap
from fxapk.core.upload_config.objc_guest import Classes
from fxapk.core.upload_config.presentation import project_upload
from tests.test_upload_initializers import ENTRY, RET, ROOT, _image
from tests.test_upload_projection import _outputs
from tests.test_upload_resources import _repeated


def _class_image() -> Image:
    contents = bytearray(_image([ENTRY], {ENTRY: [RET]}))
    struct.pack_into("<Q", contents, 0x1500, 0x2510)
    struct.pack_into("<5Q", contents, 0x1510, 0x2540, 0, 0, 0, 0x2600)
    struct.pack_into("<5Q", contents, 0x1540, 0, 0, 0, 0, 0x2640)
    struct.pack_into("<Q", contents, 0x1608, 24)
    struct.pack_into("<Q", contents, 0x1620, 0x2680)
    struct.pack_into("<II3Q", contents, 0x1680, 24, 1, 0x1C00, 0, ENTRY)
    image = Image(bytes(contents))
    image.sections.update(
        __objc_classlist=(0x2500, 8), __objc_data=(0x2510, 88), __objc_const=(0x2600, 0x100)
    )
    image.bindings[0x2518] = "_OBJC_CLASS_$_NSObject"
    return image


def test_local_class_uses_method_metadata_and_instance_size():
    image = _class_image()
    cls = Classes(image).resolve(0x2510)
    assert cls is not None and cls.size == 24 and cls.instance == {"dataWithContentsOfFile:": ENTRY}
    image.bindings[0x2518] = "_OBJC_CLASS_$_Unresolved"
    with pytest.raises(Gap, match="objc_metadata_unsupported"):
        Classes(image).resolve(0x2510)


@pytest.mark.parametrize("failure", ["truncated", "non_text", "foreign_class", "ambiguous"])
def test_reject_unsupported_object_layout(failure):
    image = _class_image()
    if failure == "truncated":
        image.sections["__objc_const"] = (0x2600, 0x88)
    elif failure == "non_text":
        image.sections["__text"] = (0x1700, 64)
    elif failure == "foreign_class":
        image.sections["__objc_data"] = (0x2510, 40)
    else:
        image.sections["__objc_classlist"] = (0x2500, 16)
        image.blob = image.blob[:0x1508] + image.blob[0x1500:0x1508] + image.blob[0x1510:]
    with pytest.raises(Gap):
        Classes(image).resolve(0x2510)


def _native_cases():
    from fxapk.core.upload_config.initializer import HALT, ONCE_RETURN, Initializer

    def observe(words, service=False, starts=None):
        raw = _image([ENTRY], {ENTRY: words})
        if service:
            original = b"_unknown_service\0\x90"
            raw = raw.replace(original, b"_objc_release\0\x90".ljust(len(original), b"\0"))
        img = Image(raw)
        if starts:
            img.function_starts = starts
        return Initializer(img, ROOT, "org.example.demo", {}).run(allow_empty=True)["initializer_runs"][0]

    def branch(addr, link=False):
        return (0x94000000 if link else 0x14000000) | ((addr - ENTRY) // 4)

    ok = observe([RET])
    assert ok["completed"] and ok["return_kind"] == "ret" and ok["return_site"] == hex(ENTRY)
    ok = observe([branch(0x1B00)], True)
    assert ok["completed"] and ok["return_kind"] == "modeled_tail_call"
    assert ok["return_service"] == "objc_release" and ok["return_stub"] == "0x1b00"
    for words, expected in (
        ([branch(HALT)], "initializer_return_unverified"),
        ([branch(HALT, True)], "initializer_return_unverified"),
        ([0xD61F03C0], "initializer_return_unverified"),  # BR LR
        ([branch(ONCE_RETURN)], "once_return_unverified"),
        ([0xD10043FF, RET], "initializer_stack_unbalanced"),
        ([branch(0x1B00)], "unsupported_system_service"),
    ):
        r = observe(words)
        assert r["started"] and not r["completed"] and r["stop"] == expected, r
        assert not {"return_site", "return_kind"}.intersection(r)
    r = observe([branch(ENTRY + 4), RET], starts=[ENTRY, ENTRY + 4])
    assert not r["completed"] and r["stop"] == "initializer_return_unverified"
    guest = Initializer(_class_image(), ROOT, "org.example.demo", {})
    pointer = guest._allocate_local(0x2510)
    assert guest.ptr(pointer) == 0x2510
    assert guest._dispatch("dataWithContentsOfFile:", pointer) and guest.pc() == ENTRY
    assert guest.methods == 1
    try:
        guest._mutex("_pthread_mutex_init", pointer + 8, 0)
    except Gap as exc:
        assert str(exc) == "guest_mutex_unsupported"
    else:
        raise AssertionError("object was too small for a mutex")
    try:
        guest._once_enter(0x2000, 0)
    except Gap as exc:
        assert str(exc) == "once_block_unsupported"
    else:
        raise AssertionError("missing callback was accepted")
    assert guest.once_completed == 0 and guest.ptr(0x2000) == 0


@pytest.mark.skipif(sys.platform == "darwin", reason="bounded workers require enforceable memory limits")
def test_guest_returns_and_unresolved_transfers():
    if importlib.util.find_spec("unicorn") is None:
        pytest.skip("optional review dependency unavailable")
    child = run_owned(
        [sys.executable, "-c", "from tests.test_upload_objc import _native_cases; _native_cases()"],
        timeout=30,
        memory_bytes=3 * 1024**3,
        max_stdout_bytes=2048,
        max_stderr_bytes=8192,
    )
    assert child.returncode == 0 and not child.reason_codes, child.stderr


def _strict():
    r = _repeated()
    lib = r["libraries"][0]
    lib["return_check"] = "arm64-control-flow/1"
    first, last = lib["initializer_runs"]
    first.update(guest_method_count=0, once_completed=0, stop_site="0x104",
                 runtime_boundary="method_registration", stop="external_runtime_registration")
    last.update(guest_method_count=3, once_completed=1, return_kind="modeled_tail_call",
                return_site="0x124", return_limit="0x128", return_stub="0x500", return_service="objc_release")
    return r


def test_project_legacy_and_checked_returns_separately():
    d, h = _outputs(_strict())
    assert d["initializers_return_verified"] == 1 and d["initializer_guest_methods"] == 3
    assert "已核验尾调用返回" in h and "缺少外部方法注册服务" in h
    assert "0x124" in h and "0x104" in h
    legacy, _ = _outputs(_repeated())
    assert legacy["initializers_return_verified"] == 0 and legacy["initializers_completed"] == 1


@pytest.mark.parametrize("idx,field,value", [
    (0, "return_site", "0x104"), (0, "runtime_boundary", "other"), (0, "stop_site", None),
    (1, "return_kind", "ret"), (1, "return_stub", "0x124"), (1, "return_site", "0x128"),
    (1, "return_site", "0x110"), (1, "return_service", "external"), (1, "stop_site", "0x124"),
    (1, "guest_method_count", True), (1, "once_completed", -1), (1, "return_limit", "0x101"),
])
def test_contradictory_return_evidence_is_not_published(idx, field, value):
    r = _strict()
    r["libraries"][0]["initializer_runs"][idx][field] = value
    d, h = _outputs(r)
    view = project_upload({"platform": r["platform"], "sample_sha256": r["sample_sha256"], "upload_config": r})
    assert view and view["status"] == "unverified" and not view["targets"]
    assert d["status"] == "unknown" and not d["candidate_ips"] and r["targets"][0]["url"] not in h
