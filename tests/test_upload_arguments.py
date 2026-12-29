"""Only synthetic image bytes and bounded register views, no external services."""

from __future__ import annotations

import struct
from types import SimpleNamespace

import pytest

from fxapk.core.upload_config.ios_arguments import inspect_arguments, record_lookup
from fxapk.core.upload_config.ios import _entry_scan
from fxapk.core.upload_config.ios_boundary import observed_boundary, review_boundary
from fxapk.core.upload_config.presentation import project_upload
from tests.test_upload_boundaries import _IMPORT, _TRAP, _lifecycle_image, _lifecycle_row, _review_image
from tests.test_upload_boundary_view import _fixture
from tests.test_upload_initializers import ENTRY, RET, _call


def _application():
    image = _lifecycle_image()
    data = bytearray(image.blob)
    struct.pack_into("<I", data, ENTRY - 4096, 0xB5000013 | (6 << 5))
    image.blob = bytes(data)
    obs = _lifecycle_row(image)["boundary_observation"]
    registers = {0: 7, 1: 0x1C40, 16: _TRAP, 19: 0}
    vm = SimpleNamespace(
        image=image, boundary="application_lifecycle", arg=registers.__getitem__,
        classes={"UIApplication": 7}, obj={7: ("NSClass", "UIApplication")},
        ptr={0x2280: _TRAP, 0x2288: 7, 0x2268: 0x1C40}.__getitem__,
        bound={_TRAP: "_objc_msgSend"}, cstr=lambda addr, size: b"sharedApplication",
    )
    return vm, obs, registers


def _registration():
    # A class lookup followed by a registration boundary. The destination
    # function is a single RET and is never invoked.
    site = ENTRY + 40
    lookup = 0x1B10
    words = [
        0xB0000000, 0x91080000, _call(ENTRY + 8, lookup), 0xAA0003F3,
        0xB0000008, 0xF9400101 | (0x260 << 7),
        0x90000002, 0x91000042 | (0x700 << 10),
        0xB0000003, 0x91000063, _call(site, _IMPORT), RET,
    ]
    image = _review_image(words)
    image.sections["__stubs"] = (_IMPORT, 32)
    image.function_starts.append(0x1700)
    image.bindings.update({0x2288: "_OBJC_CLASS_$_NSDemo", 0x2290: "_objc_getClass", 0x2298: "_MSHookMessageEx"})
    data = bytearray(image.blob)
    data[0x1200:0x1207] = b"NSDemo\0"
    struct.pack_into("<I", data, 0x700, RET)
    struct.pack_into("<3I", data, lookup - 4096, 0xB0000010, 0xF9400210 | (0x290 << 7), 0xD61F0200)
    image.blob = bytes(data)
    registers = {0: 0x2200, 16: _TRAP + 4}
    vm = SimpleNamespace(
        image=image, boundary="method_registration", arg=registers.__getitem__,
        classes={"NSDemo": 7}, obj={7: ("NSClass", "NSDemo")},
        ptr={0x2290: _TRAP + 4, 0x2298: _TRAP, 0x2260: 0x1C00}.__getitem__,
        bound={_TRAP: "_MSHookMessageEx", _TRAP + 4: "_objc_getClass"},
        cstr=lambda addr, size: b"dataWithContentsOfFile:",
        block_history=[(ENTRY, ENTRY + 8), (lookup, lookup + 8), (_TRAP + 4, _TRAP + 4)],
    )
    prior = record_lookup(vm, _TRAP + 4, 7)
    registers.update({0: 7, 1: 0x1C00, 2: 0x1700, 3: 0x2000, 16: _TRAP, 19: 7})
    blocks = [(ENTRY + 12, site), (_IMPORT, _IMPORT + 8), (_TRAP, _TRAP)]
    obs = observed_boundary(image, blocks, _TRAP, site)
    assert obs and prior
    return vm, obs, prior, registers


def test_argument_proof_is_not_a_return_or_invocation():
    vm, obs, prior, _ = _registration()
    proof = inspect_arguments(vm, _TRAP, obs, prior)
    assert proof["service"] == "message_registration" and proof["status"] == "verified"
    assert proof["service_executed"] is False and proof["implementation_site"] == "0x1700"
    assert "NSDemo" not in str(proof) and "dataWithContentsOfFile" not in str(proof)
    assert inspect_arguments(vm, _TRAP, obs, None)["status"] == "unavailable"
    vm.image.bindings[0x2298] = "_method_setImplementation"
    assert inspect_arguments(vm, _TRAP, obs, prior)["status"] == "unavailable"


@pytest.mark.parametrize("register", [0, 1, 2, 3, 16, 19])
def test_registration_requires_each_observed_register(register):
    vm, obs, prior, registers = _registration()
    registers[register] += 8
    assert inspect_arguments(vm, _TRAP, obs, prior)["status"] == "unavailable"


def _receipt(vm, obs, proof, registration=False):
    raw = _fixture(registration=registration)
    row = raw["libraries"][0]["initializer_runs"][0]
    row.update(stop_site=obs["site"], boundary_observation=obs, boundary_arguments=proof)
    row["static_scan"] = _entry_scan(vm.image, ENTRY, row["stop_site"])
    row["boundary_review"] = review_boundary(vm.image, ENTRY, row, set())
    return raw


def _compact(raw):
    view = project_upload(
        {"platform": "ios", "sample_sha256": raw["sample_sha256"], "upload_config": raw}, compact=True,
    )
    assert view is not None
    return view


@pytest.mark.parametrize("mutation", [
    "none", "zero", "slot", "selector", "service", "invocation", "stop",
    "register", "width", "guest_opcode", "file_opcode", "other_image", "without_opcode",
])
def test_saved_argument_evidence_is_bound_to_the_guest_stop(mutation):
    vm, obs, registers = _application()
    proof = inspect_arguments(vm, _TRAP, obs, None)
    assert proof["condition"]["zero"] and proof["condition"]["register"] == 19
    registers[19] = 1
    assert inspect_arguments(vm, _TRAP, obs, None)["status"] == "unavailable"
    raw = _receipt(vm, obs, proof)
    row = raw["libraries"][0]["initializer_runs"][0]
    row["boundary_arguments"] = proof
    if mutation == "zero":
        proof["condition"]["zero"] = False
    elif mutation == "slot":
        proof["selector_slot"] = proof["import_slot"]
    elif mutation == "selector":
        proof["selector_sha256"] = "b" * 64
    elif mutation == "service":
        proof["service"] = "message_registration"
    elif mutation == "invocation":
        proof["service_executed"] = True
    elif mutation == "stop":
        proof["site"] = hex(ENTRY)
    elif mutation == "register":
        proof["condition"]["register"] = 20
    elif mutation == "width":
        proof["condition"]["width"] = 32
    elif mutation == "guest_opcode":
        obs["branch_opcode"] ^= 1
    elif mutation == "file_opcode":
        row["boundary_review"]["branch_sites"][0]["opcode"] ^= 1 << 31
    elif mutation == "other_image":
        raw = _fixture()
        raw["libraries"][0]["initializer_runs"][0]["boundary_arguments"] = proof
    elif mutation == "without_opcode":
        obs.pop("branch_opcode")
        row["boundary_review"]["branch_sites"][0].pop("opcode")
    view = project_upload(
        {"platform": "ios", "sample_sha256": raw["sample_sha256"], "upload_config": raw}, compact=True,
    )
    assert view is not None
    if mutation == "none":
        assert view["initializer_arguments_verified"] == view["initializer_conditions_verified"] == 1
        assert view["initializer_registration_arguments_verified"] == 0
        assert view["initializers_completed"] == view["initializers_return_verified"] == 1
    else:
        assert view["status"] == "unknown" and not view["initializer_arguments_verified"]


@pytest.mark.parametrize("fault", [
    "none", "_method_setImplementation", "_method_exchangeImplementations", "wrong_lookup",
    "class_source", "class_sha256", "selector_sha256", "output_slot", "implementation_site", "import_slot",
])
def test_registration_must_match_file_operands(fault):
    vm, obs, prior, _ = _registration()
    proof = inspect_arguments(vm, _TRAP, obs, prior)
    assert proof["status"] == "verified"
    if fault.startswith("_"):
        vm.image.bindings[0x2298] = fault
    elif fault == "wrong_lookup":
        vm.image.bindings[0x2290] = "_objc_lookUpClass"
    elif fault.endswith("_sha256"):
        proof[fault] = "f" * 64
    elif fault != "none":
        proof[fault] = "0x0" if fault == "class_source" else "0x2160"
    view = _compact(_receipt(vm, obs, proof, registration=True))
    assert view["initializer_registration_arguments_verified"] == int(fault == "none")
    assert view["initializers_return_verified"] == int(fault == "none")


def test_legacy_branch_without_opcodes_makes_no_register_claim():
    raw = _fixture()
    row = raw["libraries"][0]["initializer_runs"][0]
    row["boundary_observation"].pop("branch_opcode")
    row["boundary_review"]["branch_sites"][0].pop("opcode")
    row["boundary_review"].pop("argument_binding")
    view = _compact(raw)
    assert view["status"] == "partial" and view["initializer_boundary_observations"] == 1
    assert view["initializer_conditions_verified"] == 0
