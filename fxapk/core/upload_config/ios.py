"""Associate initialized URL slots with nearby ARM64 request-building calls."""

from __future__ import annotations

import re
import struct

from .macho import Image
from .model import MAX_ROWS, Row, Gap, gap, sha

_ENTRY_WINDOW_BYTES = 512 * 4


def _words(image: Image, va: int, size: int) -> tuple[int, ...]:
    return struct.unpack(f"<{size // 4}I", image.read(va, size - size % 4))


def _signed(n: int, bits: int) -> int:
    return n - (1 << bits) if n & (1 << (bits - 1)) else n


def _pair(pc: int, page: int, load: int) -> int | None:
    # ADRP Xn + LDR Xt, [Xn, #imm]. Ignore unrelated or non-adjacent pairs.
    if page & 0x9F000000 != 0x90000000 or load & 0xFFC00000 != 0xF9400000:
        return None
    if page & 31 != (load >> 5) & 31 or page & 31 == 31:
        return None
    delta = _signed(((page >> 5) & 0x7FFFF) << 2 | ((page >> 29) & 3), 21)
    return (pc & ~4095) + (delta << 12) + ((load >> 10) & 4095) * 8


def _branch(pc: int, word: int) -> int | None:
    if word >> 26 != 0b100101:
        return None
    return pc + 4 * _signed(word & 0x3FFFFFF, 26)


def _selector(image: Image, stub: int, names: dict[bytes, str]) -> str | None:
    if not image.contains("__objc_stubs", stub, 8):
        return None
    page, load = _words(image, stub, 8)
    ref = _pair(stub, page, load)
    if not ref or load & 31 != 1 or not image.contains("__objc_selrefs", ref, 8):
        return None
    addr = struct.unpack("<Q", image.read(ref, 8))[0]
    for name, label in names.items():
        if (
            image.contains("__objc_methname", addr, len(name))
            or image.contains("__cstring", addr, len(name))
        ) and image.read(addr, len(name)) == name:
            return label
    return None


_RESOURCE_SELECTORS = {
    name + b"\0": "resource"
    for name in (
        b"dataWithContentsOfFile:",
        b"dataWithContentsOfFile:options:error:",
        b"contentsAtPath:",
        b"fileExistsAtPath:",
        b"fileExistsAtPath:isDirectory:",
        b"resourcePath",
        b"bundlePath",
        b"privateFrameworksPath",
        b"pathForResource:ofType:",
        b"dictionaryWithContentsOfFile:",
    )
}


def _entry_scan(image: Image, entry: int | None, stop_site: str | None) -> Row:
    # Linear hints only. Do not follow branches, claim reachability or treat an
    # adjacent ADRP+LDR/STR as an actual guest access.
    result: Row = {
        "scope": "entry_linear_static",
        "status": "unavailable",
        "stop": "unsupported_initializer",
        "instruction_count": 0,
        "direct_calls": 0,
        "resource_references": [],
        "target_references": [],
    }
    if entry is None or not image.contains("__text", entry, 4):
        return result
    try:
        # A stop can be inside a called function outside the linear window.
        if stop_site:
            site = int(stop_site, 16)
            if image.contains("__text", site, 4):
                dest = _branch(site, _words(image, site, 4)[0])
                if dest is not None:
                    kind = next(
                        (
                            tag
                            for section, tag in (
                                ("__objc_stubs", "objc_stub"),
                                ("__stubs", "external_stub"),
                                ("__text", "local"),
                            )
                            if image.contains(section, dest, 4)
                        ),
                        "other",
                    )
                    result["stop_call"] = {"site": hex(site), "callee": hex(dest), "kind": kind}
        end = sum(image.sections["__text"])
        limit = min((addr for addr in image.initializers if addr and addr > entry), default=end)
        words = _words(image, entry, min(_ENTRY_WINDOW_BYTES, limit - entry))
        result["status"] = "scanned"
        result["stop"] = (
            "window_limit"
            if limit - entry > _ENTRY_WINDOW_BYTES
            else "text_end"
            if limit == end
            else "next_entry"
        )
        for index, word in enumerate(words):
            pc = entry + 4 * index
            result["instruction_count"] += 1
            if word & 0xFFFFFC1F == 0xD65F0000:
                result["stop"] = "return"
                break
            if word >> 26 == 0b000101 or word & 0xFFFFFC1F == 0xD61F0000:
                result["stop"] = "branch"
                break
            stub = _branch(pc, word)
            if stub is not None:
                result["direct_calls"] += 1
                if _selector(image, stub, _RESOURCE_SELECTORS):
                    result["resource_references"].append(hex(pc))
            if not index or word & 0xFFC00000 not in (0xF9000000, 0xF9400000):
                continue
            slot = _pair(pc - 4, words[index - 1], word | 0x00400000)
            if slot is not None and slot in image.roles:
                result["target_references"].append(
                    {
                        "site": hex(pc),
                        "slot": hex(slot),
                        "access": "read" if word & 0x00400000 else "write",
                    }
                )
    except (Gap, ValueError, KeyError, struct.error):
        result.update(status="partial", stop="invalid_static_reference")
    for field in ("resource_references", "target_references"):
        if len(result[field]) > 16:
            result[field] = result[field][:16]
            result["references_truncated"] = True
    return result


def _request(image: Image, func: int) -> Row:
    start, size = image.sections["__text"]
    if not image.contains("__text", func, 4):
        return {}
    selectors = {}
    for idx, word in enumerate(_words(image, func, min(1024, start + size - func))):
        if word == 0xD65F03C0:  # RET
            break
        pc = func + 4 * idx
        stub = _branch(pc, word)
        if stub is None:
            continue
        label = _selector(
            image,
            stub,
            {
                b"URLWithString:\0": "url",
                b"setHTTPBody:\0": "body",
                b"sendSynchronousRequest:returningResponse:error:\0": "send",
                b"dataTaskWithRequest:completionHandler:\0": "send",
            },
        )
        if label:
            selectors.setdefault(label, pc)
        if len(selectors) == 3:
            break
    if len(selectors) != 3 or not selectors["url"] < selectors["body"] < selectors["send"]:
        return {}
    return {k: hex(v) for k, v in selectors.items()}


def references(image: Image, observed: Row) -> dict[int, Row]:
    base, size = image.sections["__text"]
    if size > 2 << 20:
        raise Gap("code_window_limit")
    code = _words(image, base, size)
    found: dict[int, Row] = {}
    last_label: tuple[int, int] | None = None
    calls: dict[int, Row] = {}
    for i in range(1, len(code) - 1):
        if code[i - 1] == 0xD65F03C0:
            last_label = None
        pc = base + 4 * i
        ref = _pair(pc - 4, code[i - 1], code[i])
        if ref is None:
            continue
        if ref in observed["channels"]:
            last_label = (pc, ref)
        if ref not in observed["slot_values"] or code[i] & 31:
            continue
        # x0 must reach a direct call unchanged. Permit MOV X1, Xm in between.
        j = i + 1
        if code[j] & 0xFFE0FFFF == 0xAA0003E1:
            j += 1
        if j >= len(code):
            continue
        dest = _branch(base + 4 * j, code[j])
        if dest is None:
            continue
        if len(calls) > 128:
            raise Gap("request_scan_limit")
        if dest not in calls:
            calls[dest] = _request(image, dest)
        if not calls[dest]:
            continue
        row: Row = {
            "load": hex(pc),
            "call": hex(base + 4 * j),
            "callee": hex(dest),
            "selectors": calls[dest],
        }
        if last_label and 0 < pc - last_label[0] <= 512:
            tag = observed["channels"][last_label[1]]
            suffix = {"mnemonic": "zjc|mnemonic|seed|mnc", "private_key": "key|pk"}.get(
                image.roles[ref]
            )
            if suffix and re.search(r"(?:" + suffix + r")\d+$", tag, re.I):
                row.update(channel=tag, channel_load=hex(last_label[0]))
        if ref in found:
            raise Gap("request_reference_ambiguous")
        found[ref] = row
    return found


def inspect_dylib(
    result: Row, name: str, raw: bytes, root: str, bundle: str, files: dict[str, bytes]
) -> None:
    detail: Row = {"member": name, "sha256": sha(raw), "status": "not_run"}
    result["libraries"].append(detail)
    image: Image | None = None
    try:
        image = Image(raw)
        if not image.roles:
            raise Gap("url_symbols_not_found")
        if not image.initializers:
            raise Gap("library_initializer_absent")
        from .initializer import Initializer

        obs = Initializer(image, root, bundle, files).run(allow_empty=True)
        detail.update(
            {
                k: obs[k]
                for k in (
                    "engine",
                    "entry",
                    "reads",
                    "documents",
                    "scope",
                    "stop",
                    "initializer_runs",
                )
            }
        )
        if "engine_runtime" in obs:
            detail["engine_runtime"] = obs["engine_runtime"]
        runs = obs["initializer_runs"]
        detail["return_check"] = "arm64-control-flow/1"
        detail["initializer_count"] = len(image.initializers)
        detail["initializers_started"] = sum(r["started"] for r in runs)
        detail["initializers_completed"] = sum(r["completed"] for r in runs)
        if detail["initializers_started"] < len(runs):
            gap(result, "additional_initializers_not_run")
        if detail["initializers_completed"] < len(runs):
            gap(result, "initializer_incomplete")
        detail["candidate_slots"] = len(image.roles)
        seen_slots = {o["slot"] for o in obs["observations"]}
        detail["destinations_observed"] = len(seen_slots)
        if any(
            role in ("mnemonic", "private_key") and slot not in seen_slots
            for slot, role in image.roles.items()
        ):
            gap(result, "incomplete_destination_slots")
        if not seen_slots:
            raise Gap("no_observed_destination")
        detail["status"] = "observed"
        per_run: dict[int, dict[int, Row]] = {}
        for item in obs["observations"]:
            if len(result["targets"]) >= MAX_ROWS:
                gap(result, "target_limit")
                break
            slot, index = item["slot"], item["initializer_index"]
            if index not in per_run:
                try:
                    per_run[index] = references(
                        image,
                        {
                            "slot_values": {
                                o["slot"]
                                for o in obs["observations"]
                                if o["initializer_index"] == index
                            },
                            "channels": item["channels"],
                        },
                    )
                except Gap as error:
                    gap(result, str(error))
                    per_run[index] = {}
                except (KeyError, struct.error, ValueError):
                    gap(result, "request_link_unresolved")
                    per_run[index] = {}
            call = per_run[index].get(slot)
            if not call:
                gap(result, "request_link_unresolved")
            symbol = image.symbols[slot]
            target_index = len(result["targets"])
            runs[index]["target_indices"].append(target_index)
            result["targets"].append(
                {
                    **item["endpoint"],
                    "role": image.roles[slot],
                    "source": "initializer",
                    "initializer_index": index,
                    "member": name,
                    "member_sha256": detail["sha256"],
                    "slot": hex(slot),
                    "write": hex(item["write"]),
                    "symbol": symbol if re.fullmatch(r"[_a-zA-Z0-9]{1,48}", symbol) else None,
                    "request_reference": call,
                    "runtime_observed": False,
                    "reachability": "unknown",
                    "body_verified": False,
                }
            )
            if "additional_writes" in item:
                result["targets"][target_index]["additional_writes"] = item["additional_writes"]
                for repeat in item["additional_writes"]:
                    runs[repeat["initializer_index"]]["target_indices"].append(target_index)
    except ImportError:
        detail["reason"] = "review_dependency_missing"
    except Gap as error:
        detail["reason"] = str(error)
    except ValueError as error:
        detail["reason"] = (
            "unicorn_runtime_unavailable"
            if str(error).startswith("unicorn_runtime_")
            else "initializer_or_image_unsupported"
        )
    except Exception:
        detail["reason"] = "initializer_or_image_unsupported"
    if "reason" in detail:
        detail["status"] = "incomplete"
        gap(result, detail["reason"])
        if image is not None and image.initializers and "initializer_runs" not in detail:
            detail.update(
                initializer_count=len(image.initializers),
                initializers_started=0,
                initializers_completed=0,
                scope="initializer_only",
                reads=[],
                documents=[],
                initializer_runs=[
                    {
                        "index": i,
                        "entry": hex(entry) if entry is not None else None,
                        "started": False,
                        "completed": False,
                        "context": "not_started",
                        "stop": detail["reason"],
                        "read_indices": [],
                        "document_indices": [],
                        "target_indices": [],
                    }
                    for i, entry in enumerate(image.initializers)
                ],
            )
            gap(result, "additional_initializers_not_run")
            gap(result, "initializer_incomplete")
    if image is not None:
        for entry, row in zip(image.initializers, detail.get("initializer_runs", [])):
            row["static_scan"] = _entry_scan(image, entry, row.get("stop_site"))
            if entry is not None and row.get("runtime_boundary"):
                from .ios_boundary import review_boundary

                slots = {
                    int(item["slot"], 16)
                    for item in result["targets"]
                    if item.get("member_sha256") == detail["sha256"]
                    and item.get("source") == "initializer"
                    and item.get("member") == name
                }
                row["boundary_review"] = review_boundary(image, entry, row, slots)
