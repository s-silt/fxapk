"""Validate saved iOS stop evidence before either report projection.

Only offsets, bounded counts, and fixed labels survive. A static continuation
never contributes a completed run, a file read, a write, or a connection.
"""

from __future__ import annotations

from collections import Counter
import re

from .model import Row, sha

_BASE = {"scope", "status", "boundary", "site", "runtime_observed", "reachability", "issues"}
_NUMBERS = {
    "instruction_count",
    "direct_calls",
    "conditionals",
    "after_stop_instructions",
    "after_stop_calls",
    "registrations",
    "registrations_after_stop",
    "registration_tail_calls",
    "application_calls",
    "timer_calls",
    "resource_calls",
    "destination_refs",
    "candidate_refs",
    "address_literals",
    "unresolved_transfers",
}
_TABLES = {"call_sites", "branch_sites", "data_sites", "unresolved_sites"}
_DETAIL = {"function_start", "function_limit", "relation", "branch_around_stop"}
_LIMITS = {name + "_limit" for name in _TABLES | {"after_stop_ranges"}}
_PARTIAL = _LIMITS | {
    "application_receiver_unconfirmed",
    "guest_block_not_bound",
    "unresolved_control_transfer",
    "boundary_path_unresolved",
}
_MISSING = {
    "function_bounds_unavailable",
    "function_bounds_invalid",
    "function_window_limit",
    "boundary_call_unconfirmed",
    "boundary_site_missing",
    "boundary_metadata_invalid",
    "unmapped_file_address",
    "unknown_function_boundary",
}
_CALL_KINDS = {
    "registration",
    "application",
    "timer",
    "event_handler",
    "scheduler",
    "resource",
    "unwind",
    "objc",
    "import",
    "local",
    "unknown",
}


def _check(condition: object) -> None:
    if not condition:
        raise ValueError("inconsistent initializer evidence")


def _addr(value: object, *, aligned: bool = True, limit: bool = False) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]{0,7})", value):
        raise ValueError("invalid initializer offset")
    address = int(value, 16)
    _check(address < (16 << 20) + int(limit) and (not aligned or not address % 4))
    return address


def engine_view(lib: Row) -> Row:
    if "engine_runtime" not in lib:
        return {}
    record = lib["engine_runtime"]
    _check(isinstance(record, dict) and set(record) == {"runtime", "tcg_precommit_verified"})
    runtime = record["runtime"]
    _check(runtime in ("default", "windows_precommit", "external"))
    _check(record["tcg_precommit_verified"] is (runtime == "windows_precommit"))
    if "engine" in lib:
        _check(isinstance(lib["engine"], str) and lib["engine"].startswith("unicorn-"))
        _check(runtime != "windows_precommit" or lib["engine"] == "unicorn-2.1.4")
    _check(lib.get("return_check") == "arm64-control-flow/1" and "initializer_runs" in lib)
    return {"engine_runtime": runtime, "precommit_verified": runtime == "windows_precommit"}


def _branch_kind(word: object, site: int, target: int) -> str:
    from .ios_boundary import _conditional

    if type(word) is not int or not 0 <= word <= 0xFFFFFFFF:
        raise ValueError("invalid branch opcode")
    branch = _conditional(site, word)
    if not branch or branch[1] != target:
        raise ValueError("inconsistent branch destination")
    return branch[0]


def argument_view(row: Row) -> Row:
    """Bind guest argument evidence to its own stop. No service is invoked."""
    args = row["boundary_arguments"]
    obs, review = row["boundary_observation"], row["boundary_review"]
    _check(isinstance(args, dict) and args["scope"] == "offline_boundary_arguments/1")
    _check(args["service_executed"] is False)
    base = {"scope", "status", "service_executed"}
    if args["status"] == "unavailable":
        _check(set(args) == base)
        return {"verified": False}
    _check(args["status"] == "verified" and args["site"] == obs["site"] and args["stub"] == obs["stub"])
    if review["status"] == "unavailable":
        return {"verified": False}
    _check(review["argument_binding"] == {
        k: v for k, v in args.items() if k not in base | {"condition"}
    })
    keys = base | {"site", "stub", "service", "import_slot", "class_source", "selector_slot",
                   "class_sha256", "selector_sha256"}
    for k in ("class_sha256", "selector_sha256"):
        _check(re.fullmatch(r"[0-9a-f]{64}", args[k]))
    slots = {_addr(args[k]) for k in ("import_slot", "selector_slot")}
    _check(len(slots) == 2 and all(not p % 8 for p in slots))
    site, start = _addr(obs["site"]), _addr(obs["block_start"])
    registration = review["boundary"] == "method_registration"
    if registration:
        _check(set(args) == keys | {"lookup_site", "implementation_site", "output_slot"})
        _check(args["service"] == "message_registration")
        _check(_addr(args["lookup_site"]) + 4 == start == site - 28)
        output = _addr(args["output_slot"])
        _check(not output % 8 and output not in slots)
        _check(_addr(args["implementation_site"]) not in slots | {site, output, _addr(obs["stub"])})
        _check(_addr(args["class_source"], aligned=False))
    else:
        _check(set(args) in (keys, keys | {"condition"}))
        _check(args["service"] == "shared_application" and start == site - 8)
        _check(args["class_sha256"] in (sha(b"UIApplication"), sha(b"NSApplication")))
        _check(args["selector_sha256"] == sha(b"sharedApplication"))
        source = _addr(args["class_source"])
        _check(source and not source % 8 and source not in slots)
        if "condition" in args:
            c = args["condition"]
            _check(isinstance(c, dict) and set(c) == {"site", "kind", "register", "width", "zero"})
            _check(c["site"] == obs["branch_site"] and _addr(c["site"]) + 4 == start)
            _check(obs["branch_taken"] is False and c["kind"] in ("cbz", "cbnz"))
            _check(c["zero"] is (c["kind"] == "cbnz"))
            _check(type(c["register"]) is int and 19 <= c["register"] <= 28)
            _check(type(c["width"]) is int and c["width"] in (32, 64))
            word = obs["branch_opcode"]
            _check(_branch_kind(word, _addr(c["site"]), _addr(obs["branch_target"])) == c["kind"])
            _check(word & 31 == c["register"] and c["width"] == (64 if word >> 31 else 32))
            hit = next((b for b in review["branch_sites"] if b["site"] == c["site"]), None)
            if hit is None and "branch_sites_limit" in review["issues"]:
                return {"verified": False}
            _check(hit and hit["kind"] == c["kind"] and hit["opcode"] == word)
    return {
        "service": args["service"], "verified": True, "registration_verified": registration,
        "condition_verified": "condition" in args,
    }


def _observation(row: Row, review: Row, start: int, end: int) -> Row:
    if "boundary_observation" not in row:
        _check(review["status"] == "unavailable" or "guest_block_not_bound" in review["issues"])
        return {"observed": False}
    _check("guest_block_not_bound" not in review["issues"])
    obs = row["boundary_observation"]
    base = {"scope", "site", "stub", "block_start"}
    branch = {"branch_site", "branch_target", "branch_next", "branch_taken"}
    _check(isinstance(obs, dict) and set(obs) in (base, base | branch, base | branch | {"branch_opcode"}))
    _check(obs["scope"] == "offline_guest_blocks/1" and obs["site"] == row["stop_site"])
    site, block, stub = (_addr(obs[key]) for key in ("site", "block_start", "stub"))
    _check(start <= block <= site < end and not block <= stub <= site)
    if review["status"] != "unavailable":
        _check(not start <= stub < end)
    link = row.get("static_scan", {}).get("stop_call")
    if link is not None:
        kind = "objc_stub" if review["boundary"] == "application_lifecycle" else "external_stub"
        _check(link == {"site": obs["site"], "callee": obs["stub"], "kind": kind})
    answer: Row = {"observed": True, "block": hex(block), "site": hex(site)}
    if "branch_site" in obs:
        pc, dest, successor = (
            _addr(obs[k]) for k in ("branch_site", "branch_target", "branch_next")
        )
        if "branch_opcode" in obs:
            _branch_kind(obs["branch_opcode"], pc, dest)
        _check(
            start <= pc < end
            and dest != pc + 4
            and block == successor
            and successor in (pc + 4, dest)
            and obs["branch_taken"] is (successor == dest)
        )
        if review["status"] != "unavailable":
            matches = [item for item in review["branch_sites"] if item["site"] == hex(pc)]
            if not matches:
                _check("branch_sites_limit" in review["issues"])
            else:
                _check(
                    matches[0]["target"] == hex(dest) and matches[0]["fallthrough"] == hex(pc + 4)
                )
                _check(matches[0].get("opcode") == obs.get("branch_opcode"))
        answer.update(branch=hex(pc), next_block=hex(successor), taken=successor == dest)
    return answer


def _table(review: Row, name: str, start: int, end: int) -> list:
    items = review[name]
    _check(isinstance(items, list) and len(items) <= 64)
    _check(name + "_limit" not in review["issues"] or len(items) == 64)
    previous = -1
    for item in items:
        pc = _addr(item if name == "unresolved_sites" else item["site"])
        _check(start <= pc < end and pc > previous)
        previous = pc
    return items


def _ranges(review: Row, start: int, end: int, items: list[Row]) -> None:
    truncated = "after_stop_ranges_limit" in review["issues"]
    segments = review["after_stop_ranges"]
    _check(isinstance(segments, list) and len(segments) <= 64)
    _check(not truncated or len(segments) == 64)
    previous = start - 4
    pcs: set[int] = set()
    for span in segments:
        _check(isinstance(span, dict) and set(span) == {"start", "limit"})
        low, high = _addr(span["start"]), _addr(span["limit"], limit=True)
        _check(previous < low < high <= end)
        previous = high
        pcs.update(range(low, high, 4))
    stop = _addr(review["site"])
    _check(stop not in pcs)
    expected = review["after_stop_instructions"]
    _check(len(pcs) < expected if truncated else len(pcs) == expected)
    # A verified BL has a structural fallthrough inside this function. This
    # does not imply that the blocked call actually returned to that address.
    if stop + 4 < end and any(
        c["site"] == review["site"] and c["transfer"] == "bl" for c in review["call_sites"]
    ):
        _check(expected > 0)
    if expected and (not truncated or stop + 4 < previous):
        _check(stop + 4 in pcs)
    for item in items:
        pc = _addr(item["site"])
        if not truncated or pc < previous:
            _check(item["after_stop"] is (pc in pcs))
        if pc in pcs and item.get("transfer") == "bl" and item["kind"] != "unwind":
            successor = pc + 4
            if successor < end and successor != stop and (not truncated or successor < previous):
                _check(successor in pcs)


def _check_tables(review: Row, row: Row, slots: set[int], start: int, end: int) -> None:
    calls = _table(review, "call_sites", start, end)
    branches = _table(review, "branch_sites", start, end)
    data = _table(review, "data_sites", start, end)
    unresolved = _table(review, "unresolved_sites", start, end)
    tags = set(review["issues"])
    pc = review["site"]
    expected = "application" if review["boundary"] == "application_lifecycle" else "registration"
    places = [v["site"] for v in calls + branches + data]
    _check(len(set(places)) == len(places))
    _check(("unresolved_control_transfer" in tags) == bool(review["unresolved_transfers"]))
    _check("application_receiver_unconfirmed" not in tags or expected == "application")
    for c in calls:
        _check(set(c) == {"site", "kind", "transfer", "after_stop"})
        _check(c["kind"] in _CALL_KINDS and c["transfer"] in ("bl", "b"))
        if c["kind"] == "unknown":
            _check(c["site"] in unresolved or "unresolved_sites_limit" in tags)
    hit = next((c for c in calls if c["site"] == pc), None)
    if hit:
        _check(hit["kind"] == expected and hit["after_stop"] is False)
        if hit["transfer"] == "b":
            _check(
                not review["after_stop_instructions"]
                and not row.get("static_scan", {}).get("stop_call")
            )
        elif row.get("static_scan", {}).get("status") == "scanned":
            _check(row["static_scan"].get("stop_call", {}).get("site") == pc)
    else:
        _check("call_sites_limit" in tags and _addr(calls[-1]["site"]) < _addr(pc))
    for b in branches:
        fields = {"site", "target", "fallthrough", "kind"}
        _check(set(b) in (fields, fields | {"opcode"}))
        _check(b["kind"] in ("cbz", "cbnz", "tbz", "tbnz", "b.cond"))
        if "opcode" in b:
            _check(_branch_kind(b["opcode"], _addr(b["site"]), _addr(b["target"])) == b["kind"])
        _check(_addr(b["site"]) + 4 == _addr(b["fallthrough"], limit=True))
        if not (start <= _addr(b["target"]) < end and _addr(b["fallthrough"], limit=True) < end):
            _check(b["site"] in unresolved or "unresolved_sites_limit" in tags)
    for d in data:
        _check(set(d) == {"site", "ref", "kind", "access", "after_stop"})
        _check(d["kind"] in ("destination", "candidate", "address_literal"))
        _check(d["access"] in ("read", "write", "address"))
        ref = _addr(d["ref"], aligned=d["kind"] != "address_literal")
        _check((d["kind"] == "destination") == (ref in slots))
    for e in calls + data:
        _check(type(e["after_stop"]) is bool)
    if "after_stop_ranges" in review:
        _ranges(review, start, end, calls + data)

    def total(key: str, seen: int, table: str = "call_sites") -> None:
        _check(review[key] >= seen if table + "_limit" in tags else review[key] == seen)

    kinds = Counter(e["kind"] for e in calls + data)
    total("direct_calls", sum(e["transfer"] == "bl" for e in calls))
    total("after_stop_calls", sum(e["after_stop"] and e["transfer"] == "bl" for e in calls))
    total("registrations", kinds["registration"])
    total(
        "registrations_after_stop",
        sum(e["after_stop"] and e["kind"] == "registration" for e in calls),
    )
    total(
        "registration_tail_calls",
        sum(e["transfer"] == "b" and e["kind"] == "registration" for e in calls),
    )
    for kind in ("application", "timer", "resource"):
        total(kind + "_calls", kinds[kind])
    total("conditionals", len(branches), "branch_sites")
    total("destination_refs", kinds["destination"], "data_sites")
    total("candidate_refs", kinds["candidate"], "data_sites")
    total("address_literals", kinds["address_literal"], "data_sites")
    total("unresolved_transfers", len(unresolved), "unresolved_sites")
    after = review["after_stop_instructions"]
    _check(sum(e["after_stop"] for e in calls + data) <= after < review["instruction_count"])
    _check(review["after_stop_calls"] <= min(after, review["direct_calls"]))
    _check(review["registrations_after_stop"] <= min(after, review["registrations"]))
    _check(review["registration_tail_calls"] <= review["registrations"])
    _check(type(review["branch_around_stop"]) is bool)
    _check(not review["branch_around_stop"] or review["conditionals"])


def boundary_view(row: Row, slots: set[int]) -> Row:
    review = row["boundary_review"]
    _check(isinstance(review, dict) and row["started"] and not row["completed"])
    _check(
        review["scope"] == "stopped_function_static/1" and review["site"] == row.get("stop_site")
    )
    _check(review["runtime_observed"] is False and review["reachability"] == "unknown")
    _check(review["boundary"] == row["runtime_boundary"])
    _check(review["boundary"] in ("application_lifecycle", "method_registration"))
    status, issues = review["status"], review["issues"]
    _check(isinstance(issues, list) and len(issues) <= 16 and len(set(issues)) == len(issues))
    answer: Row = {"status": status}
    if status == "unavailable":
        _check(
            set(review) == _BASE and set(issues) <= _PARTIAL | _MISSING and set(issues) & _MISSING
        )
        _check(("boundary_site_missing" in issues) == (review["site"] is None))
        return {**answer, **_observation(row, review, 0, 16 << 20)}
    fields = _BASE | _DETAIL | _TABLES | _NUMBERS
    if "argument_binding" in review:
        fields = fields | {"argument_binding"}
    _check(set(review) in (fields, fields | {"after_stop_ranges"}))
    _check(status in ("analyzed", "partial") and (status == "partial") == bool(issues))
    _check(set(issues) <= _PARTIAL)
    start = _addr(review["function_start"])
    end = _addr(review["function_limit"], limit=True)
    _check(start <= _addr(row["stop_site"]) < end)
    entry = _addr(row["entry"])
    _check(review["relation"] == ("entry" if start == entry else "nested"))
    _check(not start < entry < end)
    count = review["instruction_count"]
    _check(count == (end - start) // 4 and 1 <= count <= 1024)
    for key in _NUMBERS:
        _check(type(review[key]) is int and 0 <= review[key] <= count)
    _check_tables(review, row, slots, start, end)
    answer.update(_observation(row, review, start, end))
    # Partial/truncated tables are never promoted to fully checked totals.
    if "after_stop_ranges" not in review:
        answer["status"] = "partial"
    elif status == "analyzed":
        for key in (
            "after_stop_calls",
            "after_stop_instructions",
            "registrations",
            "registrations_after_stop",
            "registration_tail_calls",
            "timer_calls",
            "destination_refs",
            "candidate_refs",
            "address_literals",
        ):
            answer[key] = review[key]
    return answer
