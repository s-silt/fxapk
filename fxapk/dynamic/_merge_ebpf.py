"""eBPF 事件：与 pcap 的互证与 sticky 标记延续（自 ``fxapk.dynamic.merge`` 拆出）。"""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from typing import Any
from fxapk.dynamic._merge_decrypt import _parse_envelope as _parse_envelope
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.dynamic.merge as _facade_module


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.merge``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.merge``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.merge")


def _correlate_ebpf_with_pcap(
    result: Any,
    provenance: Any,
    *,
    pcap_remotes: Any = None,
    base_sockets: Any = None,
) -> dict[str, Any]:
    """Read-only 5-tuple + UID + window correlation between eBPF events and PCAP/socket tables.

    Never mutates ``base_sockets`` or ``pcap_remotes``.
    """
    from fxapk.dynamic.ebpf_ingest import _canon_proto, _is_excluded_non_business_remote

    target_uid = int(provenance.target_uid)
    skew = max(float(getattr(provenance, "clock_skew_tolerance_s", 2.0)), 2.0)

    # Index eBPF target tuples: (proto, local_port, remote_ip, remote_port) -> list[ts]
    ebpf_by_tuple: dict[tuple[str, int, str, int], list[float]] = {}
    competing_tuples: set[tuple[str, int, str, int]] = set()
    for ev in getattr(result, "accepted_events", ()):
        proto = _canon_proto(getattr(ev, "proto", None))
        lport = getattr(ev, "local_port", None)
        rip = getattr(ev, "remote_ip", None)
        rport = getattr(ev, "remote_port", None)
        if proto is None or lport is None or rip is None or rport is None:
            continue
        if _is_excluded_non_business_remote(str(rip), int(rport)):
            continue
        key = (proto, int(lport), str(rip), int(rport))
        if getattr(ev, "uid", None) == target_uid:
            ebpf_by_tuple.setdefault(key, []).append(float(ev.ts))
        else:
            competing_tuples.add(key)

    # Read-only inspection of base_sockets (never mutate caller's table).
    socket_uids_by_tuple: dict[tuple[str, int, str, int], set[int]] = {}
    raw_entries = getattr(base_sockets, "entries", None)
    if raw_entries is None and isinstance(base_sockets, (list, tuple)):
        raw_entries = base_sockets
    if isinstance(raw_entries, (list, tuple)):
        for entry in raw_entries:
            proto = _canon_proto(getattr(entry, "proto", None))
            lport = getattr(entry, "local_port", None)
            rip = getattr(entry, "remote_ip", None)
            rport = getattr(entry, "remote_port", None)
            uid = getattr(entry, "uid", None)
            if proto is None or lport is None or rip is None or rport is None or type(uid) is not int:
                continue
            socket_uids_by_tuple.setdefault((proto, int(lport), str(rip), int(rport)), set()).add(uid)

    correlated_remotes: set[str] = set()
    correlated_tuples = 0
    if isinstance(pcap_remotes, (list, tuple)):
        for remote in pcap_remotes:
            if isinstance(remote, Mapping):
                proto = _canon_proto(str(remote.get("proto") or "tcp").lower())
                rip = str(remote.get("ip") or remote.get("remote_ip") or "")
                rport = remote.get("port") if "port" in remote else remote.get("remote_port")
                conns = remote.get("connections") or remote.get("conns") or []
            else:
                proto = _canon_proto(str(getattr(remote, "proto", "tcp") or "tcp").lower())
                rip = str(getattr(remote, "ip", None) or getattr(remote, "remote_ip", None) or "")
                rport = getattr(remote, "port", None)
                if rport is None:
                    rport = getattr(remote, "remote_port", None)
                conns = getattr(remote, "connections", None) or getattr(remote, "conns", None) or []
            if not proto or not rip or type(rport) is not int:
                continue
            if _is_excluded_non_business_remote(rip, rport):
                continue
            for conn in conns:
                lport = conn.get("local_port") if isinstance(conn, Mapping) else getattr(conn, "local_port", None)
                first_ts = conn.get("first_ts") if isinstance(conn, Mapping) else getattr(conn, "first_ts", None)
                last_ts = conn.get("last_ts") if isinstance(conn, Mapping) else getattr(conn, "last_ts", None)
                if type(lport) is not int:
                    continue
                key = (proto, lport, rip, rport)
                if key in competing_tuples or key not in ebpf_by_tuple:
                    continue
                sock_uids = socket_uids_by_tuple.get(key)
                if sock_uids is not None and sock_uids != {target_uid}:
                    continue
                ts_list = ebpf_by_tuple[key]
                time_ok = True
                if isinstance(first_ts, (int, float)) and isinstance(last_ts, (int, float)):
                    lo = float(first_ts) - skew
                    hi = float(last_ts) + skew
                    time_ok = any(lo <= ts <= hi for ts in ts_list)
                if time_ok:
                    correlated_tuples += 1
                    correlated_remotes.add(f"{proto}/{rip}:{rport}")
    elif base_sockets is not None:
        for key, sock_uids in socket_uids_by_tuple.items():
            if key in ebpf_by_tuple and key not in competing_tuples and sock_uids == {target_uid}:
                correlated_tuples += 1
                correlated_remotes.add(f"{key[0]}/{key[2]}:{key[3]}")

    matched = sorted(correlated_remotes)[:200]
    if matched:
        return {
            "pcap_ebpf_used": True,
            "pcap_correlation_status": "correlated",
            "pcap_correlation_reason": "ebpf_pcap_5tuple_uid_correlated",
            "pcap_correlated_count": correlated_tuples,
            "pcap_correlated_remotes": matched,
        }
    return {
        "pcap_ebpf_used": False,
        "pcap_correlation_status": "no_match",
        "pcap_correlation_reason": "ebpf_pcap_no_matching_5tuple",
        "pcap_correlated_count": 0,
        "pcap_correlated_remotes": [],
    }


def _carry_ebpf_sticky(receipt: dict[str, Any], prior: tuple[str, str]) -> None:
    """把上一份回执的粘滞对带入新回执（新回执没有同等或更严的值时写入并置 ``sticky_carried``）。"""
    prior_which, prior_variant = prior
    if prior_which:
        current = str(receipt.get("sticky_capture_apk_identity_which") or "")
        if _facade()._EBPF_STICKY_RANK.get(current, 0) < _facade()._EBPF_STICKY_RANK[prior_which]:
            receipt["sticky_capture_apk_identity_which"] = prior_which
            receipt["sticky_carried"] = True
    if prior_variant and receipt.get("sticky_runtime_variant") != prior_variant:
        receipt["sticky_runtime_variant"] = prior_variant
        receipt["sticky_carried"] = True
