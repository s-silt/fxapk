"""Offline route context remains distinct from external enrichment."""
from ipaddress import IPv4Address, ip_network
from pathlib import Path
from struct import pack
from types import SimpleNamespace

import pytest

from fxapk.core import _offline_ip_intel as engine, pipeline
from fxapk.enrichers import bgp_topology
from fxapk.selfcheck import _bgp_snapshot_component


def test_missing_default_is_noop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FXAPK_BGP_SNAPSHOT", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert bgp_topology.offline_snapshot_path() is None
    assert _bgp_snapshot_component()["status"] == "disabled"


def test_bad_snapshot_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    file = tmp_path / "synthetic.bin"
    file.write_bytes(b"FXBGP002" + bytes(engine.HEADER_BYTES))
    monkeypatch.setenv("FXAPK_BGP_SNAPSHOT", str(file))
    # Syntax and admission are exercised separately; use only a reserved
    # address for this no-network adapter test.
    monkeypatch.setattr(bgp_topology, "is_public_ip_literal", lambda _: True)
    ep = SimpleNamespace(kind="ip", value="192.0.2.3", enrichment={})
    bgp_topology.attach_offline_snapshot_review([ep], limit=1)
    assert ep.enrichment == {
        "offline_bgp_snapshot": {
            "source": "offline_bgp_snapshot",
            "advisory_only": True,
            "status": "failed",
            "error": "snapshot_validation_failed",
        },
    }
    assert _bgp_snapshot_component()["detail"] == "validation failed"


def test_pipeline_offline_dispatch_respects_admission(monkeypatch: pytest.MonkeyPatch) -> None:
    admitted = SimpleNamespace(
        kind="ip", value="198.51.100.2",
        enrichment={"evidence_admission": {"passive_enrichment": {"state": "allowed"}}},
    )
    excluded = SimpleNamespace(kind="ip", value="192.0.2.2", enrichment={})
    state = SimpleNamespace(
        config=SimpleNamespace(online=False, enrich_max_targets=8, enrich_static_ip_max_targets=2),
        endpoints=[admitted, excluded],
        meta={},
    )
    calls = []
    monkeypatch.setattr(pipeline, "_enrichment_targets", lambda _endpoints: [admitted])
    monkeypatch.setattr(
        bgp_topology, "attach_offline_snapshot_review",
        lambda endpoints, *, limit: calls.append((endpoints, limit)),
    )
    pipeline._stage_enrich(state)
    assert calls == [([admitted], 2)]
    assert state.meta["enrichment_execution"] == {"status": "not_run", "reason": "offline"}
    assert not excluded.enrichment


@pytest.mark.parametrize("role", ["cdn_edge", "waf_proxy", "serverless", "unknown"])
def test_non_origin_roles(role: str) -> None:
    data = engine._cloud_role_hint([{"role": role}])
    assert data["can_be_origin"] is False
    assert "service_operator" not in data




def _fixture_tree(prefix: str | None, token: int = 0) -> tuple[bytes, int, int]:
    if prefix is None:
        return (
            engine.TREE_HEAD.pack(1, 0, engine.JUMP_BITS, 1)
            + bytes(engine.JUMP_COUNT * engine.JUMP.size)
            + engine.BLOCK.pack(0, 0, 1, 0)
            + b"\0",
            1,
            0,
        )
    network = ip_network(prefix, strict=True)
    depth = network.prefixlen
    bits = int(network.network_address) >> (32 - depth)
    assert engine.JUMP_BITS <= depth < 32
    children = sum(
        1 << (2 * i + ((bits >> (depth - i - 1)) & 1))
        for i in range(depth)
    )
    jump_index = bits >> (depth - engine.JUMP_BITS)
    jumps = bytearray(engine.JUMP_COUNT * engine.JUMP.size)
    best = ((token << 8) | depth) if depth == engine.JUMP_BITS else 0
    engine.JUMP.pack_into(jumps, jump_index * engine.JUMP.size, engine.JUMP_BITS + 1, best)
    return (
        engine.TREE_HEAD.pack(depth + 1, 1, engine.JUMP_BITS, 1)
        + bytes(jumps)
        + engine.BLOCK.pack(children, 1 << depth, 1, 0)
        + token.to_bytes(3, "little")
        + b"\0",
        depth + 1,
        1,
    )


def _small_snapshot(path: Path) -> None:
    data: dict[str, tuple[bytes, int, int]] = {
        name: (b"", 0, 0) for name in engine.SECTIONS
    }
    data.update(
        v4=_fixture_tree("192.0.2.0/24", 3),
        v6=_fixture_tree(None),
        cloud4=_fixture_tree("192.0.2.0/24", 1),
        cloud6=_fixture_tree(None),
        asns=(
            b"".join(engine.ASN.pack(asn, 0, b"\0\0", *([0] * 22)) for asn in (1, 2)),
            2, 0,
        ),
        cloud_records=(engine.CLOUD.pack(1, 0, 0, 0, 1, 0, 0, 0, 0), 1, 0),
        bgp_groups=(pack("<II", 0, 2), 2, 0),
        bgp_members=(pack("<II", 1, 2), 2, 0),
        cloud_groups=(bytes(4), 1, 0),
        rirs=(bytes(4), 1, 0),
        types=(bytes(4), 1, 0),
        cities=(bytes(4), 1, 0),
        strings=(b"\0cdn_edge\0", 2, 0),
    )
    offset = engine.HEADER_BYTES
    directory = bytearray()
    sections = bytearray()
    for name in engine.SECTIONS:
        block, count, aux = data[name]
        directory += engine.DIRECTORY.pack(offset, len(block), count, aux)
        offset += len(block)
        sections += block
    raw = bytearray(
        engine.HEADER.pack(engine.MAGIC, engine.VERSION, len(engine.SECTIONS),
                           engine.HEADER_BYTES, offset, 1_700_000_000, 0)
        + bytes(32) + directory + sections
    )
    raw[engine.HASH_AT:engine.HASH_AT + 32] = engine.digest_zeroed(raw)
    path.write_bytes(raw)


def test_valid_snapshot_moas_hit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "synthetic.bin"
    _small_snapshot(path)
    if engine.os.name != "nt" and not engine.sys.platform.startswith("linux"):
        pytest.skip("snapshot mounting fails closed on this platform")
    monkeypatch.setenv("FXAPK_BGP_SNAPSHOT", str(path))
    # Reserved addresses are rejected in production; allow the in-memory test
    # endpoint through that one gate without replacing the reader or query.
    monkeypatch.setattr(IPv4Address, "is_global", property(lambda _self: True))
    ep = SimpleNamespace(kind="ip", value="192.0.2.2", enrichment={})
    bgp_topology.attach_offline_snapshot_review([ep], limit=1)
    view = ep.enrichment["offline_bgp_snapshot"]
    assert view["status"] == "hit"
    assert view["snapshot_date"] == "2023-11-14"
    assert view["network_topology"]["origin_asns"] == [1, 2]
    assert view["network_topology"]["multiple_origins"] is True
    assert view["cloud_product"]["role"] == "cdn_edge"
    assert view["cloud_product"]["can_be_origin"] is False
    assert "attribution" not in view
    assert _bgp_snapshot_component()["detail"] == "ready"



def test_unc_snapshot_rejected_before_read(monkeypatch: pytest.MonkeyPatch) -> None:
    if engine.os.name != "nt":
        pytest.skip("UNC path semantics are Windows-specific")
    def unexpected(_self: Path) -> None:
        raise AssertionError("UNC path was touched")
    monkeypatch.setattr(Path, "lstat", unexpected)
    with pytest.raises(engine.SnapshotError, match="non_local_snapshot"):
        engine.local_snapshot_path(Path(r"\\example.invalid\test\snapshot.bin"))
