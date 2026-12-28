"""被动 TLS 叶子证书的 RD11 模板家族：生成、pcap 透传、UID 否定、幂等合并与反代聚簇分组键。"""

from __future__ import annotations

import ipaddress
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from fxapk.core._rd11_cert_template import TEMPLATE_FAMILY_ID_RE
from fxapk.core.closure.expansion import tls_pair_clusters
from fxapk.core.models import Endpoint
from fxapk.core.tls_cert_template import template_family_from_der
from fxapk.dynamic import _pcap_flows, capture, pcap_ingest
from fxapk.dynamic._pcap_tls_quic import _ServerHandshakeReassembler
from tests.test_ja4s_ja4x_and_active_quic import _build_sh, _build_x509_hs, _eth, _ext, _ipv4, _pcap, _tcp, _tls_rec

pytest.importorskip("cryptography")

_KEYS: dict[str, Any] = {}
_NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _key(kind: str) -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    if kind not in _KEYS:
        _KEYS[kind] = ec.generate_private_key(ec.SECP256R1()) if kind == "ec" else rsa.generate_private_key(65537, 2048)
    return _KEYS[kind]


def _leaf_der(cn: str, *, days: int = 365, kind: str = "rsa", extra_ou: bool = False, serial: int = 0x3A5F1C2B9D7E4A61F0C3) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    key = _key(kind)
    attrs = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme Synthetic Ltd"),
    ]
    if extra_ou:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Unit"))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    name = x509.Name(attrs)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_BEFORE + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return leaf.public_bytes(serialization.Encoding.DER)


def _family(der: bytes) -> str:
    family = template_family_from_der(der)
    assert family is not None
    return family


def _server_wire(der: bytes, *, tls13: bool = False) -> bytes:
    if tls13:
        sh = _build_sh(cipher=0x1301, exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d\x00\x02\xaa\xbb")])
        return _tls_rec(sh, 0x16) + _tls_rec(b"\x01", 0x14) + _tls_rec(_build_x509_hs([der]), 0x17)
    sh = _build_sh(cipher=0xC02F, exts=[_ext(0xFF01, b"\x00")])
    return _tls_rec(sh) + _tls_rec(_build_x509_hs([der]))


def _summary(der: bytes, ip: str = "198.51.100.30", tls13: bool = False) -> Any:
    return pcap_ingest.parse_pcap_bytes(_pcap([
        _eth(_ipv4(_tcp(_server_wire(der, tls13=tls13), 443, 52000, seq=2000), 6, ip, "10.0.0.5")),
    ]))


def test_same_script_certificates_share_a_family_and_other_shapes_do_not() -> None:
    base = _family(_leaf_der("alpha.example.test"))
    assert TEMPLATE_FAMILY_ID_RE.fullmatch(base)
    assert _family(_leaf_der("bravo.example.test")) == base
    others = {
        _family(_leaf_der("alpha.example.test", days=90)),
        _family(_leaf_der("alpha.example.test", kind="ec")),
        _family(_leaf_der("alpha.example.test", extra_ou=True)),
    }
    assert len(others) == 3 and base not in others


def test_unparseable_or_oversize_der_gives_no_family(monkeypatch: pytest.MonkeyPatch) -> None:
    assert template_family_from_der(b"") is None
    assert template_family_from_der(bytes(range(64))) is None
    assert template_family_from_der(b"\x30" * (64 * 1024 + 1)) is None
    der = _leaf_der("alpha.example.test")
    assert template_family_from_der(der) is not None
    monkeypatch.setitem(sys.modules, "cryptography", None)
    assert template_family_from_der(der) is None


def _duplicate_extension_der() -> bytes:
    """A real certificate whose SubjectKeyIdentifier OID is rewritten to BasicConstraints: two extensions, one OID."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    key = _key("rsa")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dup.example.test")])
    der = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x51)
        .not_valid_before(_NOT_BEFORE)
        .not_valid_after(_NOT_BEFORE + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier(bytes(20)), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    subject_key_identifier, basic_constraints = bytes.fromhex("0603551d0e"), bytes.fromhex("0603551d13")
    assert der.count(subject_key_identifier) == 1
    return der.replace(subject_key_identifier, basic_constraints)


def test_duplicate_extension_gives_no_family_and_keeps_the_handshake_fingerprints() -> None:
    der = _duplicate_extension_der()
    assert template_family_from_der(der) is None
    wire = _server_wire(der)
    asm = _ServerHandshakeReassembler()
    out = asm.feed(("k", 1), 2000, wire, len(wire))
    assert out is not None and len(out[0]) == 1 and len(out[1]) == 1
    assert asm.take_cert_templates(("k", 1)) == set()
    flow = _summary(der).flows[0]
    assert len(flow.ja4s) == 1 and len(flow.ja4x) == 1 and flow.cert_templates == set()


def test_family_never_contains_subject_text() -> None:
    marker = "uniquemarkerzq"
    family = template_family_from_der(_leaf_der(f"{marker}.example.test"))
    assert isinstance(family, str)
    assert marker not in family and "example" not in family


def test_reassembler_reports_the_family_of_a_tls12_leaf_and_keeps_its_tuple_shape() -> None:
    der = _leaf_der("alpha.example.test")
    wire = _server_wire(der)
    asm = _ServerHandshakeReassembler()
    out = asm.feed(("k", 1), 2000, wire, len(wire))
    assert out is not None and len(out) == 3 and len(out[1]) == 1
    assert asm.take_cert_templates(("k", 1)) == {_family(der)}
    assert asm.take_cert_templates(("k", 1)) == set()
    wire13 = _server_wire(der, tls13=True)
    asm13 = _ServerHandshakeReassembler()
    asm13.feed(("k", 2), 2000, wire13, len(wire13))
    assert asm13.take_cert_templates(("k", 2)) == set()


def test_endpoint_enrichment_and_provenance_carry_the_family(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    der = _leaf_der("alpha.example.test")
    family = _family(der)
    summary = _summary(der)
    assert summary.flows[0].cert_templates == {family}
    endpoint = pcap_ingest.to_runtime_endpoints(summary)[0]
    assert endpoint.enrichment["tls"]["cert_template_families"] == [family]
    assert endpoint.evidences[0].provenance["passive_cert_templates"] == [family]
    as_dict = pcap_ingest._runtime_endpoint_dicts(summary)[0]
    assert as_dict["enrichment"]["tls"]["cert_template_families"] == [family]
    assert as_dict["evidences"][0]["provenance"]["passive_cert_templates"] == [family]
    lead = next(item for item in pcap_ingest.to_report_leads(summary) if item.value.startswith("198.51.100.30"))
    assert lead.source_refs[0].provenance["passive_cert_templates"] == [family]
    plain = pcap_ingest.parse_pcap_bytes(_pcap([
        _eth(_ipv4(_tcp(_tls_rec(_build_sh(cipher=0xC02F)), 443, 52001, seq=10), 6, "198.51.100.31", "10.0.0.5")),
    ]))
    plain_ep = pcap_ingest.to_runtime_endpoints(plain)[0]
    assert "cert_template_families" not in plain_ep.enrichment.get("tls", {})
    assert "passive_cert_templates" not in (plain_ep.evidences[0].provenance or {})
    tls13 = pcap_ingest.to_runtime_endpoints(_summary(der, "198.51.100.32", tls13=True))[0]
    assert "cert_template_families" not in tls13.enrichment.get("tls", {})


def _inbound(port: int, family: str) -> Any:
    return pcap_ingest.Flow(
        "tcp", "198.51.100.44", port, "10.0.0.5", 50000 + port, packets=2, bytes_=200, payload_bytes=100,
        first_ts=10.0, last_ts=11.0, ja4s={"t1302h2_1301_aabbccddeeff"}, cert_templates={family},
    )


_FAM_A = "cert_tmpl_v1_" + "a" * 24
_FAM_B = "cert_tmpl_v1_" + "b" * 24
_ATTR = {
    "tcp/198.51.100.44:80": {"is_target_app": True, "attribution": "confirmed"},
    "tcp/198.51.100.44:443": {"is_target_app": False, "attribution": "other_uid"},
}


def test_denied_carrier_does_not_contribute_its_family(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    denied_only = pcap_ingest.PcapSummary(flows=[_inbound(443, _FAM_A)], parse_status="ok")
    flows_dicts = pcap_ingest._runtime_endpoint_dicts(denied_only, app_attr=_ATTR)
    assert all("tls" not in item["enrichment"] for item in flows_dicts)
    assert all(
        "passive_cert_templates" not in (ev.get("provenance") or {}) for item in flows_dicts for ev in item["evidences"]
    )
    assert all("tls" not in ep.enrichment for ep in pcap_ingest.to_runtime_endpoints(denied_only, app_attr=_ATTR))
    mixed = pcap_ingest.PcapSummary(flows=[_inbound(80, _FAM_B), _inbound(443, _FAM_A)], parse_status="ok")
    (endpoint,) = pcap_ingest.to_runtime_endpoints(mixed, app_attr=_ATTR)
    assert endpoint.enrichment["tls"]["cert_template_families"] == [_FAM_B]
    assert endpoint.evidences[0].provenance["passive_cert_templates"] == [_FAM_B]
    pre_attr = pcap_ingest.to_runtime_endpoints(mixed, app_attr=None)
    assert pre_attr[0].enrichment["tls"]["cert_template_families"] == [_FAM_A, _FAM_B]
    capture._annotate_runtime_endpoints(pre_attr, mixed, _ATTR)
    assert pre_attr[0].enrichment["tls"]["cert_template_families"] == [_FAM_B]
    assert pre_attr[0].evidences[0].provenance["passive_cert_templates"] == [_FAM_B]
    all_denied = {key: {"is_target_app": False, "attribution": "other_uid"} for key in _ATTR}
    pre_denied = pcap_ingest.to_runtime_endpoints(mixed, app_attr=None)
    capture._annotate_runtime_endpoints(pre_denied, mixed, all_denied)
    assert "tls" not in pre_denied[0].enrichment
    assert "passive_cert_templates" not in (pre_denied[0].evidences[0].provenance or {})


def _pcap_evidence(templates: list[str], **extra: Any) -> dict[str, Any]:
    return {
        "location": "pcap", "source": "runtime-pcap", "scope": "case_evidence",
        "provenance": {"passive_ja4s": ["s1"], "passive_cert_templates": templates}, **extra,
    }


def test_idempotent_merge_and_surviving_rebuild_handle_families() -> None:
    enr: dict[str, Any] = {"tls": {"ja4s": "s1", "ja4s_values": ["s1"], "cert_template_families": [_FAM_A]}}
    new_tls = {"ja4s": "s1", "ja4s_values": ["s1"], "cert_template_families": [_FAM_B, _FAM_A]}
    assert pcap_ingest._merge_passive_tls_enrichment(enr, new_tls) is True
    assert enr["tls"]["cert_template_families"] == [_FAM_A, _FAM_B]
    assert pcap_ingest._merge_passive_tls_enrichment(enr, new_tls) is False
    hit: dict[str, Any] = {"enrichment": {"tls": {"ja4s": "s1", "cert_template_families": [_FAM_A, _FAM_B]}}}
    evs = [_pcap_evidence([_FAM_B]), _pcap_evidence([_FAM_A], source=pcap_ingest._UNATTRIBUTED_SOURCE)]
    assert pcap_ingest._surviving_passive_cert_templates(evs) == {_FAM_B}
    assert pcap_ingest._reconcile_passive_tls_enrichment(hit, evs, None, has_denial=True) is True
    assert hit["enrichment"]["tls"]["cert_template_families"] == [_FAM_B]
    verified: dict[str, Any] = {"enrichment": {"tls": {"tls_verified": True, "cert_template_families": [_FAM_A]}}}
    assert pcap_ingest._reconcile_passive_tls_enrichment(verified, evs, None, has_denial=True) is False
    assert verified["enrichment"]["tls"]["cert_template_families"] == [_FAM_A]


def test_optional_argument_keeps_old_outputs_identical() -> None:
    assert _pcap_flows._pcap_tls_enrichment({"s"}, {"x"}) == _pcap_flows._pcap_tls_enrichment({"s"}, {"x"}, frozenset())
    assert "cert_template_families" not in _pcap_flows._pcap_tls_enrichment({"s"}, {"x"})
    assert _pcap_flows._pcap_fp_provenance({"a"}, {"s"}, {"x"}) == _pcap_flows._pcap_fp_provenance({"a"}, {"s"}, {"x"}, frozenset())
    assert "passive_cert_templates" not in _pcap_flows._pcap_fp_provenance({"a"}, {"s"}, {"x"})
    assert _pcap_flows._pcap_tls_enrichment({"s"}, {"x"}, {_FAM_A})["cert_template_families"] == [_FAM_A]
    assert _pcap_flows._pcap_fp_provenance(set(), set(), set(), {_FAM_A})["passive_cert_templates"] == [_FAM_A]


@pytest.fixture
def _shared_space_is_public(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cluster members use RFC 6598 ``100.64.0.0/10`` fixtures; let only that range pass the public-IP filter."""
    from fxapk.core.closure import sources

    real = sources._normalized_public_ip
    shared = ipaddress.ip_network("100.64.0.0/10")
    monkeypatch.setattr(
        sources, "_normalized_public_ip", lambda value: str(value) if ipaddress.ip_address(str(value)) in shared else real(value),
    )


def _tls_ip(ip: str, family: str | None, *, ja4s: Any = "s1", ja4x: Any = "x1") -> Endpoint:
    tls: dict[str, Any] = {"ja4s": ja4s, "ja4s_values": [ja4s], "ja4x": ja4x, "ja4x_values": [ja4x]}
    if family is not None:
        tls["cert_template_families"] = family if isinstance(family, list) else [family]
    return Endpoint(kind="ip", value=ip, enrichment={"tls": tls})


@pytest.mark.usefixtures("_shared_space_is_public")
def test_clusters_group_by_template_family_when_known() -> None:
    same = tls_pair_clusters([_tls_ip("100.64.0.4", _FAM_A), _tls_ip("100.64.0.2", _FAM_A)])
    assert len(same) == 1
    assert same[0]["cert_template_family"] == _FAM_A
    assert same[0]["basis"] == "passive_ja4s_ja4x_pair_cert_template"
    assert same[0]["members"] == ["100.64.0.2", "100.64.0.4"]
    split = tls_pair_clusters([
        _tls_ip("100.64.0.4", _FAM_A), _tls_ip("100.64.0.2", _FAM_A),
        _tls_ip("100.64.0.9", _FAM_B), _tls_ip("100.64.0.8", _FAM_B),
    ])
    assert [(c["cert_template_family"], c["members"]) for c in split] == [
        (_FAM_A, ["100.64.0.2", "100.64.0.4"]), (_FAM_B, ["100.64.0.8", "100.64.0.9"]),
    ]
    assert tls_pair_clusters([_tls_ip("100.64.0.4", _FAM_A), _tls_ip("100.64.0.2", _FAM_B)]) == []


@pytest.mark.usefixtures("_shared_space_is_public")
def test_family_known_in_one_view_applies_to_every_view_of_that_ip() -> None:
    domain = Endpoint(kind="domain", value="front.example.test", enrichment={
        "resolved_ip_enrichment": {
            "100.64.0.4": {"tls": {"ja4s": "s1", "ja4s_values": ["s1"], "ja4x": "x1", "ja4x_values": ["x1"]}},
        },
    })
    (cluster,) = tls_pair_clusters([domain, _tls_ip("100.64.0.4", _FAM_A), _tls_ip("100.64.0.2", _FAM_A)])
    assert cluster["members"] == ["100.64.0.2", "100.64.0.4"]
    assert cluster["cert_template_family"] == _FAM_A


@pytest.mark.usefixtures("_shared_space_is_public")
def test_clusters_without_families_keep_the_old_shape() -> None:
    (cluster,) = tls_pair_clusters([_tls_ip("100.64.0.4", None), _tls_ip("100.64.0.2", None)])
    assert cluster == {
        "cluster_id": "tls-pair-cluster-0001", "ja4s": "s1", "ja4x": "x1",
        "members": ["100.64.0.2", "100.64.0.4"], "basis": "passive_ja4s_ja4x_pair", "review_only": True,
    }
    (ignored,) = tls_pair_clusters([_tls_ip("100.64.0.4", ["not-a-family"]), _tls_ip("100.64.0.2", None)])
    assert "cert_template_family" not in ignored and ignored["basis"] == "passive_ja4s_ja4x_pair"


@pytest.mark.usefixtures("_shared_space_is_public")
def test_ip_with_two_families_joins_no_cluster() -> None:
    clusters = tls_pair_clusters([
        _tls_ip("100.64.0.4", [_FAM_A, _FAM_B]), _tls_ip("100.64.0.2", _FAM_A), _tls_ip("100.64.0.9", _FAM_A),
    ])
    assert [c["members"] for c in clusters] == [["100.64.0.2", "100.64.0.9"]]
