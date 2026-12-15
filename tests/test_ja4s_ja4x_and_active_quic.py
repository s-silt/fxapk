"""Tests for passive JA4S/JA4X, active TLS 1.3/QUIC server fingerprinting, and origin corroboration."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import time
from typing import Any

import pytest

from fxapk.core import attribution, corpus, origin_check as oc, pinned_transport as pt_net
from fxapk.core import probe_checks as pc, probe_target as pt
from fxapk.core.origin_projection import integrate_check
from fxapk.dynamic import pcap_ingest
from fxapk.network import active_tls_quic as atq
from fxapk.network.fingerprints import (
    HELLO_RETRY_REQUEST_RANDOM,
    JA4S_CANONICAL_RE,
    JA4X_CANONICAL_RE,
    TlsServerHelloFields,
    ja4s_server,
    ja4x_cert,
)


# ---------------------------------------------------------------------------
# Synthetic wire & ASN.1 DER builders (RFC 2606/5737 addresses & domains only)
# ---------------------------------------------------------------------------

def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = b"\x82" + struct.pack("!H", n)
    return bytes([tag]) + ln + body


def _der_name(oid_hex_list: list[str]) -> bytes:
    rdns = [
        _tlv(0x31, _tlv(0x30, _tlv(0x06, bytes.fromhex(oid_hex)) + _tlv(0x0C, b"val")))
        for oid_hex in oid_hex_list
    ]
    return _tlv(0x30, b"".join(rdns))


def _der_synthetic_x509(
    issuer_oids: list[str], subject_oids: list[str], ext_oids: list[str]
) -> bytes:
    tbs_parts = [
        _tlv(0xA0, _tlv(0x02, b"\x02")),  # v3
        _tlv(0x02, b"\x01"),  # serial
        _tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + _tlv(0x05, b"")),  # sig alg
        _der_name(issuer_oids),
        _tlv(0x30, _tlv(0x17, b"260101000000Z") + _tlv(0x17, b"270101000000Z")),  # validity
        _der_name(subject_oids),
        _tlv(0x30, _tlv(0x30, _tlv(0x06, bytes.fromhex("2a8648ce3d0201"))) + _tlv(0x03, b"\x00\x04")),  # spki
    ]
    if ext_oids:
        ext_seq = b"".join(
            _tlv(0x30, _tlv(0x06, bytes.fromhex(oid_hex)) + _tlv(0x04, b"\x05\x00"))
            for oid_hex in ext_oids
        )
        tbs_parts.append(_tlv(0xA3, _tlv(0x30, ext_seq)))
    tbs = _tlv(0x30, b"".join(tbs_parts))
    sig_alg = _tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + _tlv(0x05, b""))
    sig_val = _tlv(0x03, b"\x00\x01\x02\x03")
    return _tlv(0x30, tbs + sig_alg + sig_val)


def _ext(et: int, body: bytes) -> bytes:
    return struct.pack("!HH", et, len(body)) + body


def _alpn_ext(protos: tuple[bytes, ...]) -> bytes:
    items = b"".join(bytes([len(p)]) + p for p in protos)
    return _ext(0x0010, struct.pack("!H", len(items)) + items)


def _build_sh(
    *,
    legacy_version: int = 0x0303,
    cipher: int = 0x1301,
    exts: list[bytes] | None = None,
    server_random: bytes = b"\x22" * 32,
) -> bytes:
    ext_blob = b"".join(exts or [])
    body = (
        struct.pack("!H", legacy_version)
        + server_random
        + b"\x00"
        + struct.pack("!HB", cipher, 0)
        + (struct.pack("!H", len(ext_blob)) + ext_blob if exts else b"")
    )
    return b"\x02" + struct.pack("!I", len(body))[1:] + body


def _build_x509_hs(der_blobs: list[bytes]) -> bytes:
    entries = b"".join(struct.pack("!I", len(d))[1:] + d for d in der_blobs)
    body = struct.pack("!I", len(entries))[1:] + entries
    return b"\x0b" + struct.pack("!I", len(body))[1:] + body


def _tls_rec(payload: bytes, ctype: int = 0x16, ver: bytes = b"\x03\x03") -> bytes:
    return bytes([ctype]) + ver + struct.pack("!H", len(payload)) + payload


def _eth(payload: bytes) -> bytes:
    return b"\x11\x22\x33\x44\x55\x66\xaa\xbb\xcc\xdd\xee\xff\x08\x00" + payload


def _ipv4(payload: bytes, proto: int, src: str, dst: str) -> bytes:
    hdr = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return hdr + payload


def _tcp(payload: bytes, sport: int, dport: int, seq: int = 1000, flags: int = 0x18) -> bytes:
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, (5 << 4), flags, 65535, 0, 0)
    return hdr + payload


def _udp(payload: bytes, sport: int, dport: int) -> bytes:
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return hdr + payload


def _pcap(pkts: list[bytes]) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, pkt in enumerate(pkts):
        out += struct.pack("<IIII", 1700000100 + i, 0, len(pkt), len(pkt)) + pkt
    return out


def _build_quic_server_initial(
    orig_dcid: bytes,
    plain_frames: bytes,
    *,
    pkt_dcid: bytes = b"\x01\x02\x03\x04",
    pkt_scid: bytes = b"\x0a\x0b\x0c\x0d",
    pn: int = 0,
) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key, iv, hp = atq._derive_quic_keys(orig_dcid, b"server in")
    pn_b = struct.pack("!H", pn)
    padded = plain_frames + (b"\x00" * max(0, 24 - len(plain_frames)))
    prefix = bytes([0xC1]) + b"\x00\x00\x00\x01" + bytes([len(pkt_dcid)]) + pkt_dcid + bytes([len(pkt_scid)]) + pkt_scid + b"\x00"
    len_b = struct.pack("!H", 0x4000 | (len(pn_b) + len(padded) + 16))
    aad = prefix + len_b + pn_b
    nonce = bytes(a ^ b for a, b in zip(iv, b"\x00" * 10 + pn_b))
    ct = AESGCM(key).encrypt(nonce, padded, aad)
    mask = atq._quic_hp_mask(hp, ct[2:18])
    first = prefix[0] ^ (mask[0] & 0x0F)
    masked_pn = bytes(pn_b[i] ^ mask[1 + i] for i in range(2))
    return bytes([first]) + prefix[1:] + len_b + masked_pn + ct


def _make_x509_cert_and_key(cn: str, sans: list[str], org: str = "Acme Synthetic Ltd"):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return der, cert_pem, key_pem


# ---------------------------------------------------------------------------
# 1. FoxIO JA4S & pure-stdlib DER JA4X unit tests
# ---------------------------------------------------------------------------

def test_ja4s_server_tls12_tls13_quic_wire_order_and_hrr_exclusion() -> None:
    # TLS 1.3 TCP: wire order preserved (0x002B, 0x0033 != 0x0033, 0x002B)
    fp1 = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    fp2 = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x0033, 0x002B), complete=True,
    ))
    assert fp1 is not None and fp2 is not None
    assert fp1.startswith("t130200_1301_")
    assert fp2.startswith("t130200_1301_")
    assert fp1 != fp2, "JA4S must hash extensions in wire order, NOT sorted"
    assert fp1.endswith(hashlib.sha256(b"002b,0033").hexdigest()[:12])

    # TLS 1.2 with SNI (0x0000) + ALPN (0x0010): FoxIO JA4S hashes ALL non-GREASE ServerHello exts in wire order
    fp12 = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=None,
        cipher_suite=0xC02F, extensions=(0x0000, 0x0010, 0xFF01),
        alpn_protocol=b"h2", complete=True,
    ))
    assert fp12 == f"t1203h2_c02f_{hashlib.sha256(b'0000,0010,ff01').hexdigest()[:12]}"

    # QUIC v1 ServerHello
    fpq = ja4s_server(TlsServerHelloFields(
        transport="quic", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1302, extensions=(0x002B, 0x0033), complete=True,
    ))
    assert fpq is not None and fpq.startswith("q130200_1302_")
    assert JA4S_CANONICAL_RE.fullmatch(fpq)

    # Empty extensions -> 000000000000 per FoxIO JA4S spec
    fp_empty = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, cipher_suite=0x002F,
        extensions=(), alpn_protocol=None, complete=True,
    ))
    assert fp_empty == "t120000_002f_000000000000"

    # Fail-closed: HRR random, incomplete, duplicate extensions, missing selected_version/ALPN
    assert ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
        server_random=HELLO_RETRY_REQUEST_RANDOM,
    )) is None
    assert ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, cipher_suite=0x1301,
        extensions=(0x002B,), selected_version=0x0304, complete=False,
    )) is None
    assert ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, cipher_suite=0xC02F,
        extensions=(0xFF01, 0xFF01), complete=True,
    )) is None
    assert ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, cipher_suite=0x1301,
        extensions=(0x002B,), selected_version=None, complete=True,
    )) is None
    assert ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, cipher_suite=0xC02F,
        extensions=(0x0010,), alpn_protocol=None, complete=True,
    )) is None


def test_ja4x_cert_wire_order_empty_sections_and_fail_closed_der() -> None:
    c1 = _der_synthetic_x509(["550406", "55040a", "550403"], ["550403", "55040a"], ["551d13", "551d11"])
    c2 = _der_synthetic_x509(["55040a", "550406", "550403"], ["550403", "55040a"], ["551d13", "551d11"])
    fp1 = ja4x_cert(c1)
    fp2 = ja4x_cert(c2)
    assert fp1 == (
        f"{hashlib.sha256(b'550406,55040a,550403').hexdigest()[:12]}"
        f"_{hashlib.sha256(b'550403,55040a').hexdigest()[:12]}"
        f"_{hashlib.sha256(b'551d13,551d11').hexdigest()[:12]}"
    )
    assert fp2 is not None and fp1 != fp2, "JA4X must preserve wire RDN OID order"
    assert JA4X_CANONICAL_RE.fullmatch(fp1)

    # Empty subject + no extensions -> "000000000000" per FoxIO spec
    c_v1 = _der_synthetic_x509(["550403"], [], [])
    fp_v1 = ja4x_cert(c_v1)
    assert fp_v1 == f"{hashlib.sha256(b'550403').hexdigest()[:12]}_000000000000_000000000000"

    # Malformed / truncated / trailing bytes / indefinite BER / deeply nested -> None
    assert ja4x_cert(b"") is None
    assert ja4x_cert(c1[:-4]) is None
    assert ja4x_cert(c1 + b"\x00") is None
    assert ja4x_cert(b"\x30\x80\x00\x00") is None  # BER indefinite length
    nested = b"\x05\x00"
    for _ in range(30):
        nested = _tlv(0x30, nested)
    assert ja4x_cert(nested) is None

    # Non-canonical DER OIDs (X.690 §8.19.2 leading 0x80), oversized subidentifier (>16B), oversized OID (>128B) -> None
    assert ja4x_cert(_der_synthetic_x509(["558004"], ["550403"], [])) is None
    assert ja4x_cert(_der_synthetic_x509(["805504"], ["550403"], [])) is None
    assert ja4x_cert(_der_synthetic_x509(["550403"], ["550403"], ["55" + "81" * 16 + "01"])) is None
    assert ja4x_cert(_der_synthetic_x509(["55" * 129], ["550403"], [])) is None
    # Valid non-leading 0x80 inside multi-byte base-128 subidentifier (e.g. 0x81 0x80 0x00 = 16384) and arc 0x00
    assert ja4x_cert(_der_synthetic_x509(["2a818000", "550003"], ["550403"], [])) is not None


# ---------------------------------------------------------------------------
# 2. Passive PCAP ingest: TCP TLS 1.2 / 1.3, multi-segment reassembly, QUIC
# ---------------------------------------------------------------------------

def test_pcap_ingest_tls12_coalesced_and_multisegment_ja4s_ja4x(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    leaf_der = _der_synthetic_x509(["550406", "550403"], ["550403"], ["551d11"])
    expected_ja4x = ja4x_cert(leaf_der)
    sh = _build_sh(cipher=0xC02F, exts=[_alpn_ext((b"h2",)), _ext(0xFF01, b"\x00")])
    expected_ja4s = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, cipher_suite=0xC02F,
        extensions=(0x0010, 0xFF01), alpn_protocol=b"h2", complete=True,
    ))
    x509_hs = _build_x509_hs([leaf_der])

    # A) Coalesced ServerHello + Certificate in one TCP segment (two consecutive 0x16 records)
    wire_a = _tls_rec(sh) + _tls_rec(x509_hs)
    pkts_a = [_eth(_ipv4(_tcp(wire_a, 443, 52000, seq=2000), 6, "198.51.100.10", "10.0.0.5"))]
    sum_a = pcap_ingest.parse_pcap_bytes(_pcap(pkts_a))
    assert sum_a.parse_status == "ok"
    assert sum_a.flows[0].ja4s == {expected_ja4s}
    assert sum_a.flows[0].ja4x == {expected_ja4x}
    assert sum_a.flows[0].ja4 == set(), "Server JA4S must NEVER mix into client ja4"

    # B) Multi-segment out-of-order reassembly (ServerHello + split Certificate across 3 TCP segments)
    wire_b = _tls_rec(sh + x509_hs)  # coalesced inside single 0x16 record, split across TCP segments
    c1, c2 = 30, 80
    pkts_b = [
        _eth(_ipv4(_tcp(wire_b[:c1], 443, 52001, seq=3000), 6, "198.51.100.11", "10.0.0.5")),
        _eth(_ipv4(_tcp(wire_b[c2:], 443, 52001, seq=3000 + c2), 6, "198.51.100.11", "10.0.0.5")),  # out-of-order
        _eth(_ipv4(_tcp(wire_b[c1:c2], 443, 52001, seq=3000 + c1), 6, "198.51.100.11", "10.0.0.5")),
    ]
    sum_b = pcap_ingest.parse_pcap_bytes(_pcap(pkts_b))
    remotes_b = pcap_ingest.remote_endpoints(sum_b)
    assert len(remotes_b) == 1
    assert remotes_b[0].ja4s == {expected_ja4s}
    assert remotes_b[0].ja4x == {expected_ja4x}
    assert remotes_b[0].ja4 == set()

    # Provenance & enrichment["tls"]["ja4s"] -> attribution auto-consumption
    leads = pcap_ingest.to_report_leads(sum_b)
    ip_lead = next(l for l in leads if l.value.startswith("198.51.100.11"))
    assert ip_lead.source_refs[0].provenance["passive_ja4s"] == [expected_ja4s]
    assert ip_lead.source_refs[0].provenance["passive_ja4x"] == [expected_ja4x]

    rt_eps = pcap_ingest.to_runtime_endpoints(sum_b)
    ip_ep = next(ep for ep in rt_eps if ep.value == "198.51.100.11")
    assert ip_ep.evidences[0].provenance["passive_ja4s"] == [expected_ja4s]
    assert ip_ep.evidences[0].provenance["passive_ja4x"] == [expected_ja4x]
    assert ip_ep.enrichment["tls"]["ja4s"] == expected_ja4s
    assert ip_ep.enrichment["tls"]["ja4x"] == expected_ja4x

    rt_dicts = pcap_ingest._runtime_endpoint_dicts(sum_b)
    assert rt_dicts[0]["evidences"][0]["provenance"]["passive_ja4s"] == [expected_ja4s]
    assert rt_dicts[0]["evidences"][0]["provenance"]["passive_ja4x"] == [expected_ja4x]
    assert rt_dicts[0]["enrichment"]["tls"]["ja4s"] == expected_ja4s
    att = attribution.build_endpoint_attribution("ip", "198.51.100.11", rt_dicts[0]["enrichment"])
    assert att is None, "Passive JA4S alone must not fabricate security_proxy fronting attribution"
    srv_a = attribution.build_ip_attribution("198.51.100.11", {"country": "US", "tls_ja4s": expected_ja4s})
    srv_b = attribution.build_ip_attribution("198.51.100.12", {"country": "US", "tls_ja4s": expected_ja4s})
    assert srv_a["edge_provider"].get("category") != attribution.CAT_SECURITY_PROXY
    assert srv_a["edge_provider"].get("tier") is None
    assert attribution.cluster_fronting([srv_a, srv_b]) == 0


def test_pcap_ingest_tls13_never_fabricates_ja4x_and_excludes_hrr() -> None:
    leaf_der = _der_synthetic_x509(["550403"], ["550403"], ["551d11"])
    sh13 = _build_sh(cipher=0x1301, exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d\x00\x02\xaa\xbb")])
    expected_ja4s = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    # Even if a 0x17 encrypted record carries bytes looking like a Certificate handshake, NEVER emit JA4X
    wire13 = _tls_rec(sh13, 0x16) + _tls_rec(b"\x01", 0x14) + _tls_rec(_build_x509_hs([leaf_der]), 0x17)
    s13 = pcap_ingest.parse_pcap_bytes(_pcap([
        _eth(_ipv4(_tcp(wire13, 443, 52002, seq=100), 6, "198.51.100.12", "10.0.0.5")),
    ]))
    assert s13.flows[0].ja4s == {expected_ja4s}
    assert s13.flows[0].ja4x == set(), "TLS 1.3 encrypted 0x17 must NEVER yield passive JA4X"

    # HelloRetryRequest must NOT produce JA4S
    hrr = _build_sh(
        cipher=0x1301,
        exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d")],
        server_random=HELLO_RETRY_REQUEST_RANDOM,
    )
    shrr = pcap_ingest.parse_pcap_bytes(_pcap([
        _eth(_ipv4(_tcp(_tls_rec(hrr, 0x16), 443, 52003, seq=100), 6, "198.51.100.13", "10.0.0.5")),
    ]))
    assert shrr.flows[0].ja4s == set()

    # Oversized >64 KiB server handshake stays bounded without emitting fake JA4X
    sh12 = _build_sh(cipher=0xC02F, exts=[_ext(0xFF01, b"\x00")])
    huge_hs0b_hdr = b"\x0b" + struct.pack("!I", 70000)[1:] + b"\x00" * 16000
    huge_segs = [
        _eth(_ipv4(_tcp(_tls_rec(sh12, 0x16), 443, 52004, seq=1000), 6, "198.51.100.14", "10.0.0.5")),
    ]
    seq = 1000 + len(_tls_rec(sh12, 0x16))
    for _ in range(5):
        rec = _tls_rec(huge_hs0b_hdr, 0x16)
        huge_segs.append(_eth(_ipv4(_tcp(rec, 443, 52004, seq=seq), 6, "198.51.100.14", "10.0.0.5")))
        seq += len(rec)
    shuge = pcap_ingest.parse_pcap_bytes(_pcap(huge_segs))
    assert shuge.parse_status == "ok"
    assert len(shuge.flows[0].ja4s) == 1
    assert shuge.flows[0].ja4x == set()


def test_pcap_ingest_quic_server_initial_derives_server_in_keys_for_ja4s(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    dcid = bytes.fromhex("8394c8f03e515708")
    scid = bytes.fromhex("1122334455667788")
    client_pkt = atq.build_quic_v1_initial_packet(sni="quic.example.test", dcid=dcid, scid=scid)

    sh_quic = _build_sh(cipher=0x1301, exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d\x00\x02\x11\x22")])
    expected_q_ja4s = ja4s_server(TlsServerHelloFields(
        transport="quic", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    assert expected_q_ja4s is not None and expected_q_ja4s.startswith("q13")
    # Put an ACK frame (0x02) BEFORE CRYPTO (0x06) just like real QUIC servers
    ack_frame = b"\x02\x00\x00\x00\x00"
    crypto_frame = b"\x06" + atq._enc_varint(0) + atq._enc_varint(len(sh_quic)) + sh_quic
    server_pkt = _build_quic_server_initial(dcid, ack_frame + crypto_frame, pkt_dcid=scid)

    summary = pcap_ingest.parse_pcap_bytes(_pcap([
        _eth(_ipv4(_udp(client_pkt, 53000, 443), 17, "10.0.0.5", "198.51.100.20")),
        _eth(_ipv4(_udp(server_pkt, 443, 53000), 17, "198.51.100.20", "10.0.0.5")),
    ]))
    remotes = pcap_ingest.remote_endpoints(summary)
    assert len(remotes) == 1
    rem = remotes[0]
    assert rem.sni == {"quic.example.test"}
    assert any(fp.startswith("q13") for fp in rem.ja4)
    assert rem.ja4s == {expected_q_ja4s}
    assert rem.ja4x == set(), "QUIC must NEVER claim passive JA4X"
    assert not (rem.ja4 & rem.ja4s)


# ---------------------------------------------------------------------------
# 3. Corpus projection & weak sightings (RELATION_INDEX_VERSION unchanged!)
# ---------------------------------------------------------------------------

def test_corpus_passive_ja4s_ja4x_projection_and_sightings_keep_relation_version() -> None:
    assert corpus.RELATION_INDEX_VERSION == "evidence-admission/1"
    assert "passive_ja4s" in corpus._REPORT_DERIVED_MANIFEST_FIELDS
    assert "passive_ja4x" in corpus._REPORT_DERIVED_MANIFEST_FIELDS

    fp_s = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    fp_x = ja4x_cert(_der_synthetic_x509(["550406", "550403"], ["550403"], ["551d11"]))
    assert fp_s is not None and fp_x is not None

    def _report(sha: str, *, location: str = "pcap", scope: str = "case_evidence") -> dict[str, Any]:
        return {
            "meta": {"sample_sha256": sha},
            "endpoints": [{
                "value": "198.51.100.30",
                "kind": "ip",
                "evidences": [{
                    "source": "runtime-pcap",
                    "location": location,
                    "scope": scope,
                    "snippet": "->198.51.100.30:443/tcp",
                    "provenance": {"passive_ja4s": [fp_s], "passive_ja4x": [fp_x]},
                }],
            }],
        }

    sha1, sha2 = "1" * 64, "2" * 64
    row1 = corpus.manifest_entry(_report(sha1), case_id="case_a")
    row2 = corpus.manifest_entry(_report(sha2), case_id="case_b")
    assert row1["relation_index_version"] == "evidence-admission/1"
    assert row1["passive_ja4s"] == [fp_s]
    assert row1["passive_ja4x"] == [fp_x]

    # Non-pcap or non-case_evidence must be ignored
    assert "passive_ja4s" not in corpus.manifest_entry(_report(sha1, scope="batch_reference"))
    assert "passive_ja4x" not in corpus.manifest_entry(_report(sha1, location="static"))

    assert corpus.shared_ja4s_from_entries([row1, row2]) == [{
        "ja4s": fp_s, "cases": ["case_a", "case_b"], "samples": [sha1, sha2],
        "strength": "weak", "meaning": "descriptive_compatibility_only",
    }]
    assert corpus.shared_ja4x_from_entries([row1, row2]) == [{
        "ja4x": fp_x, "cases": ["case_a", "case_b"], "samples": [sha1, sha2],
        "strength": "weak", "meaning": "descriptive_compatibility_only",
    }]
    # Common server stack suppression (nginx / cloudflare / letsencrypt)
    assert corpus.shared_ja4s_sightings([
        {"case": "c1", "sample": "s1", "ja4s": fp_s, "complete": True, "stack_label": "nginx"},
        {"case": "c2", "sample": "s2", "ja4s": fp_s, "complete": True},
    ]) == []
    assert corpus.shared_ja4x_sightings([
        {"case": "c1", "sample": "s1", "ja4x": fp_x, "complete": True, "stack_label": "letsencrypt"},
        {"case": "c2", "sample": "s2", "ja4x": fp_x, "complete": True},
    ]) == []


# ---------------------------------------------------------------------------
# 4. Pinned UDP SSRF enforcement
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("addr", [
    "127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
    "169.254.169.254", "fe80::1", "100.64.0.1",
    "64:ff9b::10.0.0.1", "::ffff:127.0.0.1", "2002:0a00:0001::1",
])
def test_connect_pinned_udp_blocks_nonpublic_ssrf(addr: str) -> None:
    with pytest.raises(ValueError, match="non_public_address"):
        pt_net.connect_pinned_udp(addr, 443, 1.0)


def test_connect_pinned_udp_checks_peer_pinning(monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[bool] = []

    class FakeUdp:
        def settimeout(self, _t: Any) -> None: ...
        def connect(self, _a: Any) -> None: ...
        def getpeername(self) -> tuple[str, int]: return ("198.51.100.99", 443)
        def close(self) -> None: closed.append(True)

    monkeypatch.setattr(pt_net.socket, "socket", lambda *a, **k: FakeUdp())
    monkeypatch.setattr(pt_net, "public_ip", lambda v: v)
    with pytest.raises(ValueError, match="connected_peer_mismatch"):
        pt_net.connect_pinned_udp("198.51.100.1", 443, 1.0)
    assert closed == [True]


# ---------------------------------------------------------------------------
# 5. Active TLS 1.3 wrap_bio + single-packet UDP QUIC Initial
# ---------------------------------------------------------------------------

def test_active_tls13_wrap_bio_real_in_memory_handshake_and_refusal_shapes(tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    der, cert_pem, key_pem = _make_x509_cert_and_key("origin.example.test", ["origin.example.test"])
    expected_ja4x = ja4x_cert(der)
    cert_file, key_file = tmp_path / "srv.crt", tmp_path / "srv.key"
    cert_file.write_text(cert_pem, encoding="utf-8")
    key_file.write_text(key_pem, encoding="utf-8")

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    srv_ctx.load_cert_chain(str(cert_file), str(key_file))
    srv_ctx.set_alpn_protocols(["h2", "http/1.1"])
    srv_in, srv_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    srv_obj = srv_ctx.wrap_bio(srv_in, srv_out, server_side=True)

    class InMemoryTlsSock:
        def __init__(self) -> None:
            self.to_client = bytearray()

        def settimeout(self, _t: float) -> None: ...

        def sendall(self, data: bytes) -> None:
            srv_in.write(data)
            try:
                srv_obj.do_handshake()
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
            if chunk := srv_out.read():
                self.to_client.extend(chunk)

        def recv(self, n: int) -> bytes:
            out = bytes(self.to_client[:n])
            del self.to_client[:n]
            return out

    cli_ctx = ssl.create_default_context()
    cli_ctx.load_verify_locations(cadata=cert_pem)
    info, got_der = atq.probe_tls_server_fingerprint(
        InMemoryTlsSock(),
        sni="origin.example.test",
        deadline=time.monotonic() + 5.0,
        max_bytes=256 * 1024,
        ssl_context=cli_ctx,
    )
    assert info["handshake_ok"] is True
    assert got_der == der
    assert info["tls_version"] == "TLSv1.3"
    assert info["alpn"] == "h2"
    assert isinstance(info["ja4s"], str) and info["ja4s"].startswith("t13")
    assert JA4S_CANONICAL_RE.fullmatch(info["ja4s"])
    assert info["ja4x"] == expected_ja4x
    assert info["consumed_bytes"] == len(der)
    assert info["handshake_bytes"] > len(der)

    # Exact retained-DER budget (max_bytes == len(der) < handshake_bytes) succeeds; len(der) - 1 fails with consumed_bytes == 0
    for budget, expect_ok in ((len(der), True), (len(der) - 1, False)):
        s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
        s_obj = srv_ctx.wrap_bio(s_in, s_out, server_side=True)

        class _MemSock:
            def __init__(self, _si: ssl.MemoryBIO = s_in, _so: ssl.MemoryBIO = s_out, _ob: ssl.SSLObject = s_obj) -> None:
                self.buf, self._si, self._so, self._ob = bytearray(), _si, _so, _ob
            def settimeout(self, _t: float) -> None: ...
            def sendall(self, data: bytes) -> None:
                self._si.write(data)
                try:
                    self._ob.do_handshake()
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    pass
                if chunk := self._so.read():
                    self.buf.extend(chunk)
            def recv(self, n: int) -> bytes:
                out = bytes(self.buf[:n])
                del self.buf[:n]
                return out

        b_info, b_der = atq.probe_tls_server_fingerprint(
            _MemSock(), sni="origin.example.test", deadline=time.monotonic() + 5.0,
            max_bytes=budget, ssl_context=cli_ctx,
        )
        assert b_info["handshake_ok"] is expect_ok
        assert b_info["consumed_bytes"] == (len(der) if expect_ok else 0)
        assert b_der == (der if expect_ok else b"")

    # Refusal shapes: TLS 0x15 unrecognized_name alert (112), TCP RST, EOF
    class AlertSock:
        def settimeout(self, _t: float) -> None: ...
        def sendall(self, _d: bytes) -> None: ...
        def recv(self, _n: int) -> bytes: return _tls_rec(b"\x02\x70", ctype=0x15)  # fatal unrecognized_name

    alert_info, alert_der = atq.probe_tls_server_fingerprint(
        AlertSock(), sni="probe-random.example.test", deadline=time.monotonic() + 5.0, max_bytes=65536,
    )
    assert alert_info["handshake_ok"] is False and alert_der == b""
    assert alert_info["refusal_shape"] == {
        "kind": "tls_alert", "alert_level": 2, "alert_description": 112, "alert_name": "unrecognized_name",
    }

    class RstSock:
        def settimeout(self, _t: float) -> None: ...
        def sendall(self, _d: bytes) -> None: ...
        def recv(self, _n: int) -> bytes: raise ConnectionResetError("reset")

    rst_info, _ = atq.probe_tls_server_fingerprint(
        RstSock(), sni="probe-random.example.test", deadline=time.monotonic() + 5.0, max_bytes=65536,
    )
    assert rst_info["refusal_shape"] == {"kind": "tcp_rst"}

    class EofSock:
        def settimeout(self, _t: float) -> None: ...
        def sendall(self, _d: bytes) -> None: ...
        def recv(self, _n: int) -> bytes: return b""

    eof_info, _ = atq.probe_tls_server_fingerprint(
        EofSock(), sni="probe-random.example.test", deadline=time.monotonic() + 5.0, max_bytes=65536,
    )
    assert eof_info["refusal_shape"] == {"kind": "eof"}


def test_active_quic_single_packet_initial_retry_vneg_close_and_no_crypto(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    fixed_dcid = bytes.fromhex("a1b2c3d4e5f60708")
    fixed_scid = bytes.fromhex("1020304050607080")
    sh_tp = atq._enc_varint(0x01) + atq._enc_varint(2) + atq._enc_varint(3000)
    sh = _build_sh(cipher=0x1301, exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d\x00\x02\xaa\xbb"), _ext(0x0039, sh_tp)])
    srv_initial = _build_quic_server_initial(
        fixed_dcid, b"\x02\x00\x00\x00\x00" + b"\x06" + atq._enc_varint(0) + atq._enc_varint(len(sh)) + sh,
        pkt_dcid=fixed_scid,
    )

    sent_packets: list[bytes] = []
    recv_calls: list[int] = []

    class FakeUdpSock:
        def __init__(self, response: bytes) -> None:
            self._resp = response
        def getpeername(self) -> tuple[str, int]: return ("198.51.100.40", 443)
        def settimeout(self, _t: float) -> None: ...
        def send(self, data: bytes) -> int:
            sent_packets.append(data)
            return len(data)
        def recv(self, n: int) -> bytes:
            recv_calls.append(n)
            return self._resp[:n]
        def close(self) -> None: ...

    ids = iter([fixed_dcid, fixed_scid])
    real_urandom = os.urandom
    monkeypatch.setattr(atq, "resolve_public", lambda *_a, **_k: ["198.51.100.40"])
    monkeypatch.setattr(atq, "connect_pinned_udp", lambda *_a, **_k: FakeUdpSock(srv_initial))
    monkeypatch.setattr(atq.os, "urandom", lambda n: next(ids) if n == 8 else real_urandom(n))

    res = atq.probe_quic_server_fingerprint(
        target="198.51.100.40", sni="quic.example.test", deadline=time.monotonic() + 5.0, max_bytes=8192,
    )
    assert len(sent_packets) == 1 and len(sent_packets[0]) == 1200, "Must send exactly 1 padded 1200B QUIC Initial"
    assert recv_calls == [4096], "Must perform exactly 1 bounded recv(4096) with zero retries"
    assert res["outcome"] == "quic_initial_observed"
    assert res["origin_status"] == "not_confirmed"
    assert isinstance(res["ja4s"], str) and res["ja4s"].startswith("q13")
    assert res.get("alpn") is None, "RFC 9001 sends ALPN in EncryptedExtensions, never fabricated on Server Initial"
    assert atq.parse_quic_server_response(srv_initial, orig_dcid=fixed_dcid)["alpn"] is None
    assert res["quic_transport_parameters"]["max_idle_timeout"] == 3000
    assert res["consumed_bytes"] == len(srv_initial)

    # Retry, Version Negotiation, CONNECTION_CLOSE refusal shapes
    retry_pkt = bytes([0xF0]) + b"\x00\x00\x00\x01\x04\x01\x02\x03\x04\x04\x05\x06\x07\x08" + b"\xaa" * 24
    assert atq.parse_quic_server_response(retry_pkt, orig_dcid=fixed_dcid)["outcome"] == "quic_retry"

    vneg_pkt = bytes([0x80]) + b"\x00\x00\x00\x00\x04\x01\x02\x03\x04\x04\x05\x06\x07\x08\x00\x00\x00\x01\x6b\x33\x43\xcf"
    vneg = atq.parse_quic_server_response(vneg_pkt, orig_dcid=fixed_dcid)
    assert vneg["outcome"] == "quic_version_negotiation"
    assert vneg["refusal_shape"]["supported_versions"] == ["00000001", "6b3343cf"]

    close_pkt = _build_quic_server_initial(fixed_dcid, b"\x1c" + atq._enc_varint(0x0170) + b"\x00\x00")
    closed = atq.parse_quic_server_response(close_pkt, orig_dcid=fixed_dcid)
    assert closed["outcome"] == "quic_connection_close"
    assert closed["refusal_shape"]["kind"] == "connection_close"
    assert closed["refusal_shape"]["error_code"] == 0x0170

    # Graceful cryptography_unavailable receipt without touching network
    import builtins
    real_import = builtins.__import__

    def _no_crypto(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("cryptography"):
            raise ImportError("simulated missing cryptography")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_crypto)
    unavail = atq.probe_quic_server_fingerprint(
        target="198.51.100.40", sni="quic.example.test", deadline=time.monotonic() + 5.0, max_bytes=8192,
    )
    assert unavail["outcome"] == "cryptography_unavailable"
    assert unavail["consumed_bytes"] == 0


# ---------------------------------------------------------------------------
# 6. Origin check, projection parity, CDN-edge exclusion & single-IP caps
# ---------------------------------------------------------------------------

def test_origin_check_and_projection_roundtrip_with_sni_diff_ja4s_ja4x_and_guards(tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    der, _pem, _key = _make_x509_cert_and_key("app.example.test", ["app.example.test"], org="Direct Origin Co")
    der_sha = hashlib.sha256(der).hexdigest()
    der_b64 = base64.b64encode(der).decode("ascii")
    expected_ja4x = ja4x_cert(der)
    sample_ja4s = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    sample_q_ja4s = ja4s_server(TlsServerHelloFields(
        transport="quic", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    assert sample_ja4s and sample_q_ja4s and expected_ja4x

    body_sha = hashlib.sha256(b"payload").hexdigest()
    plan = oc.build_plan(
        "https://app.example.test/asset.js",
        "https://198.51.100.55/asset.js",
        case_id="case_pr5",
        source_note="synthetic-origin",
    )

    def _obs(req: dict[str, Any], ip: str, **extra: Any) -> dict[str, Any]:
        return {
            "request": req, "status": "observed", "http_status": 200, "body_complete": True,
            "body_bytes": 7, "body_sha256": body_sha, "connected_ip": ip, "peer_ip": ip,
            "observed_at": "2026-12-15T00:00:00Z", **extra,
        }

    # A) Shared stack fingerprints ALONE (no cert/SAN/SNI-diff match) NEVER forge confirmed!
    other_der, _, _ = _make_x509_cert_and_key("unrelated.example.test", ["unrelated.example.test"], org="Unrelated Co")
    ref_stack = _obs(
        plan["reference"], "203.0.113.10",
        tls_verified=True, certificate_sha256=der_sha, certificate_der_base64=der_b64,
        ja4s=sample_ja4s, alpn="h2", quic={"ja4s": sample_q_ja4s},
    )
    cand_stack_only = _obs(
        plan["candidate"], "198.51.100.55",
        tls_verified=True,
        certificate_sha256=hashlib.sha256(other_der).hexdigest(),
        certificate_der_base64=base64.b64encode(other_der).decode("ascii"),
        ja4s=sample_ja4s, alpn="h2", quic={"ja4s": sample_q_ja4s},
    )
    stack_assess = oc.compare_resources(ref_stack, cand_stack_only)
    assert stack_assess["origin_status"] == "candidate_matched", "Shared stack fingerprints must not upgrade body_match to confirmed"
    assert "tls_ja4s_match" not in stack_assess["matched_signals"]
    assert "tls_ja4s_match" in stack_assess["tls_stack_signals"]

    # B) Verified non-shared cert + SNI differential + body match -> confirmed, roundtrips through integrate_check
    cand_sni_diff = _obs(
        plan["candidate"], "198.51.100.55",
        tls_verified=True, certificate_sha256=der_sha, certificate_der_base64=der_b64,
        ja4s=sample_ja4s, alpn="h2", tls_version="TLSv1.3",
        quic={"ja4s": sample_q_ja4s},
        tls_random_sni={
            "peer_ip": "198.51.100.55",
            "outcome": "failed",
            "refusal_shape": {"kind": "tls_alert", "alert_description": 112},
        },
    )
    assess = oc.compare_resources(ref_stack, cand_sni_diff)
    assert assess["origin_status"] == "confirmed"
    assert "tls_sni_differential_observed" in assess["matched_signals"]
    assert "tls_ja4s_match" in assess["matched_signals"]
    assert "tls_ja4x_match" in assess["matched_signals"]
    assert "tls_quic_stack_consistent" in assess["matched_signals"]

    receipt_obj = {
        **plan, "status": "executed", "origin_status": assess["origin_status"],
        "observations": {"reference": ref_stack, "candidate": cand_sni_diff}, "assessment": assess,
    }
    receipt_path = tmp_path / "origin-check.json"
    receipt_path.write_text(json.dumps(receipt_obj), encoding="utf-8")
    base_rep = {
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"case_id": "case_pr5", "sample_sha256": "a" * 64},
        "endpoints": [{"value": "app.example.test", "kind": "domain", "evidences": [], "enrichment": {}}],
        "leads": [], "findings": [],
    }
    merged = integrate_check(base_rep, receipt_obj, receipt_path)
    cand_ep = next(ep for ep in merged["endpoints"] if ep["value"] == "198.51.100.55")
    assert cand_ep["enrichment"]["tls"]["ja4s"] == sample_ja4s
    assert cand_ep["enrichment"]["tls"]["ja4x"] == expected_ja4x
    assert cand_ep["enrichment"]["tls"]["alpn"] == "h2"

    # C) CDN-edge candidate always capped at not_confirmed even with SNI differential + stack match
    cand_cdn = {**cand_sni_diff, "response_headers": [("Server", "cloudflare"), ("CF-RAY", "12345-SIN")]}
    cdn_assess = oc.compare_resources(ref_stack, cand_cdn)
    assert cdn_assess["origin_status"] == "not_confirmed"
    assert "candidate_is_cdn_edge" in cdn_assess["reasons"]


def test_probe_target_quic_and_sni_differential_respect_single_ip_and_cdn_caps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "quic" in pc.CHECKS
    base = {
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "a" * 64, "mode": "passive"},
        "endpoints": [
            {"value": "198.51.100.60", "kind": "ip", "evidences": [], "enrichment": {}},
            {"value": "api.example.test", "kind": "domain", "evidences": [], "enrichment": {}},
        ],
        "leads": [], "findings": [],
    }
    plan = pt.build_plan(
        base, target="198.51.100.60", business_host="api.example.test",
        allow=["198.51.100.60"], checks=["tls", "tls-random-sni", "quic"],
    )
    der = b"synthetic-cert-bytes"
    sha = hashlib.sha256(der).hexdigest()

    def _fake_probe_tls(p: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
        if p["tls_check"] == "tls":
            return {
                "check": "tls", "outcome": "tls_binding_observed", "origin_status": "candidate_matched",
                "peer_ip": "198.51.100.60", "sni": "api.example.test", "tls_verified": True,
                "certificate_sha256": sha, "ja4s": "t1302h2_1301_aabbccddeeff",
                "observed_at": "2026-12-15T00:00:00Z", "consumed_bytes": 120,
            }, der
        return {
            "check": "tls-random-sni", "outcome": "failed", "origin_status": "not_confirmed",
            "peer_ip": "198.51.100.60", "sni": "probe-random.example.test", "tls_verified": False,
            "refusal_shape": {"kind": "tls_alert", "alert_level": 2, "alert_description": 112, "alert_name": "unrecognized_name"},
            "observed_at": "2026-12-15T00:00:00Z", "consumed_bytes": 7,
        }, b""

    monkeypatch.setattr(pt, "probe_tls", _fake_probe_tls)
    monkeypatch.setattr(pt, "probe_quic", lambda _p: {
        "check": "quic", "outcome": "quic_initial_observed", "origin_status": "not_confirmed",
        "peer_ip": "198.51.100.60", "sni": "api.example.test", "ja4s": "q130200_1301_aabbccddeeff",
        "alpn": None, "observed_at": "2026-12-15T00:00:00Z", "consumed_bytes": 120,
    })

    receipt = pt.run_plan(plan, tmp_path, base, authorized=True)
    archived_plan = json.loads((receipt.parent / "plan.json").read_text(encoding="utf-8"))
    # Single-IP tls + tls-random-sni (SNI differential) + quic MUST cap at candidate_matched, NEVER confirmed!
    assert archived_plan["origin_status"] == "candidate_matched"
    rand_receipt = json.loads((receipt.parent / "tls-random-sni.json").read_text(encoding="utf-8"))
    assert rand_receipt["sni_differential"]["differential_observed"] is True
    assert "tls_sni_differential_observed" in rand_receipt["matched_signals"]
    quic_receipt = json.loads((receipt.parent / "quic.json").read_text(encoding="utf-8"))
    assert quic_receipt["outcome"] == "quic_initial_observed"

    # CDN-edge guard caps aggregate_origin_status to not_confirmed
    assert pt.aggregate_origin_status([
        {"check": "tls", "origin_status": "candidate_matched"},
        {"check": "tls-random-sni", "origin_status": "candidate_matched", "matched_signals": ["tls_sni_differential_observed"]},
        {"check": "quic", "origin_status": "not_confirmed"},
        {"check": "resource", "origin_status": "not_confirmed", "reasons": ["candidate_is_cdn_edge"]},
    ]) == "not_confirmed"


# ---------------------------------------------------------------------------
# 7. Red-team audit regressions (bounded TLS loop, HRR+CCS, SNI binding, JA4X fallback, TLS merge)
# ---------------------------------------------------------------------------

def test_parse_wire_server_hello_skips_tls13_hrr_and_dummy_ccs() -> None:
    hrr = _build_sh(
        cipher=0x1301,
        exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d")],
        server_random=HELLO_RETRY_REQUEST_RANDOM,
    )
    real_sh = _build_sh(
        cipher=0x1301,
        exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d\x00\x02\xaa\xbb")],
    )
    expected = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    wire = _tls_rec(hrr, 0x16) + _tls_rec(b"\x01", 0x14) + _tls_rec(real_sh, 0x16) + _tls_rec(b"\x99" * 32, 0x17)
    sh, alert = atq.parse_wire_server_hello_and_alert(wire)
    assert alert is None
    assert sh is not None and sh["ja4s"] == expected


def test_probe_tls_bounds_trickle_steps_want_write_deadline_and_hs_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    # A) 1-byte trickle server hits _MAX_TLS_HANDSHAKE_STEPS instead of looping forever
    trickle_payload = _tls_rec(b"\x02" + struct.pack("!I", 4000)[1:] + b"\x00" * 4000, 0x16)
    recv_calls = 0

    class TrickleSock:
        def __init__(self) -> None:
            self._pos = 0
        def settimeout(self, _t: float) -> None: ...
        def sendall(self, _d: bytes) -> None: ...
        def recv(self, _n: int) -> bytes:
            nonlocal recv_calls
            recv_calls += 1
            b = trickle_payload[self._pos : self._pos + 1] or b"\x00"
            self._pos += 1
            return b

    info, der = atq.probe_tls_server_fingerprint(
        TrickleSock(), sni="trickle.example.test", deadline=time.monotonic() + 5.0, max_bytes=2 * 1024 * 1024,
    )
    assert info["handshake_ok"] is False and der == b""
    assert info["error_type"] == "TimeoutError"
    assert info["refusal_shape"] == {"kind": "timeout"}
    assert recv_calls <= atq._MAX_TLS_HANDSHAKE_STEPS

    # B) SSLWantWriteError spin stops immediately when deadline expires
    class SpinSslObj:
        def __init__(self) -> None:
            self.calls = 0
        def do_handshake(self) -> None:
            self.calls += 1
            raise ssl.SSLWantWriteError("want write")

    spin_obj = SpinSslObj()

    class FakeCtx:
        minimum_version = ssl.TLSVersion.TLSv1_2
        check_hostname = True
        verify_mode = ssl.CERT_REQUIRED
        def wrap_bio(self, *_a: Any, **_k: Any) -> Any: return spin_obj

    clock = iter([0.0, 0.5, 2.0])
    monkeypatch.setattr(atq.time, "monotonic", lambda: next(clock, 2.0))
    info_w, _ = atq.probe_tls_server_fingerprint(
        TrickleSock(), sni="spin.example.test", deadline=1.0, max_bytes=65536, ssl_context=FakeCtx(),  # type: ignore[arg-type]
    )
    assert info_w["handshake_ok"] is False
    assert info_w["error_type"] == "TimeoutError"
    assert spin_obj.calls == 2

    # C) Handshake recv capped at _MAX_TLS_HANDSHAKE_BYTES even when caller max_bytes is 2 MiB
    class AlwaysReadObj:
        def do_handshake(self) -> None:
            raise ssl.SSLWantReadError("need more")

    class FloodCtx:
        minimum_version = ssl.TLSVersion.TLSv1_2
        check_hostname = True
        verify_mode = ssl.CERT_REQUIRED
        def wrap_bio(self, *_a: Any, **_k: Any) -> Any: return AlwaysReadObj()

    class FloodSock:
        def settimeout(self, _t: float) -> None: ...
        def sendall(self, _d: bytes) -> None: ...
        def recv(self, n: int) -> bytes: return b"\x16" * n

    monkeypatch.undo()
    info_b, _ = atq.probe_tls_server_fingerprint(
        FloodSock(), sni="flood.example.test", deadline=time.monotonic() + 5.0,
        max_bytes=2 * 1024 * 1024, ssl_context=FloodCtx(),  # type: ignore[arg-type]
    )
    assert info_b["handshake_ok"] is False
    assert info_b["refusal_shape"] == {"kind": "budget_exceeded"}
    assert info_b["consumed_bytes"] == 0
    assert info_b["handshake_bytes"] == atq._MAX_TLS_HANDSHAKE_BYTES


def test_sni_differential_blocks_mirror_cert_nonpeer_refusals_and_ip_mismatch() -> None:
    pytest.importorskip("cryptography")
    ref_der, _, _ = _make_x509_cert_and_key("real.example.test", ["real.example.test"], org="Real Origin Co")
    mirror_der, _, _ = _make_x509_cert_and_key("mirror.example.test", ["mirror.example.test"], org="Mirror Proxy Co")
    body_sha = hashlib.sha256(b"mirrored-body").hexdigest()
    plan = oc.build_plan(
        "https://real.example.test/app.js", "https://198.51.100.77/app.js",
        case_id="case_rt3", source_note="synthetic-origin",
    )

    def _obs(req: dict[str, Any], ip: str, der: bytes, **extra: Any) -> dict[str, Any]:
        return {
            "request": req, "status": "observed", "http_status": 200, "body_complete": True,
            "body_bytes": 13, "body_sha256": body_sha, "connected_ip": ip, "peer_ip": ip,
            "tls_verified": True, "certificate_sha256": hashlib.sha256(der).hexdigest(),
            "certificate_der_base64": base64.b64encode(der).decode("ascii"),
            "observed_at": "2026-12-15T00:00:00Z", **extra,
        }

    ref_obs = _obs(plan["reference"], "203.0.113.20", ref_der)

    # (a) Unrelated mirror cert + peer tls_alert refusal on same IP MUST NOT upgrade body_match to confirmed
    mirror_cand = _obs(
        plan["candidate"], "198.51.100.77", mirror_der,
        tls_random_sni={
            "peer_ip": "198.51.100.77", "outcome": "failed",
            "refusal_shape": {"kind": "tls_alert", "alert_description": 112},
        },
    )
    mirror_res = oc.compare_resources(ref_obs, mirror_cand)
    assert mirror_res["origin_status"] == "candidate_matched"
    assert "tls_sni_differential_observed" not in mirror_res["matched_signals"]

    # (b) Non-peer refusal kinds, bare outcome="failed", and mismatched/missing peer_ip MUST NOT trigger SNI diff
    bad_random_rows: list[dict[str, Any]] = [
        {"peer_ip": "198.51.100.77", "outcome": "failed", "refusal_shape": {"kind": "timeout"}},
        {"peer_ip": "198.51.100.77", "outcome": "failed", "refusal_shape": {"kind": "budget_exceeded"}},
        {"peer_ip": "198.51.100.77", "outcome": "failed", "refusal_shape": {"kind": "transport_error"}},
        {"peer_ip": "198.51.100.77", "outcome": "failed"},
        {"peer_ip": "198.51.100.88", "outcome": "failed", "refusal_shape": {"kind": "tls_alert", "alert_description": 112}},
        {"outcome": "failed", "refusal_shape": {"kind": "tls_alert", "alert_description": 112}},
    ]
    target_row = {
        "check": "tls", "tls_verified": True, "origin_status": "candidate_matched",
        "peer_ip": "198.51.100.77", "certificate_sha256": hashlib.sha256(ref_der).hexdigest(),
    }
    for bad_rand in bad_random_rows:
        cand_same_cert = _obs(plan["candidate"], "198.51.100.77", ref_der, tls_random_sni=bad_rand)
        res = oc.compare_resources(ref_obs, cand_same_cert)
        assert "tls_sni_differential_observed" not in res["matched_signals"], f"Rejected case leaked: {bad_rand}"
        diff = pt.evaluate_sni_differential(target_row, bad_rand)
        assert diff["differential_observed"] is False, f"probe_target leaked: {bad_rand}"


def test_verified_cert_fields_preserves_ja4x_without_subject_or_cryptography(monkeypatch: pytest.MonkeyPatch) -> None:
    # Synthetic DER with empty subject (no certificate_subject key from parse_leaf_certificate_der)
    der = _der_synthetic_x509(["550406", "550403"], [], ["551d11"])
    expected_ja4x = ja4x_cert(der)
    assert expected_ja4x is not None
    obs = {
        "tls_verified": True,
        "certificate_sha256": hashlib.sha256(der).hexdigest(),
        "certificate_der_base64": base64.b64encode(der).decode("ascii"),
        "certificate_san": ["origin.example.test"],
    }
    monkeypatch.setattr(oc, "parse_leaf_certificate_der", lambda b: {
        "certificate_sha256": hashlib.sha256(b).hexdigest(),
        "certificate_der_base64": base64.b64encode(b).decode("ascii"),
        "ja4x": ja4x_cert(b),
    })
    fields = oc._verified_cert_fields(obs)
    assert fields is not None
    assert fields.get("ja4x") == expected_ja4x
    assert fields["certificate_san"] == ["origin.example.test"]


def test_integrate_check_upgrades_passive_pcap_tls_enrichment_preserving_passive_lists(tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    der, _, _ = _make_x509_cert_and_key("app.example.test", ["app.example.test"], org="Direct Origin Co")
    der_sha = hashlib.sha256(der).hexdigest()
    der_b64 = base64.b64encode(der).decode("ascii")
    active_ja4x = ja4x_cert(der)
    active_ja4s = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    passive_ja4s = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=None,
        cipher_suite=0xC02F, extensions=(0xFF01,), complete=True,
    ))
    passive_ja4x = ja4x_cert(_der_synthetic_x509(["550403"], ["550403"], ["551d11"]))
    assert active_ja4s and passive_ja4s and active_ja4x and passive_ja4x

    body_sha = hashlib.sha256(b"payload").hexdigest()
    plan = oc.build_plan(
        "https://app.example.test/a.js", "https://198.51.100.55/a.js",
        case_id="case_rt7", source_note="synthetic-origin",
    )
    ref_obs = {
        "request": plan["reference"], "status": "observed", "http_status": 200, "body_complete": True,
        "body_bytes": 7, "body_sha256": body_sha, "connected_ip": "203.0.113.10", "peer_ip": "203.0.113.10",
        "tls_verified": True, "certificate_sha256": der_sha, "certificate_der_base64": der_b64,
        "ja4s": active_ja4s, "alpn": "h2", "tls_version": "TLSv1.3", "observed_at": "2026-12-15T00:00:00Z",
    }
    cand_obs = {
        "request": plan["candidate"], "status": "observed", "http_status": 200, "body_complete": True,
        "body_bytes": 7, "body_sha256": body_sha, "connected_ip": "198.51.100.55", "peer_ip": "198.51.100.55",
        "tls_verified": True, "certificate_sha256": der_sha, "certificate_der_base64": der_b64,
        "ja4s": active_ja4s, "alpn": "h2", "tls_version": "TLSv1.3", "observed_at": "2026-12-15T00:00:00Z",
    }
    assess = oc.compare_resources(ref_obs, cand_obs)
    receipt_obj = {
        **plan, "status": "executed", "origin_status": assess["origin_status"],
        "observations": {"reference": ref_obs, "candidate": cand_obs}, "assessment": assess,
    }
    receipt_path = tmp_path / "origin-check.json"
    receipt_path.write_text(json.dumps(receipt_obj), encoding="utf-8")

    # Pre-existing passive PCAP enrichment["tls"] (tls_verified absent) on BOTH candidate IP and ref domain
    passive_tls = {
        "ja4s": passive_ja4s, "ja4s_values": [passive_ja4s],
        "ja4x": passive_ja4x, "ja4x_values": [passive_ja4x],
    }
    base_rep = {
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"case_id": "case_rt7", "sample_sha256": "a" * 64},
        "endpoints": [
            {"value": "198.51.100.55", "kind": "ip", "evidences": [], "enrichment": {"tls": dict(passive_tls)}},
            {"value": "app.example.test", "kind": "domain", "evidences": [], "enrichment": {"tls": dict(passive_tls)}},
        ],
        "leads": [], "findings": [],
    }
    merged = integrate_check(base_rep, receipt_obj, receipt_path)
    for ep_val in ("198.51.100.55", "app.example.test"):
        tls_enr = next(ep for ep in merged["endpoints"] if ep["value"] == ep_val)["enrichment"]["tls"]
        assert tls_enr["tls_verified"] is True
        assert tls_enr["certificate_sha256"] == der_sha
        assert tls_enr["ja4s"] == active_ja4s
        assert tls_enr["ja4x"] == active_ja4x
        assert tls_enr["ja4s_values"] == sorted({passive_ja4s, active_ja4s})
        assert tls_enr["ja4x_values"] == sorted({passive_ja4x, active_ja4x})
        assert tls_enr["alpn"] == "h2"


# ---------------------------------------------------------------------------
# 8. Codex Astra 6.3 PR-5 regression tests (#1..#13)
# ---------------------------------------------------------------------------


def test_probe_target_binds_confirmed_origin_to_resource_candidate_ip_and_matching_signals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR-5 #1: confirmed origin IP comes strictly from the corroborating resource row, never an earlier failed quic/tls IP."""
    base = {
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "a" * 64, "mode": "passive"},
        "endpoints": [
            {"value": "pool.example.test", "kind": "domain", "evidences": [], "enrichment": {}},
            {"value": "api.example.test", "kind": "domain", "evidences": [], "enrichment": {}},
        ],
        "leads": [], "findings": [],
    }
    plan = pt.build_plan(
        base, target="pool.example.test", business_host="api.example.test",
        allow=["pool.example.test", "api.example.test"],
        checks=["quic", "resource", "tls"],
        resource_url="https://api.example.test/asset.js",
        max_requests=6,
    )
    assert plan["checks"][0] == "quic"

    monkeypatch.setattr(pt, "probe_quic", lambda _p: {
        "check": "quic", "outcome": "failed", "origin_status": "not_confirmed",
        "peer_ip": "198.51.100.1", "observed_at": "2026-12-15T00:00:00Z", "consumed_bytes": 0,
        "matched_signals": ["quic_stale_other_ip"],
    })
    monkeypatch.setattr(pt, "probe_tls", lambda _p: ({
        "check": "tls", "outcome": "tls_binding_observed", "origin_status": "candidate_matched",
        "peer_ip": "198.51.100.2", "observed_at": "2026-12-15T00:00:00Z", "consumed_bytes": 0,
        "matched_signals": ["tls_other_ip_signal"],
    }, b""))
    monkeypatch.setattr(pc, "run_http_check", lambda check, _plan, _budget: {
        "check": check, "outcome": "resource_match", "origin_status": "confirmed",
        "peer_ip": "198.51.100.99",
        "requests": [
            {"label": "reference", "peer_ip": "203.0.113.10"},
            {"label": "candidate", "peer_ip": "198.51.100.3"},
        ],
        "matched_signals": ["body_sha256_match", "header_etag_match"],
        "observed_at": "2026-12-15T00:00:00Z",
    })

    receipt = pt.run_plan(plan, tmp_path, base, authorized=True)
    archived = json.loads((receipt.parent / "report.json").read_text(encoding="utf-8"))
    dom_ep = next(ep for ep in archived["endpoints"] if ep["value"] == "api.example.test")
    assert dom_ep["enrichment"]["origin"]["ip"] == "198.51.100.3"
    assert dom_ep["enrichment"]["origin"]["ips"] == ["198.51.100.3"]
    assert dom_ep["enrichment"]["origin"]["matched_signals"] == ["body_sha256_match", "header_etag_match"]


def test_pcap_ingest_excludes_denied_uid_fingerprints_and_preserves_snippet_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR-5 #3 & #4: denied other_uid carrier ja4s/ja4x excluded; snippets stay stable for revoke_superseded_evidence."""
    from fxapk.core.models import revoke_superseded_evidence
    from fxapk.dynamic import capture

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    fp_s = "t1302h2_1301_aabbccddeeff"
    fp_x = "111122223333_444455556666_777788889999"
    f_target = pcap_ingest.Flow("tcp", "10.0.0.5", 50100, "198.51.100.44", 80, packets=2, bytes_=200, payload_bytes=80, first_ts=10.0, last_ts=11.0)
    f_other_in = pcap_ingest.Flow("tcp", "198.51.100.44", 443, "10.0.0.5", 50200, packets=2, bytes_=200, payload_bytes=100, first_ts=10.5, last_ts=11.5, ja4s={fp_s}, ja4x={fp_x})
    summary = pcap_ingest.PcapSummary(flows=[f_target, f_other_in], parse_status="ok")
    app_attr = {
        "tcp/198.51.100.44:80": {"is_target_app": True, "attribution": "confirmed"},
        "tcp/198.51.100.44:443": {"is_target_app": False, "attribution": "other_uid"},
    }

    rt_eps = pcap_ingest.to_runtime_endpoints(summary, app_attr=app_attr)
    assert len(rt_eps) == 1
    assert rt_eps[0].evidences[0].source == "runtime-pcap"
    assert "passive_ja4s" not in rt_eps[0].evidences[0].provenance
    assert "passive_ja4x" not in rt_eps[0].evidences[0].provenance
    assert "tls" not in rt_eps[0].enrichment

    rt_dicts = pcap_ingest._runtime_endpoint_dicts(summary, app_attr=app_attr)
    assert len(rt_dicts) == 1
    assert "tls" not in rt_dicts[0]["enrichment"]
    assert all(
        "passive_ja4s" not in (ev.get("provenance") or {}) and "passive_ja4x" not in (ev.get("provenance") or {})
        for ev in rt_dicts[0]["evidences"]
    )
    # capture._annotate_runtime_endpoints also prunes denied carrier fingerprints attached pre-attribution
    pre_attr_eps = pcap_ingest.to_runtime_endpoints(summary, app_attr=None)
    assert pre_attr_eps[0].enrichment["tls"]["ja4s"] == fp_s
    capture._annotate_runtime_endpoints(pre_attr_eps, summary, app_attr)
    assert "tls" not in pre_attr_eps[0].enrichment
    assert "passive_ja4s" not in pre_attr_eps[0].evidences[0].provenance

    # PR-5 #4: Snippet excludes JA4S/JA4X so revoke_superseded_evidence revokes prior runtime-pcap on re-import
    f_no_fp = pcap_ingest.Flow("tcp", "198.51.100.45", 443, "10.0.0.5", 50300, packets=2, bytes_=200, payload_bytes=100, first_ts=10.0, last_ts=11.0)
    f_with_fp = pcap_ingest.Flow("tcp", "198.51.100.45", 443, "10.0.0.5", 50300, packets=2, bytes_=200, payload_bytes=100, first_ts=10.0, last_ts=11.0, ja4s={fp_s}, ja4x={fp_x})
    old_lead = pcap_ingest.to_report_leads(pcap_ingest.PcapSummary(flows=[f_no_fp]))[0]
    new_lead = pcap_ingest.to_report_leads(
        pcap_ingest.PcapSummary(flows=[f_with_fp]),
        app_attr={"tcp/198.51.100.45:443": {"is_target_app": False, "attribution": "other_uid"}},
    )[0]
    assert old_lead.source_refs[0].snippet == new_lead.source_refs[0].snippet
    assert "JA4S=" not in new_lead.source_refs[0].snippet and "JA4X=" not in new_lead.source_refs[0].snippet
    unattr_with_fp = pcap_ingest.to_report_leads(pcap_ingest.PcapSummary(flows=[f_with_fp]))[0]
    assert unattr_with_fp.source_refs[0].provenance["passive_ja4s"] == [fp_s]
    assert "passive_ja4s" not in (new_lead.source_refs[0].provenance or {})
    existing_refs = [
        {"source": old_lead.source_refs[0].source, "location": "pcap", "snippet": old_lead.source_refs[0].snippet, "scope": "case_evidence"},
    ]
    incoming_refs = [
        {"source": new_lead.source_refs[0].source, "location": "pcap", "snippet": new_lead.source_refs[0].snippet, "scope": "case_evidence"},
    ]
    assert revoke_superseded_evidence(existing_refs, incoming_refs) == 1
    assert existing_refs == []

    old_ep = pcap_ingest.to_runtime_endpoints(pcap_ingest.PcapSummary(flows=[f_no_fp]))[0]
    new_ep = pcap_ingest.to_runtime_endpoints(pcap_ingest.PcapSummary(flows=[f_with_fp]))[0]
    assert old_ep.evidences[0].snippet == new_ep.evidences[0].snippet
    assert new_ep.enrichment["tls"]["ja4s"] == fp_s


def test_pcap_ingest_quic_server_reasm_isolates_dcid_and_direction_and_restamp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR-5 #5, #6, #8: QUIC server_reasm keyed by (4-tuple, dcid); outbound server HS ignored; replay backfills tls."""
    pytest.importorskip("cryptography")
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))

    # PR-5 #5: Two QUIC connections reuse exact same 4-tuple (10.0.0.5:54000 <-> 198.51.100.70:443)
    dcid1, dcid2 = bytes.fromhex("1111111111111111"), bytes.fromhex("2222222222222222")
    scid = bytes.fromhex("3333333333333333")
    c_pkt1 = atq.build_quic_v1_initial_packet(sni="q1.example.test", dcid=dcid1, scid=scid)
    sh1 = _build_sh(cipher=0x1301, exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d\x00\x02\xaa\xbb")])
    # Connection 1 sends only first 10 bytes (partial ServerHello left pending)
    s_pkt1 = _build_quic_server_initial(dcid1, b"\x06\x00" + atq._enc_varint(10) + sh1[:10], pkt_dcid=scid)

    c_pkt2 = atq.build_quic_v1_initial_packet(sni="q2.example.test", dcid=dcid2, scid=scid)
    sh2 = _build_sh(cipher=0x1302, exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d\x00\x02\xcc\xdd")])
    expected_q2 = ja4s_server(TlsServerHelloFields(
        transport="quic", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1302, extensions=(0x002B, 0x0033), complete=True,
    ))
    s_pkt2 = _build_quic_server_initial(dcid2, b"\x06\x00" + atq._enc_varint(len(sh2)) + sh2, pkt_dcid=scid)

    qsum = pcap_ingest.parse_pcap_bytes(_pcap([
        _eth(_ipv4(_udp(c_pkt1, 54000, 443), 17, "10.0.0.5", "198.51.100.70")),
        _eth(_ipv4(_udp(s_pkt1, 443, 54000), 17, "198.51.100.70", "10.0.0.5")),
        _eth(_ipv4(_udp(c_pkt2, 54000, 443), 17, "10.0.0.5", "198.51.100.70")),
        _eth(_ipv4(_udp(s_pkt2, 443, 54000), 17, "198.51.100.70", "10.0.0.5")),
    ]))
    qrem = pcap_ingest.remote_endpoints(qsum)[0]
    assert qrem.ja4s == {expected_q2}

    # PR-5 #6: Outbound local-server ServerHello + x509_hs must NOT attach to remote client IP
    leaf_der = _der_synthetic_x509(["550403"], ["550403"], [])
    sh12 = _build_sh(cipher=0xC02F, exts=[_ext(0xFF01, b"\x00")])
    x509_hs = _build_x509_hs([leaf_der])
    outbound_wire = _tls_rec(sh12) + _tls_rec(x509_hs)
    out_sum = pcap_ingest.parse_pcap_bytes(_pcap([
        _eth(_ipv4(_tcp(outbound_wire, 443, 55000, seq=500), 6, "10.0.0.5", "198.51.100.80")),
    ]))
    out_rem = pcap_ingest.remote_endpoints(out_sum)[0]
    assert out_rem.ip == "198.51.100.80"
    assert out_rem.ja4s == set() and out_rem.ja4x == set()

    # PR-5 #8: _restamp_runtime_endpoint_evidence backfills passive tls idempotently without re-adding counts
    payload = {
        "endpoints": [
            {"kind": "ip", "value": "198.51.100.81", "evidences": [], "enrichment": {"runtime": {"out_bytes": 100, "connection_count": 1}}},
            {"kind": "ip", "value": "198.51.100.82", "evidences": [], "enrichment": {"runtime": {"out_bytes": 50}, "tls": {"tls_verified": True, "ja4s": "t1302h2_1301_111111111111"}}},
        ]
    }
    fresh = [
        {"kind": "ip", "value": "198.51.100.81", "evidences": [], "enrichment": {"runtime": {"out_bytes": 100, "connection_count": 1}, "tls": {"ja4s": "t130200_1301_aaaaaaaaaaaa", "ja4s_values": ["t130200_1301_aaaaaaaaaaaa"]}}},
        {"kind": "ip", "value": "198.51.100.82", "evidences": [], "enrichment": {"runtime": {"out_bytes": 50}, "tls": {"ja4s": "t130200_1301_bbbbbbbbbbbb", "ja4s_values": ["t130200_1301_bbbbbbbbbbbb"]}}},
    ]
    assert pcap_ingest._restamp_runtime_endpoint_evidence(payload, fresh) == 1
    assert payload["endpoints"][0]["enrichment"]["tls"]["ja4s"] == "t130200_1301_aaaaaaaaaaaa"
    assert payload["endpoints"][0]["enrichment"]["runtime"]["out_bytes"] == 100
    assert payload["endpoints"][0]["enrichment"]["runtime"]["connection_count"] == 1
    assert payload["endpoints"][1]["enrichment"]["tls"] == {"tls_verified": True, "ja4s": "t1302h2_1301_111111111111"}
    assert pcap_ingest._restamp_runtime_endpoint_evidence(payload, fresh) == 0


def test_pcap_ingest_hrr_compat_ccs_and_bounded_dual_buffers() -> None:
    """PR-5 #9 & #13: skip 0x14 CCS after HRR (still stop on 0x17); combined buf+hs_buf stays <= 65536."""
    hrr = _build_sh(
        cipher=0x1301,
        exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d")],
        server_random=HELLO_RETRY_REQUEST_RANDOM,
    )
    real_sh = _build_sh(
        cipher=0x1301,
        exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d\x00\x02\xaa\xbb")],
    )
    expected = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    r_hrr, r_ccs, r_sh, r_app = _tls_rec(hrr, 0x16), _tls_rec(b"\x01", 0x14), _tls_rec(real_sh, 0x16), _tls_rec(b"\x99" * 16, 0x17)

    # Single coalesced TCP segment: HRR + CCS + real SH + 0x17
    s_one = pcap_ingest.parse_pcap_bytes(_pcap([
        _eth(_ipv4(_tcp(r_hrr + r_ccs + r_sh + r_app, 443, 56000, seq=100), 6, "198.51.100.91", "10.0.0.5")),
    ]))
    assert s_one.flows[0].ja4s == {expected} and s_one.flows[0].ja4x == set()

    # Split across 3 separate TCP segments
    seq = 200
    segs = []
    for chunk in (r_hrr, r_ccs, r_sh):
        segs.append(_eth(_ipv4(_tcp(chunk, 443, 56001, seq=seq), 6, "198.51.100.92", "10.0.0.5")))
        seq += len(chunk)
    s_split = pcap_ingest.parse_pcap_bytes(_pcap(segs))
    assert s_split.flows[0].ja4s == {expected}

    # HRR + CCS + 0x17 (no real SH) -> stops and tombstones
    sasm = pcap_ingest._ServerHandshakeReassembler()
    k_app = ("198.51.100.93", 443, "10.0.0.5", 56002)
    assert sasm.feed(k_app, 1, r_hrr + r_ccs + r_app, len(r_hrr + r_ccs + r_app)) is None
    assert k_app in sasm.done and k_app not in sasm.pending

    # PR-5 #13: Incomplete ~64 KiB handshake consumes st.buf and enforces len(buf) + len(hs_buf) <= 65536
    k_big = ("198.51.100.94", 443, "10.0.0.5", 56003)
    sh12 = _build_sh(cipher=0xC02F, exts=[_ext(0xFF01, b"\x00")])
    # Declare a 65000-byte 0x0B message (<= 65536) and stream 4 x 16000-byte TLS records (64000 bytes)
    first_body = b"\x0b" + struct.pack("!I", 65000)[1:] + b"\x00" * 15996
    stream_recs = [_tls_rec(sh12, 0x16), _tls_rec(first_body, 0x16)] + [_tls_rec(b"\x00" * 16000, 0x16) for _ in range(3)]
    seq = 1000
    total_fed = 0
    for rec in stream_recs:
        total_fed += len(rec)
        sasm.feed(k_big, seq, rec, total_fed)
        seq += len(rec)
        if k_big in sasm.pending:
            st = sasm.pending[k_big]
            assert len(st.buf) == 0
            assert len(st.buf) + len(st.hs_buf) + st.ooo_bytes <= 65536
    # One more 4000-byte chunk pushes past 65536 -> evicted cleanly
    extra = _tls_rec(b"\x00" * 4000, 0x16)
    sasm.feed(k_big, seq, extra, total_fed + len(extra))
    assert k_big not in sasm.pending and k_big in sasm.done


def test_ja4x_rejects_malformed_nested_der_and_overdeep_skipped_fields() -> None:
    """PR-5 #10: recursively reject BER indefinite length, non-shortest length, bad tags/primitives, and depth > 16."""
    def _wrap_raw_x509(
        *,
        ver_tlv: bytes | None = None,
        sig_alg_tlv: bytes | None = None,
        sig_val_tlv: bytes | None = None,
        ext_list: bytes = b"",
    ) -> bytes:
        alg = _tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + _tlv(0x05, b""))
        parts = [
            _tlv(0xA0, _tlv(0x02, b"\x02")) if ver_tlv is None else ver_tlv,
            _tlv(0x02, b"\x01"),
            alg,
            _der_name(["550403"]),
            _tlv(0x30, _tlv(0x17, b"260101000000Z") + _tlv(0x17, b"270101000000Z")),
            _der_name(["550403"]),
            _tlv(0x30, _tlv(0x30, _tlv(0x06, bytes.fromhex("2a8648ce3d0201"))) + _tlv(0x03, b"\x00\x04")),
        ]
        if ext_list:
            parts.append(_tlv(0xA3, _tlv(0x30, ext_list)))
        return _tlv(0x30, _tlv(0x30, b"".join(parts)) + (alg if sig_alg_tlv is None else sig_alg_tlv) + (_tlv(0x03, b"\x00\x01") if sig_val_tlv is None else sig_val_tlv))

    assert ja4x_cert(_wrap_raw_x509()) is not None
    # BER indefinite length inside [0] EXPLICIT version INTEGER
    assert ja4x_cert(_wrap_raw_x509(ver_tlv=_tlv(0xA0, b"\x02\x80\x02\x00\x00"))) is None
    # Non-shortest DER length inside [0] EXPLICIT version INTEGER
    assert ja4x_cert(_wrap_raw_x509(ver_tlv=_tlv(0xA0, b"\x02\x81\x01\x02"))) is None
    # Extra trailing TLV inside [0] EXPLICIT version
    assert ja4x_cert(_wrap_raw_x509(ver_tlv=_tlv(0xA0, _tlv(0x02, b"\x02") + _tlv(0x05, b"")))) is None
    # Over-deep (> 16) nested SEQUENCE inside skipped sig_alg parameters
    deep = b"\x05\x00"
    for _ in range(18):
        deep = _tlv(0x30, deep)
    assert ja4x_cert(_wrap_raw_x509(sig_alg_tlv=_tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + deep))) is None
    # Non-canonical high-tag-number (tag_num < 31 encoded in multi-byte form, and leading 0x80)
    assert ja4x_cert(_wrap_raw_x509(sig_alg_tlv=_tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + b"\x9f\x1e\x00"))) is None
    assert ja4x_cert(_wrap_raw_x509(sig_alg_tlv=_tlv(0x30, _tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + b"\x9f\x80\x20\x00"))) is None
    # Invalid BIT STRING unused bits (8 > 7)
    assert ja4x_cert(_wrap_raw_x509(sig_val_tlv=_tlv(0x03, b"\x08\x00"))) is None
    # Non-canonical DER BOOLEAN (0x01 instead of 0xFF) in extension critical flag
    bad_ext = _tlv(0x30, _tlv(0x06, bytes.fromhex("551d13")) + _tlv(0x01, b"\x01") + _tlv(0x04, b"\x30\x00"))
    assert ja4x_cert(_wrap_raw_x509(ext_list=bad_ext)) is None


def test_origin_check_never_falls_back_to_unverified_reference_ja4x() -> None:
    """PR-5 #11: rejected reference DER/hash mismatch must not fall back to self-reported reference['ja4x']."""
    pytest.importorskip("cryptography")
    der, _, _ = _make_x509_cert_and_key("app.example.test", ["app.example.test"], org="Direct Origin Co")
    der_sha = hashlib.sha256(der).hexdigest()
    der_b64 = base64.b64encode(der).decode("ascii")
    fp_x = ja4x_cert(der)
    assert fp_x is not None
    body_sha = hashlib.sha256(b"payload").hexdigest()
    plan = oc.build_plan(
        "https://app.example.test/x.js", "https://198.51.100.56/x.js",
        case_id="case_pr5_11", source_note="synthetic",
    )
    ref_bad = {
        "request": plan["reference"], "status": "observed", "http_status": 200, "body_complete": True,
        "body_bytes": 7, "body_sha256": body_sha, "connected_ip": "203.0.113.10", "peer_ip": "203.0.113.10",
        "tls_verified": True, "certificate_sha256": "0" * 64, "certificate_der_base64": der_b64,
        "ja4x": fp_x,
    }
    cand_ok = {
        "request": plan["candidate"], "status": "observed", "http_status": 200, "body_complete": True,
        "body_bytes": 7, "body_sha256": body_sha, "connected_ip": "198.51.100.56", "peer_ip": "198.51.100.56",
        "tls_verified": True, "certificate_sha256": der_sha, "certificate_der_base64": der_b64,
        "ja4x": fp_x,
    }
    res = oc.compare_resources(ref_bad, cand_ok)
    assert "tls_ja4x_match" not in res.get("matched_signals", [])
    assert "tls_ja4x_match" not in res.get("tls_stack_signals", [])


@pytest.mark.parametrize("pkt", [
    bytes([0x80]) + b"\x00\x00\x00\x00\x00\x00",  # 7-byte VN with zero versions
    bytes([0x80]) + b"\x00\x00\x00\x00\x04\x01\x02",  # VN truncated DCID
    bytes([0x80]) + b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\xaa\xbb",  # VN rem % 4 != 0
    bytes([0xF0]) + b"\x00\x00\x00\x01\x00\x00",  # 7-byte Retry without token/tag
    bytes([0xF0]) + b"\x00\x00\x00\x01\x00\x00" + b"\xaa" * 16,  # Retry with empty token (only 16B tag)
    bytes([0xF0]) + b"\x00\x00\x00\x01\x15" + b"\x01" * 21 + b"\x00" + b"\xaa" * 20,  # Retry dl=21 > 20
    bytes([0xF0]) + b"\x00\x00\x00\x01\x00\x15" + b"\x01" * 21 + b"\xaa" * 20,  # Retry sl=21 > 20
])
def test_parse_quic_server_response_rejects_malformed_vneg_and_retry(pkt: bytes) -> None:
    """PR-5 #12: truncated or structurally invalid Version Negotiation / Retry must stay inconclusive."""
    parsed = atq.parse_quic_server_response(pkt, orig_dcid=b"\x01" * 8)
    assert parsed["outcome"] == "inconclusive"


def test_parse_quic_server_response_accepts_minimal_valid_retry() -> None:
    """PR-5 #12 boundary: 1-byte token + 16-byte integrity tag (17 bytes after SCID) is accepted."""
    min_retry = bytes([0xF0]) + b"\x00\x00\x00\x01\x00\x00" + b"\x01" + b"\xaa" * 16
    assert atq.parse_quic_server_response(min_retry, orig_dcid=b"\x01" * 8)["outcome"] == "quic_retry"


# ---------------------------------------------------------------------------
# 9. Codex Astra 6.3 Slice C re-review regressions (Items 2, 6, 7)
# ---------------------------------------------------------------------------


def test_probe_target_requires_same_peer_corroboration_before_confirming(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Re-review #2: TLS match on IP A + body-only resource match on IP B must stay candidate_matched."""
    cross_peer_rows = [
        {"check": "tls", "origin_status": "candidate_matched", "peer_ip": "198.51.100.1", "matched_signals": ["tls_match"]},
        {
            "check": "resource", "origin_status": "candidate_matched", "outcome": "resource_bytes_match",
            "requests": [
                {"label": "reference", "peer_ip": "203.0.113.10"},
                {"label": "candidate", "peer_ip": "198.51.100.2"},
            ],
            "matched_signals": ["body_sha256_match"],
        },
    ]
    assert pt.aggregate_origin_status(cross_peer_rows) == "candidate_matched"

    # Peer-less TLS cannot corroborate a pinned resource peer either
    unpinned_tls = [
        {"check": "tls", "origin_status": "candidate_matched", "matched_signals": ["tls_match"]},
        cross_peer_rows[1],
    ]
    assert pt.aggregate_origin_status(unpinned_tls) == "candidate_matched"

    # Same-peer TLS + body-only resource on IP B confirms
    same_peer_rows = [{**cross_peer_rows[0], "peer_ip": "198.51.100.2"}, cross_peer_rows[1]]
    assert pt.aggregate_origin_status(same_peer_rows) == "confirmed"

    # Two distinct directly confirmed resource peers stay candidate_matched (ambiguous)
    two_confirmed = [
        {"check": "resource", "origin_status": "confirmed", "peer_ip": "198.51.100.1"},
        {"check": "resource", "origin_status": "confirmed", "peer_ip": "198.51.100.2"},
    ]
    assert pt.aggregate_origin_status(two_confirmed) == "candidate_matched"

    # End-to-end run_plan must NOT write enrichment.origin when TLS is on IP A and resource is on IP B
    base = {
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "a" * 64, "mode": "passive"},
        "endpoints": [
            {"value": "pool.example.test", "kind": "domain", "evidences": [], "enrichment": {}},
            {"value": "api.example.test", "kind": "domain", "evidences": [], "enrichment": {}},
        ],
        "leads": [], "findings": [],
    }
    plan = pt.build_plan(
        base, target="pool.example.test", business_host="api.example.test",
        allow=["pool.example.test", "api.example.test"],
        checks=["tls", "resource"],
        resource_url="https://api.example.test/asset.js",
        max_requests=4,
    )
    monkeypatch.setattr(pt, "probe_tls", lambda _p: ({
        "check": "tls", "outcome": "tls_binding_observed", "origin_status": "candidate_matched",
        "peer_ip": "198.51.100.1", "observed_at": "2026-12-15T00:00:00Z", "consumed_bytes": 0,
        "matched_signals": ["tls_match"],
    }, b""))
    monkeypatch.setattr(pc, "run_http_check", lambda check, _plan, _budget: {
        "check": check, "outcome": "resource_bytes_match", "origin_status": "candidate_matched",
        "peer_ip": "198.51.100.2",
        "requests": [
            {"label": "reference", "peer_ip": "203.0.113.10"},
            {"label": "candidate", "peer_ip": "198.51.100.2"},
        ],
        "matched_signals": ["body_sha256_match"],
        "observed_at": "2026-12-15T00:00:00Z",
    })
    receipt = pt.run_plan(plan, tmp_path, base, authorized=True)
    archived_plan = json.loads((receipt.parent / "plan.json").read_text(encoding="utf-8"))
    archived_rep = json.loads((receipt.parent / "report.json").read_text(encoding="utf-8"))
    assert archived_plan["origin_status"] == "candidate_matched"
    dom_ep = next(ep for ep in archived_rep["endpoints"] if ep["value"] == "api.example.test")
    assert "origin" not in dom_ep.get("enrichment", {})


def test_pcap_ingest_revokes_legacy_fp_snippets_and_reconciles_denied_tls_on_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Re-review #6 & #7: legacy JA4S/JA4X snippets revoke on denial; replay clears stale passive enrichment.tls."""
    from fxapk.core.models import OBSERVED_CONTACT_SOURCES

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    fp_s = "t1302h2_1301_aabbccddeeff"
    fp_s_keep = "t1302h2_1302_112233445566"
    fp_x = "111122223333_444455556666_777788889999"
    flow_in = pcap_ingest.Flow(
        "tcp", "198.51.100.46", 443, "10.0.0.5", 50400,
        packets=2, bytes_=200, payload_bytes=100, first_ts=10.0, last_ts=11.0,
        ja4s={fp_s}, ja4x={fp_x}, sni={"legacy.example.test"}, quic_versions=set(),
    )
    summary = pcap_ingest.PcapSummary(flows=[flow_in], parse_status="ok")

    # Build a pre-fix report whose IP lead & runtime endpoint contain legacy inline ，JA4S=...，JA4X=... snippets
    new_lead = pcap_ingest.to_report_leads(summary)[0]
    new_snip = new_lead.source_refs[0].snippet
    legacy_snip = f"{new_snip}，JA4S={fp_s}，JA4X={fp_x}"
    assert legacy_snip != new_snip and "JA4S=" in legacy_snip

    # Also test 200-char truncated legacy snippet containing ，JA4S= before ，QUIC=
    long_new = (
        "->198.51.100.46:443/udp state=established out=100B in=200B conns=1 pkts=4"
        "，SNI=" + "a" * 80 + ".example.test，QUIC=v1，ALPN=h3"
    )[:200]
    cut_at = long_new.index("，QUIC=")
    long_legacy = (long_new[:cut_at] + f"，JA4S={fp_s}，JA4X={fp_x}" + long_new[cut_at:])[:200]
    assert len(long_legacy) == 200
    assert pcap_ingest._matches_legacy_pcap_snippet(long_legacy, long_new) is True

    report_path = tmp_path / "report.json"
    base_report = {
        "schema_version": "1.3",
        "package_name": "app.example.test",
        "meta": {"case_id": "case_rr6", "sample_sha256": "b" * 64},
        "endpoints": [],
        "leads": [
            {
                "category": new_lead.category.value,
                "value": "198.51.100.46:443/tcp",
                "source_refs": [
                    {
                        "source": "runtime-pcap",
                        "location": "pcap",
                        "snippet": legacy_snip,
                        "scope": "case_evidence",
                    }
                ],
                "confidence": "high",
                "advice": "建议调证",
            }
        ],
        "findings": [],
    }
    report_path.write_text(json.dumps(base_report, ensure_ascii=False), encoding="utf-8")

    # 1) First import without UID -> stores endpoint passive enrichment["tls"]
    pcap_ingest.merge_into_report_json(str(report_path), summary, app_attr=None)
    mid = json.loads(report_path.read_text(encoding="utf-8"))
    ep_mid = next(ep for ep in mid["endpoints"] if ep["value"] == "198.51.100.46")
    assert ep_mid["enrichment"]["tls"]["ja4s"] == fp_s

    # 2) Replay same capture with negative other_uid verdict -> legacy lead ref revoked & passive tls cleared
    deny_attr = {"tcp/198.51.100.46:443": {"is_target_app": False, "attribution": "other_uid"}}
    pcap_ingest.merge_into_report_json(str(report_path), summary, app_attr=deny_attr)
    after = json.loads(report_path.read_text(encoding="utf-8"))
    ip_leads_after = [ld for ld in after["leads"] if ld["value"] == "198.51.100.46:443/tcp"]
    assert len(ip_leads_after) == 1
    lead_after = ip_leads_after[0]
    sources = [r["source"] for r in lead_after["source_refs"]]
    assert "runtime-pcap" not in sources
    assert "runtime-derived" in sources
    assert not any(src in OBSERVED_CONTACT_SOURCES for src in sources)

    ep_after = next(ep for ep in after["endpoints"] if ep["value"] == "198.51.100.46")
    assert "tls" not in ep_after["enrichment"]
    assert all(ev["source"] != "runtime-pcap" for ev in ep_after["evidences"])

    # 2b) Direct import straight to deny_attr (no prior non-attributed import) also revokes legacy snippet
    direct_path = tmp_path / "report_direct.json"
    direct_path.write_text(json.dumps(base_report, ensure_ascii=False), encoding="utf-8")
    pcap_ingest.merge_into_report_json(str(direct_path), summary, app_attr=deny_attr)
    direct_after = json.loads(direct_path.read_text(encoding="utf-8"))
    direct_lead = next(ld for ld in direct_after["leads"] if ld["value"] == "198.51.100.46:443/tcp")
    direct_sources = [r["source"] for r in direct_lead["source_refs"]]
    assert "runtime-pcap" not in direct_sources and "runtime-derived" in direct_sources

    # 3) _restamp_runtime_endpoint_evidence preserves tls_verified=True and surviving non-denied capture fps
    payload = {
        "endpoints": [
            {
                "kind": "ip", "value": "198.51.100.47",
                "evidences": [
                    {"source": "runtime-pcap", "location": "pcap", "snippet": "->198.51.100.47:443/tcp state=unknown out=0B in=50B conns=1", "scope": "case_evidence", "provenance": {"passive_ja4s": [fp_s]}},
                ],
                "enrichment": {"runtime": {}, "tls": {"tls_verified": True, "ja4s": fp_s_keep}},
            },
            {
                "kind": "ip", "value": "198.51.100.48",
                "evidences": [
                    {"source": "runtime-pcap", "location": "pcap", "snippet": "->198.51.100.48:443/tcp state=unknown out=0B in=50B conns=1", "scope": "case_evidence", "provenance": {"passive_ja4s": [fp_s]}},
                    {"source": "runtime-pcap", "location": "pcap", "snippet": "->198.51.100.48:8443/tcp state=unknown out=0B in=60B conns=1", "scope": "case_evidence", "provenance": {"passive_ja4s": [fp_s_keep]}},
                ],
                "enrichment": {"runtime": {}, "tls": {"ja4s": fp_s, "ja4s_values": sorted([fp_s, fp_s_keep])}},
            },
        ],
    }
    fresh_deny = [
        {
            "kind": "ip", "value": "198.51.100.47",
            "evidences": [{"source": "runtime-derived", "location": "pcap", "snippet": "->198.51.100.47:443/tcp state=unknown out=0B in=50B conns=1", "scope": "case_evidence"}],
            "enrichment": {"runtime": {"target_attributed": False}},
        },
        {
            "kind": "ip", "value": "198.51.100.48",
            "evidences": [{"source": "runtime-derived", "location": "pcap", "snippet": "->198.51.100.48:443/tcp state=unknown out=0B in=50B conns=1", "scope": "case_evidence"}],
            "enrichment": {"runtime": {"target_attributed": False}},
        },
    ]
    assert pcap_ingest._restamp_runtime_endpoint_evidence(payload, fresh_deny) == 2
    assert payload["endpoints"][0]["enrichment"]["tls"] == {"tls_verified": True, "ja4s": fp_s_keep}
    assert payload["endpoints"][1]["enrichment"]["tls"] == {"ja4s": fp_s_keep, "ja4s_values": [fp_s_keep]}


# ---------------------------------------------------------------------------
# 10. Codex Astra 6.3 Slice C R3 regressions (Items 5, 6, 7, 8)
# ---------------------------------------------------------------------------


def test_r3_pcap_replay_preserves_timestamps_truncation_dedup_and_inherited_denials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3 #5-#8: distinct observed_at preserved; all 200-char tail prefixes matched; unattributed legacy deduped; inherited denials exclude tls."""
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    fp_a = "t1302h2_1301_aaaaaaaaaaaa"
    fp_b = "t1302h2_1302_bbbbbbbbbbbb"
    fp_x = "111122223333_444455556666_777788889999"

    # #5: Two target-attributed captures with identical counters/SNI at t=10 and t=130 keep BOTH lead refs
    def _cap(ts: float, fp: str) -> pcap_ingest.PcapSummary:
        return pcap_ingest.PcapSummary(flows=[
            pcap_ingest.Flow(
                "tcp", "198.51.100.61", 443, "10.0.0.5", 51000,
                packets=2, bytes_=200, payload_bytes=100, first_ts=ts, last_ts=ts + 1.0,
                ja4s={fp}, sni={"repeat.example.test"},
            ),
        ])

    r_ts = tmp_path / "r_ts.json"
    r_ts.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "c" * 64}, "endpoints": [], "leads": [], "findings": [],
    }), encoding="utf-8")
    target_attr = {"tcp/198.51.100.61:443": {"is_target_app": True, "attribution": "confirmed"}}
    pcap_ingest.merge_into_report_json(str(r_ts), _cap(10.0, fp_a), app_attr=target_attr)
    pcap_ingest.merge_into_report_json(str(r_ts), _cap(130.0, fp_b), app_attr=target_attr)
    rep_ts = json.loads(r_ts.read_text(encoding="utf-8"))
    lead_ts = next(ld for ld in rep_ts["leads"] if ld["value"] == "198.51.100.61:443/tcp")
    assert sorted(r["observed_at"] for r in lead_ts["source_refs"]) == [10.0, 130.0]

    # #6: Every 200-char truncation boundary of ，JA4S= / ，JA4X= matches (with and without trailing ，QUIC=v1)
    for tail in ("，", "，J", "，JA", "，JA4", "，JA4S", "，JA4X", "，JA4S="):
        prefix_hdr = "->198.51.100.62:443/tcp state=unknown out=0B in=50B conns=1 pkts=2，SNI="
        pad_len = 200 - len(prefix_hdr) - len(".example.test") - len(tail)
        stem = prefix_hdr + ("x" * pad_len) + ".example.test"
        old_200 = stem + tail
        assert len(old_200) == 200
        assert pcap_ingest._matches_legacy_pcap_snippet(old_200, stem) is True, f"failed no-quic for {tail!r}"
        assert pcap_ingest._matches_legacy_pcap_snippet(old_200, (stem + "，QUIC=v1")[:200]) is (old_200 != (stem + "，QUIC=v1")[:200])
        # Unrelated field continuation (e.g. ，JA3= / ，JA4=) must NOT false-match truncated tail
        if len(tail) < 6:
            assert pcap_ingest._matches_legacy_pcap_snippet(old_200, stem + "，JA3=deadbeef") is False

    # Denied replay at t=130 does NOT revoke legacy ref at t=10 (timestamp mismatch)
    lead_10 = pcap_ingest.to_report_leads(_cap(10.0, fp_a))[0]
    leg_10 = f"{lead_10.source_refs[0].snippet}，JA4S={fp_a}"
    existing_10 = [{"source": "runtime-pcap", "location": "pcap", "snippet": leg_10, "scope": "case_evidence", "observed_at": 10.0}]
    incoming_130 = [{"source": "runtime-derived", "location": "pcap", "snippet": lead_10.source_refs[0].snippet, "scope": "case_evidence", "observed_at": 130.0}]
    assert pcap_ingest._revoke_superseded_pcap_evidence(existing_10, incoming_130) == 0
    assert len(existing_10) == 1

    # #7: Unattributed replay of legacy inline-fingerprint lead deduplicates to 1 normalized ref
    s_leg = _cap(10.0, fp_a)
    s_leg.flows[0].ja4x.add(fp_x)
    new_ld = pcap_ingest.to_report_leads(s_leg)[0]
    legacy_snip = f"{new_ld.source_refs[0].snippet}，JA4S={fp_a}，JA4X={fp_x}"
    r_leg = tmp_path / "r_leg.json"
    r_leg.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "d" * 64}, "endpoints": [],
        "leads": [{
            "category": new_ld.category.value,
            "value": "198.51.100.61:443/tcp",
            "source_refs": [{
                "source": "runtime-pcap", "location": "pcap", "snippet": legacy_snip,
                "scope": "case_evidence", "observed_at": 10.0,
            }],
            "confidence": "high", "advice": "建议调证",
        }],
        "findings": [],
    }, ensure_ascii=False), encoding="utf-8")
    pcap_ingest.merge_into_report_json(str(r_leg), s_leg, app_attr=None)
    rep_leg = json.loads(r_leg.read_text(encoding="utf-8"))
    ld_leg = next(ld for ld in rep_leg["leads"] if ld["value"] == "198.51.100.61:443/tcp")
    assert len(ld_leg["source_refs"]) == 1
    assert "JA4S=" not in ld_leg["source_refs"][0]["snippet"]
    assert ld_leg["source_refs"][0]["source"] == "runtime-pcap"

    # #8: Older report with recorded runtime-derived downgrade (NO ledger) replayed unattributed does NOT restore tls
    fp_merge = pcap_ingest.summary_merge_fingerprint(s_leg)
    ep_snip = pcap_ingest._runtime_endpoint_dicts(s_leg)[0]["evidences"][0]["snippet"]
    for idx, merges in enumerate(([fp_merge], [])):
        r_inh = tmp_path / f"r_inh_{idx}.json"
        r_inh.write_text(json.dumps({
            "schema_version": "1.3", "package_name": "app.example.test",
            "meta": {"sample_sha256": "e" * 64, "runtime_pcap_merges": merges},
            "endpoints": [{
                "kind": "ip", "value": "198.51.100.61",
                "evidences": [{
                    "source": "runtime-derived", "location": "pcap", "snippet": ep_snip,
                    "scope": "case_evidence", "observed_at": 10.0,
                }],
                "enrichment": {"runtime": {"out_bytes": 0, "in_bytes": 100}},
            }],
            "leads": [], "findings": [],
        }, ensure_ascii=False), encoding="utf-8")
        pcap_ingest.merge_into_report_json(str(r_inh), s_leg, app_attr=None)
        rep_inh = json.loads(r_inh.read_text(encoding="utf-8"))
        ep_inh = next(ep for ep in rep_inh["endpoints"] if ep["value"] == "198.51.100.61")
        assert "tls" not in ep_inh["enrichment"], f"inherited denial leaked tls (already={bool(merges)})"
        assert all(ev["source"] == "runtime-derived" for ev in ep_inh["evidences"])
        assert all("passive_ja4s" not in (ev.get("provenance") or {}) for ev in ep_inh["evidences"])

    # Direct _reconcile_passive_tls_enrichment with stale pre-downgrade new_tls ignores new_tls on denial
    hit_direct = {
        "kind": "ip", "value": "198.51.100.61",
        "evidences": [{"source": "runtime-derived", "location": "pcap", "snippet": ep_snip, "scope": "case_evidence"}],
        "enrichment": {"runtime": {}},
    }
    fresh_stale_tls = [{
        "kind": "ip", "value": "198.51.100.61",
        "evidences": [{"source": "runtime-derived", "location": "pcap", "snippet": ep_snip, "scope": "case_evidence"}],
        "enrichment": {"runtime": {}, "tls": {"ja4s": fp_a, "ja4s_values": [fp_a]}},
    }]
    pcap_ingest._restamp_runtime_endpoint_evidence({"endpoints": [hit_direct]}, fresh_stale_tls)
    assert "tls" not in hit_direct["enrichment"]


# ---------------------------------------------------------------------------
# 11. Codex Astra 6.3 Slice C R4 regressions (Items 2 & 3)
# ---------------------------------------------------------------------------


def test_r4_exact_pcap_revocation_preserves_distinct_timestamps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4 #2: exact-snippet denial at t=130 preserves t=10 runtime-pcap (leads & endpoints); same-ts revokes."""
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    snip = "->198.51.100.71:443/tcp state=established out=100B in=200B conns=1 pkts=4"

    # Unit check: multiple incoming denials with identical snippet at different timestamps
    evs = [
        {"source": "runtime-pcap", "location": "pcap", "snippet": snip, "scope": "case_evidence", "observed_at": 10.0},
        {"source": "runtime-pcap", "location": "pcap", "snippet": snip, "scope": "case_evidence", "observed_at": 130.0},
        {"source": "runtime-pcap", "location": "pcap", "snippet": snip, "scope": "case_evidence", "observed_at": 260.0},
    ]
    incoming = [
        {"source": "runtime-derived", "location": "pcap", "snippet": snip, "scope": "case_evidence", "observed_at": 130.0},
        {"source": "runtime-derived", "location": "pcap", "snippet": snip, "scope": "case_evidence", "observed_at": 260.0},
    ]
    dropped = pcap_ingest._revoke_superseded_pcap_evidence(evs, incoming)
    assert dropped == 2
    assert [e["observed_at"] for e in evs] == [10.0]

    # End-to-end merge_into_report_json: unattributed t=10 preserved when denied t=130 shares identical counters & SNI
    def _summary(ts: float, fp_val: str) -> pcap_ingest.PcapSummary:
        return pcap_ingest.PcapSummary(flows=[
            pcap_ingest.Flow(
                "tcp", "10.0.0.5", 50700, "198.51.100.71", 443,
                packets=2, bytes_=150, payload_bytes=100, first_ts=ts, last_ts=ts + 1.0,
                sni={"same.example.test"}, quic_versions=set(),
            ),
            pcap_ingest.Flow(
                "tcp", "198.51.100.71", 443, "10.0.0.5", 50700,
                packets=2, bytes_=250, payload_bytes=200, first_ts=ts + 0.1, last_ts=ts + 1.1,
                ja4s={fp_val}, quic_versions=set(),
            ),
        ], parse_status="ok")

    rep_path = tmp_path / "r4_ts.json"
    rep_path.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "1" * 64}, "endpoints": [], "leads": [], "findings": [],
    }), encoding="utf-8")
    denied_attr = {"tcp/198.51.100.71:443": {"is_target_app": False, "attribution": "confirmed", "uid": 10200}}
    pcap_ingest.merge_into_report_json(str(rep_path), _summary(10.0, "t1302h2_1301_000000000001"), app_attr=None)
    pcap_ingest.merge_into_report_json(str(rep_path), _summary(130.0, "t1302h2_1301_000000000002"), app_attr=denied_attr)
    rep = json.loads(rep_path.read_text(encoding="utf-8"))
    lead = next(ld for ld in rep["leads"] if ld["value"] == "198.51.100.71:443/tcp")
    by_ts_lead = {(r["observed_at"], r["source"]) for r in lead["source_refs"]}
    assert (10.0, "runtime-pcap") in by_ts_lead
    assert (130.0, "runtime-derived") in by_ts_lead
    assert lead["is_runtime_contact"] is True and lead["is_runtime_seen"] is True
    ep = next(e for e in rep["endpoints"] if e["value"] == "198.51.100.71")
    by_ts_ep = {(r["observed_at"], r["source"]) for r in ep["evidences"]}
    assert (10.0, "runtime-pcap") in by_ts_ep and (130.0, "runtime-derived") in by_ts_ep

    # Same-timestamp denial on t=10 DOES revoke t=10 and clears is_runtime_contact
    pcap_ingest.merge_into_report_json(str(rep_path), _summary(10.0, "t1302h2_1301_000000000001"), app_attr=denied_attr)
    rep2 = json.loads(rep_path.read_text(encoding="utf-8"))
    lead2 = next(ld for ld in rep2["leads"] if ld["value"] == "198.51.100.71:443/tcp")
    assert all(r["source"] == "runtime-derived" for r in lead2["source_refs"])
    assert lead2["is_runtime_contact"] is False


def test_r4_passive_tls_uses_capture_local_ledger_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R4 #3: capture 1 TARGET + capture 2 DENIED on same carrier keeps contact TARGET but excludes capture 2 fp."""
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    carrier = "tcp/198.51.100.72:443"
    fp_one = "t1302h2_1301_111111111111"
    fp_two = "t1302h2_1301_222222222222"
    target_attr = {carrier: {"is_target_app": True, "attribution": "confirmed", "uid": 10100}}
    denied_attr = {carrier: {"is_target_app": False, "attribution": "confirmed", "uid": 10200}}

    cap1 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.72", 443, "10.0.0.5", 50801, packets=2, payload_bytes=100, first_ts=10.0, last_ts=11.0, ja4s={fp_one}),
    ], parse_status="ok")
    cap2 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.72", 443, "10.0.0.5", 50802, packets=3, payload_bytes=180, first_ts=50.0, last_ts=51.0, ja4s={fp_two}),
    ], parse_status="ok")

    def _init(name: str) -> Path:
        p = tmp_path / name
        p.write_text(json.dumps({
            "schema_version": "1.3", "package_name": "app.example.test",
            "meta": {"sample_sha256": "2" * 64}, "endpoints": [], "leads": [], "findings": [],
        }), encoding="utf-8")
        return p

    # A) cap1 TARGET then cap2 DENIED -> contact stays TARGET, only fp_one admitted; replaying cap2 never restores fp_two
    p_a = _init("r4_local_a.json")
    pcap_ingest.merge_into_report_json(str(p_a), cap1, app_attr=target_attr)
    pcap_ingest.merge_into_report_json(str(p_a), cap2, app_attr=denied_attr)
    for replay_attr in (None, denied_attr):
        pcap_ingest.merge_into_report_json(str(p_a), cap2, app_attr=replay_attr)
        rep = json.loads(p_a.read_text(encoding="utf-8"))
        ep = next(e for e in rep["endpoints"] if e["value"] == "198.51.100.72")
        assert ep["enrichment"]["runtime"]["target_attributed"] is True
        assert ep["enrichment"]["tls"]["ja4s_values"] == [fp_one]
        assert all(fp_two not in (ev.get("provenance") or {}).get("passive_ja4s", []) for ev in ep["evidences"])
        lead = next(ld for ld in rep["leads"] if ld["value"] == "198.51.100.72:443/tcp")
        assert lead["is_runtime_contact"] is True
        assert all(fp_two not in (r.get("provenance") or {}).get("passive_ja4s", []) for r in lead["source_refs"])

    # B) cap1 TARGET, cap2 first unattributed (stores fp_two), then cap2 replayed DENIED -> fp_two stripped, fp_one kept
    p_b = _init("r4_local_b.json")
    pcap_ingest.merge_into_report_json(str(p_b), cap1, app_attr=target_attr)
    pcap_ingest.merge_into_report_json(str(p_b), cap2, app_attr=None)
    rep_mid = json.loads(p_b.read_text(encoding="utf-8"))
    ep_mid = next(e for e in rep_mid["endpoints"] if e["value"] == "198.51.100.72")
    assert set(ep_mid["enrichment"]["tls"]["ja4s_values"]) == {fp_one, fp_two}
    pcap_ingest.merge_into_report_json(str(p_b), cap2, app_attr=denied_attr)
    rep_fin = json.loads(p_b.read_text(encoding="utf-8"))
    ep_fin = next(e for e in rep_fin["endpoints"] if e["value"] == "198.51.100.72")
    assert ep_fin["enrichment"]["runtime"]["target_attributed"] is True
    assert ep_fin["enrichment"]["tls"]["ja4s_values"] == [fp_one]
    assert all(fp_two not in (ev.get("provenance") or {}).get("passive_ja4s", []) for ev in ep_fin["evidences"])


# ---------------------------------------------------------------------------
# 12. Codex Astra 6.3 Slice C R5 regressions (Items 3, 6, 7)
# ---------------------------------------------------------------------------


def test_r5_derived_lead_ref_does_not_leak_and_scrubs_on_local_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R5 #3: runtime-derived lead refs never receive passive fps and legacy/existing ones scrub cleanly on denial."""
    from fxapk.core import corpus

    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    carrier = "tcp/198.51.100.91:443"
    fp_one = "t1302h2_1301_a11111111111"
    fp_two = "t1302h2_1301_b22222222222"
    denied_attr = {carrier: {"is_target_app": False, "attribution": "confirmed", "uid": 10200}}
    cap1 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.91", 443, "10.0.0.5", 54001, packets=2, payload_bytes=100, first_ts=10.0, last_ts=11.0, ja4s={fp_one}),
    ], parse_status="ok")
    cap2 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.91", 443, "10.0.0.5", 54002, packets=3, payload_bytes=160, first_ts=50.0, last_ts=51.0, ja4s={fp_two}),
    ], parse_status="ok")

    rep_path = tmp_path / "r5_derived.json"
    rep_path.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "3" * 64}, "endpoints": [], "leads": [], "findings": [],
    }), encoding="utf-8")
    pcap_ingest.merge_into_report_json(str(rep_path), cap1, app_attr=denied_attr)
    pcap_ingest.merge_into_report_json(str(rep_path), cap2, app_attr=None)
    rep_mid = json.loads(rep_path.read_text(encoding="utf-8"))
    assert corpus._passive_ja4s_fingerprints(rep_mid) == []

    # Simulate a pre-fix report whose existing runtime-derived lead ref for cap2 still carries fp_two
    cap2_fp = pcap_ingest.summary_merge_fingerprint(cap2)
    for drop_tag in (False, True):
        data = json.loads(rep_path.read_text(encoding="utf-8"))
        lead = next(ld for ld in data["leads"] if ld["value"] == "198.51.100.91:443/tcp")
        ref2 = next(r for r in lead["source_refs"] if r.get("observed_at") == 50.0)
        ref2["source"] = "runtime-derived"
        ref2["provenance"] = {"passive_ja4s": [fp_two]} if drop_tag else {"passive_ja4s": [fp_two], "capture_fingerprint": cap2_fp}
        p_case = tmp_path / f"r5_scrub_{drop_tag}.json"
        p_case.write_text(json.dumps(data), encoding="utf-8")
        assert corpus._passive_ja4s_fingerprints(data) == [fp_two]
        pcap_ingest.merge_into_report_json(str(p_case), cap2, app_attr=denied_attr)
        after = json.loads(p_case.read_text(encoding="utf-8"))
        lead_after = next(ld for ld in after["leads"] if ld["value"] == "198.51.100.91:443/tcp")
        refs_50 = [r for r in lead_after["source_refs"] if r.get("observed_at") == 50.0]
        assert len(refs_50) == 1
        assert refs_50[0]["source"] == "runtime-derived"
        assert "passive_ja4s" not in (refs_50[0].get("provenance") or {})
        assert corpus._passive_ja4s_fingerprints(after) == []


def test_r5_retraction_scoped_by_capture_fingerprint_across_identical_snippets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R5 #6: two captures sharing snippet & first_ts (different last_ts) never retract each other's JA4S."""
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    carrier = "tcp/198.51.100.92:443"
    fp_one = "t1302h2_1301_c11111111111"
    fp_two = "t1302h2_1301_d22222222222"
    target_attr = {carrier: {"is_target_app": True, "attribution": "confirmed", "uid": 10100}}
    denied_attr = {carrier: {"is_target_app": False, "attribution": "confirmed", "uid": 10200}}
    cap1 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.92", 443, "10.0.0.5", 54101, packets=2, payload_bytes=120, first_ts=10.0, last_ts=11.0, ja4s={fp_one}),
    ], parse_status="ok")
    cap2 = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.92", 443, "10.0.0.5", 54101, packets=2, payload_bytes=120, first_ts=10.0, last_ts=12.0, ja4s={fp_two}),
    ], parse_status="ok")
    assert pcap_ingest.summary_merge_fingerprint(cap1) != pcap_ingest.summary_merge_fingerprint(cap2)

    for order_name, seq in (
        ("target_then_denied", [(cap1, target_attr), (cap2, denied_attr), (cap2, None), (cap2, denied_attr)]),
        ("denied_then_target", [(cap2, denied_attr), (cap1, target_attr), (cap2, denied_attr), (cap1, None)]),
    ):
        rp = tmp_path / f"r5_scope_{order_name}.json"
        rp.write_text(json.dumps({
            "schema_version": "1.3", "package_name": "app.example.test",
            "meta": {"sample_sha256": "4" * 64}, "endpoints": [], "leads": [], "findings": [],
        }), encoding="utf-8")
        for summ, attr in seq:
            pcap_ingest.merge_into_report_json(str(rp), summ, app_attr=attr)
        rep = json.loads(rp.read_text(encoding="utf-8"))
        ep = next(e for e in rep["endpoints"] if e["value"] == "198.51.100.92")
        assert ep["enrichment"]["tls"]["ja4s_values"] == [fp_one], order_name
        assert any(fp_one in (ev.get("provenance") or {}).get("passive_ja4s", []) for ev in ep["evidences"]), order_name
        assert all(fp_two not in (ev.get("provenance") or {}).get("passive_ja4s", []) for ev in ep["evidences"]), order_name

    # Brand-new cap2 (already=False) must NOT revoke or strip a legacy unfingerprinted cap1 ref sharing snippet & first_ts
    ep_snip = pcap_ingest._runtime_endpoint_dicts(cap1)[0]["evidences"][0]["snippet"]
    cap1_fp = pcap_ingest.summary_merge_fingerprint(cap1)
    for with_ledger_target in (False, True):
        meta_leg: dict[str, Any] = {"sample_sha256": "5" * 64, "runtime_pcap_merges": [cap1_fp]}
        if with_ledger_target:
            meta_leg[pcap_ingest._ATTRIBUTION_LEDGER_KEY] = {
                "version": 1,
                "captures": {cap1_fp: {
                    "carrier_ips": {carrier: "198.51.100.92"},
                    "sni_carriers": {},
                    "verdicts": {carrier: {"is_target_app": True, "attribution": "confirmed"}},
                }},
                "legacy_target_ips": [], "legacy_target_count_floor": 0,
            }
        rp_leg = tmp_path / f"r5_legacy_keep_{with_ledger_target}.json"
        rp_leg.write_text(json.dumps({
            "schema_version": "1.3", "package_name": "app.example.test",
            "meta": meta_leg,
            "endpoints": [{
                "kind": "ip", "value": "198.51.100.92",
                "evidences": [{
                    "source": "runtime-pcap", "location": "pcap", "snippet": ep_snip,
                    "scope": "case_evidence", "observed_at": 10.0,
                    "provenance": {"passive_ja4s": [fp_one]},
                }],
                "enrichment": {"runtime": {"out_bytes": 0, "in_bytes": 120, "target_attributed": True}, "tls": {"ja4s": fp_one, "ja4s_values": [fp_one]}},
            }],
            "leads": [], "findings": [],
        }), encoding="utf-8")
        pcap_ingest.merge_into_report_json(str(rp_leg), cap2, app_attr=denied_attr)
        # Replaying cap2 after its tagged ref exists must still spare the legacy untagged cap1 ref
        pcap_ingest.merge_into_report_json(str(rp_leg), cap2, app_attr=denied_attr)
        rep_leg = json.loads(rp_leg.read_text(encoding="utf-8"))
        ep_leg = next(e for e in rep_leg["endpoints"] if e["value"] == "198.51.100.92")
        assert any(fp_one in (ev.get("provenance") or {}).get("passive_ja4s", []) for ev in ep_leg["evidences"])
        assert fp_one in ep_leg["enrichment"]["tls"]["ja4s_values"]
        if with_ledger_target:
            assert rep_leg["meta"][pcap_ingest._ATTRIBUTION_LEDGER_KEY]["captures"][cap1_fp]["verdicts"][carrier]["is_target_app"] is True
            assert ep_leg["enrichment"]["runtime"]["target_attributed"] is True
        else:
            assert ep_leg["enrichment"]["runtime"]["target_attributed"] is False


def test_r5_surviving_passive_fps_excludes_non_case_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R5 #7: batch_reference PCAP evidence must not rebuild enrichment.tls when case_evidence is denied."""
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    carrier = "tcp/198.51.100.93:443"
    fp_case = "t1302h2_1301_e11111111111"
    fp_batch = "t1302h2_1301_f22222222222"
    cap = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.93", 443, "10.0.0.5", 54201, packets=2, payload_bytes=90, first_ts=30.0, last_ts=31.0, ja4s={fp_case}),
    ], parse_status="ok")
    rp = tmp_path / "r5_scope_batch.json"
    rp.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "6" * 64}, "endpoints": [], "leads": [], "findings": [],
    }), encoding="utf-8")
    pcap_ingest.merge_into_report_json(str(rp), cap, app_attr=None)
    data = json.loads(rp.read_text(encoding="utf-8"))
    ep = next(e for e in data["endpoints"] if e["value"] == "198.51.100.93")
    ep["evidences"].append({
        "source": "runtime-pcap", "location": "pcap",
        "snippet": "->198.51.100.93:443/tcp state=unknown out=0B in=50B conns=1",
        "scope": "batch_reference", "observed_at": 5.0,
        "provenance": {"passive_ja4s": [fp_batch]},
    })
    rp.write_text(json.dumps(data), encoding="utf-8")
    denied_attr = {carrier: {"is_target_app": False, "attribution": "confirmed", "uid": 10200}}
    pcap_ingest.merge_into_report_json(str(rp), cap, app_attr=denied_attr)
    after = json.loads(rp.read_text(encoding="utf-8"))
    ep_after = next(e for e in after["endpoints"] if e["value"] == "198.51.100.93")
    assert "tls" not in ep_after["enrichment"]


# ---------------------------------------------------------------------------
# 13. Codex Astra 6.3 Slice C stabilization regressions (R6 #3/#4/#6, R7 #3)
# ---------------------------------------------------------------------------


def test_r6_capture_local_evidence_source_and_reversal_clears_contact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R6 #3: A=TARGET, B=DENIED gives B runtime-derived; replaying A=DENIED clears is_runtime_contact."""
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    carrier = "tcp/198.51.100.94:443"
    fp_a_s = "t1302h2_1301_aa0000000001"
    fp_b_s = "t1302h2_1301_bb0000000002"
    target_attr = {carrier: {"is_target_app": True, "attribution": "confirmed", "uid": 10100}}
    denied_attr = {carrier: {"is_target_app": False, "attribution": "confirmed", "uid": 10200}}
    cap_a = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.94", 443, "10.0.0.5", 55001, packets=2, payload_bytes=120, first_ts=10.0, last_ts=11.0, ja4s={fp_a_s}),
    ], parse_status="ok")
    cap_b = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.94", 443, "10.0.0.5", 55001, packets=2, payload_bytes=120, first_ts=10.0, last_ts=12.0, ja4s={fp_b_s}),
    ], parse_status="ok")
    fp_a = pcap_ingest.summary_merge_fingerprint(cap_a)
    fp_b = pcap_ingest.summary_merge_fingerprint(cap_b)
    rp = tmp_path / "r6_local_src.json"
    rp.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "7" * 64}, "endpoints": [], "leads": [], "findings": [],
    }), encoding="utf-8")

    pcap_ingest.merge_into_report_json(str(rp), cap_a, app_attr=target_attr)
    pcap_ingest.merge_into_report_json(str(rp), cap_b, app_attr=denied_attr)
    mid = json.loads(rp.read_text(encoding="utf-8"))
    lead_mid = next(ld for ld in mid["leads"] if ld["value"] == "198.51.100.94:443/tcp")
    by_fp = {r["provenance"]["capture_fingerprint"]: r["source"] for r in lead_mid["source_refs"]}
    assert by_fp == {fp_a: "runtime-pcap", fp_b: "runtime-derived"}
    assert lead_mid["is_runtime_contact"] is True
    ep_mid = next(e for e in mid["endpoints"] if e["value"] == "198.51.100.94")
    assert ep_mid["enrichment"]["runtime"]["target_attributed"] is True
    assert ep_mid["enrichment"]["tls"]["ja4s_values"] == [fp_a_s]

    pcap_ingest.merge_into_report_json(str(rp), cap_a, app_attr=denied_attr)
    fin = json.loads(rp.read_text(encoding="utf-8"))
    lead_fin = next(ld for ld in fin["leads"] if ld["value"] == "198.51.100.94:443/tcp")
    assert {r["source"] for r in lead_fin["source_refs"]} == {"runtime-derived"}
    assert lead_fin["is_runtime_contact"] is False
    ep_fin = next(e for e in fin["endpoints"] if e["value"] == "198.51.100.94")
    assert ep_fin["enrichment"]["runtime"]["target_attributed"] is False
    assert "tls" not in ep_fin["enrichment"]


def test_r6_r7_downgrade_inheritance_scoped_to_fingerprint_and_preserves_legacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R6 #4 & R7 #3: distinct capture fp and ledger TARGET survive replay; untagged legacy denial survives unrelated merge."""
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    carrier = "tcp/198.51.100.95:443"
    fp_a_s = "t1302h2_1301_cc0000000001"
    fp_b_s = "t1302h2_1301_dd0000000002"
    target_attr = {carrier: {"is_target_app": True, "attribution": "confirmed", "uid": 10100}}
    denied_attr = {carrier: {"is_target_app": False, "attribution": "confirmed", "uid": 10200}}
    cap_a = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.95", 443, "10.0.0.5", 55101, packets=2, payload_bytes=120, first_ts=10.0, last_ts=11.0, ja4s={fp_a_s}),
    ], parse_status="ok")
    cap_b = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.95", 443, "10.0.0.5", 55101, packets=2, payload_bytes=120, first_ts=10.0, last_ts=12.0, ja4s={fp_b_s}),
    ], parse_status="ok")
    fp_a = pcap_ingest.summary_merge_fingerprint(cap_a)
    fp_b = pcap_ingest.summary_merge_fingerprint(cap_b)
    rp = tmp_path / "r6_inherit.json"
    rp.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "8" * 64}, "endpoints": [], "leads": [], "findings": [],
    }), encoding="utf-8")

    pcap_ingest.merge_into_report_json(str(rp), cap_a, app_attr=denied_attr)
    pcap_ingest.merge_into_report_json(str(rp), cap_b, app_attr=target_attr)
    pcap_ingest.merge_into_report_json(str(rp), cap_b, app_attr=None)
    rep = json.loads(rp.read_text(encoding="utf-8"))
    lead = next(ld for ld in rep["leads"] if ld["value"] == "198.51.100.95:443/tcp")
    by_fp = {r["provenance"]["capture_fingerprint"]: r["source"] for r in lead["source_refs"]}
    assert by_fp == {fp_a: "runtime-derived", fp_b: "runtime-pcap"}
    assert lead["is_runtime_contact"] is True
    ep = next(e for e in rep["endpoints"] if e["value"] == "198.51.100.95")
    assert ep["enrichment"]["tls"]["ja4s_values"] == [fp_b_s]

    # Without ledger entry, tagged A denial still must not downgrade distinct tagged B on unattributed replay
    rp_nol = tmp_path / "r6_inherit_no_ledger.json"
    rp_nol.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "9" * 64, "runtime_pcap_merges": [fp_a, fp_b]},
        "endpoints": [{
            "kind": "ip", "value": "198.51.100.95",
            "evidences": [{
                "source": "runtime-derived", "location": "pcap",
                "snippet": pcap_ingest._runtime_endpoint_dicts(cap_a)[0]["evidences"][0]["snippet"],
                "scope": "case_evidence", "observed_at": 10.0,
                "provenance": {"capture_fingerprint": fp_a},
            }],
            "enrichment": {"runtime": {"out_bytes": 0, "in_bytes": 120}},
        }],
        "leads": [{
            "category": pcap_ingest.LeadCategory.IP.value, "value": "198.51.100.95:443/tcp",
            "source_refs": [{
                "source": "runtime-derived", "location": "pcap",
                "snippet": pcap_ingest.to_report_leads(cap_a)[0].source_refs[0].snippet,
                "scope": "case_evidence", "observed_at": 10.0,
                "provenance": {"capture_fingerprint": fp_a},
            }],
            "confidence": "high", "advice": "建议调证", "is_runtime_seen": True, "is_runtime_contact": False,
        }],
        "findings": [],
    }), encoding="utf-8")
    pcap_ingest.merge_into_report_json(str(rp_nol), cap_b, app_attr=None)
    rep_nol = json.loads(rp_nol.read_text(encoding="utf-8"))
    ld_nol = next(ld for ld in rep_nol["leads"] if ld["value"] == "198.51.100.95:443/tcp")
    by_fp_nol = {r["provenance"]["capture_fingerprint"]: r["source"] for r in ld_nol["source_refs"]}
    assert by_fp_nol == {fp_a: "runtime-derived", fp_b: "runtime-pcap"}
    assert ld_nol["is_runtime_contact"] is True

    # R7 #3: untagged legacy denial survives unattributed replay even after an unrelated capture populates runtime_pcap_merges
    fp_leg = "t1302h2_1301_ee0000000001"
    cap_leg = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.98", 443, "10.0.0.5", 55501, packets=2, payload_bytes=120, first_ts=10.0, last_ts=12.0, ja4s={fp_leg}),
    ], parse_status="ok")
    cap_unrel = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.99", 443, "10.0.0.5", 55502, packets=1, payload_bytes=60, first_ts=20.0, last_ts=21.0),
    ], parse_status="ok")
    rp_leg = tmp_path / "r7_legacy_denial.json"
    rp_leg.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "b" * 64},
        "endpoints": [{
            "kind": "ip", "value": "198.51.100.98",
            "evidences": [{
                "source": "runtime-derived", "location": "pcap",
                "snippet": pcap_ingest._runtime_endpoint_dicts(cap_leg)[0]["evidences"][0]["snippet"],
                "scope": "case_evidence", "observed_at": 10.0,
            }],
            "enrichment": {"runtime": {"out_bytes": 0, "in_bytes": 120}},
        }],
        "leads": [{
            "category": pcap_ingest.LeadCategory.IP.value, "value": "198.51.100.98:443/tcp",
            "source_refs": [{
                "source": "runtime-derived", "location": "pcap",
                "snippet": pcap_ingest.to_report_leads(cap_leg)[0].source_refs[0].snippet,
                "scope": "case_evidence", "observed_at": 10.0,
            }],
            "confidence": "high", "advice": "建议调证", "is_runtime_seen": True, "is_runtime_contact": False,
        }],
        "findings": [],
    }), encoding="utf-8")
    pcap_ingest.merge_into_report_json(str(rp_leg), cap_unrel, app_attr=None)
    pcap_ingest.merge_into_report_json(str(rp_leg), cap_leg, app_attr=None)
    rep_leg = json.loads(rp_leg.read_text(encoding="utf-8"))
    ld_leg = next(ld for ld in rep_leg["leads"] if ld["value"] == "198.51.100.98:443/tcp")
    ep_leg = next(e for e in rep_leg["endpoints"] if e["value"] == "198.51.100.98")
    assert ld_leg["is_runtime_contact"] is False
    assert all(r["source"] == "runtime-derived" for r in ld_leg["source_refs"])
    assert all(ev["source"] == "runtime-derived" for ev in ep_leg["evidences"])
    assert "tls" not in ep_leg["enrichment"]


def test_r6_pre_revocation_known_fps_preserves_legacy_lead_ref(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R6 #6: untagged legacy ref A (no JA4S) survives denied replay of tagged ref B across both lead revocation passes."""
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    cap_b = pcap_ingest.PcapSummary(flows=[
        pcap_ingest.Flow("tcp", "198.51.100.97", 443, "10.0.0.5", 55301, packets=2, payload_bytes=120, first_ts=10.0, last_ts=12.0),
    ], parse_status="ok")
    lead_snip = pcap_ingest.to_report_leads(cap_b)[0].source_refs[0].snippet
    ep_snip = pcap_ingest._runtime_endpoint_dicts(cap_b)[0]["evidences"][0]["snippet"]
    rp_rev = tmp_path / "r6_pre_known.json"
    rp_rev.write_text(json.dumps({
        "schema_version": "1.3", "package_name": "app.example.test",
        "meta": {"sample_sha256": "a" * 64, "runtime_pcap_merges": ["legacy_other_fp"]},
        "endpoints": [{
            "kind": "ip", "value": "198.51.100.97",
            "evidences": [{
                "source": "runtime-pcap", "location": "pcap", "snippet": ep_snip,
                "scope": "case_evidence", "observed_at": 10.0,
            }],
            "enrichment": {"runtime": {"out_bytes": 0, "in_bytes": 120}},
        }],
        "leads": [{
            "category": pcap_ingest.LeadCategory.IP.value,
            "value": "198.51.100.97:443/tcp",
            "source_refs": [{
                "source": "runtime-pcap", "location": "pcap", "snippet": lead_snip,
                "scope": "case_evidence", "observed_at": 10.0,
            }],
            "confidence": "high", "advice": "建议调证",
            "is_runtime_seen": True, "is_runtime_contact": True,
        }],
        "findings": [],
    }), encoding="utf-8")
    pcap_ingest.merge_into_report_json(str(rp_rev), cap_b, app_attr=None)
    pcap_ingest.merge_into_report_json(
        str(rp_rev), cap_b, app_attr={"tcp/198.51.100.97:443": {"is_target_app": False, "attribution": "confirmed"}},
    )
    after = json.loads(rp_rev.read_text(encoding="utf-8"))
    ep_a = next(e for e in after["endpoints"] if e["value"] == "198.51.100.97")
    ld_a = next(ld for ld in after["leads"] if ld["value"] == "198.51.100.97:443/tcp")
    assert any(not (ev.get("provenance") or {}).get("capture_fingerprint") and ev["source"] == "runtime-pcap" for ev in ep_a["evidences"])
    assert any(not (r.get("provenance") or {}).get("capture_fingerprint") and r["source"] == "runtime-pcap" for r in ld_a["source_refs"])
    assert ld_a["is_runtime_contact"] is True
