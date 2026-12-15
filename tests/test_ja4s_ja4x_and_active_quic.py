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


def _der_synthetic_cert(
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


def _build_cert_hs(cert_ders: list[bytes]) -> bytes:
    entries = b"".join(struct.pack("!I", len(d))[1:] + d for d in cert_ders)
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
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key, iv, hp = atq._derive_quic_keys(orig_dcid, b"server in")
    pn_b = struct.pack("!H", pn)
    padded = plain_frames + (b"\x00" * max(0, 24 - len(plain_frames)))
    prefix = bytes([0xC1]) + b"\x00\x00\x00\x01" + bytes([len(pkt_dcid)]) + pkt_dcid + bytes([len(pkt_scid)]) + pkt_scid + b"\x00"
    len_b = struct.pack("!H", 0x4000 | (len(pn_b) + len(padded) + 16))
    aad = prefix + len_b + pn_b
    nonce = bytes(a ^ b for a, b in zip(iv, b"\x00" * 10 + pn_b))
    ct = AESGCM(key).encrypt(nonce, padded, aad)
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(ct[2:18])[:5]  # noqa: S305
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

    # TLS 1.2 with SNI (0x0000) + ALPN (0x0010): counted in ext_cnt, excluded from part C
    fp12 = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=None,
        cipher_suite=0xC02F, extensions=(0x0000, 0x0010, 0xFF01),
        alpn_protocol=b"h2", complete=True,
    ))
    assert fp12 == f"t1203h2_c02f_{hashlib.sha256(b'ff01').hexdigest()[:12]}"

    # QUIC v1 ServerHello
    fpq = ja4s_server(TlsServerHelloFields(
        transport="quic", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1302, extensions=(0x002B, 0x0033), complete=True,
    ))
    assert fpq is not None and fpq.startswith("q130200_1302_")
    assert JA4S_CANONICAL_RE.fullmatch(fpq)

    # Empty extensions after stripping 0000/0010 -> 000000000000
    fp_empty = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, cipher_suite=0x002F,
        extensions=(0x0010,), alpn_protocol=b"http/1.1", complete=True,
    ))
    assert fp_empty == "t1201h1_002f_000000000000"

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
    c1 = _der_synthetic_cert(["550406", "55040a", "550403"], ["550403", "55040a"], ["551d13", "551d11"])
    c2 = _der_synthetic_cert(["55040a", "550406", "550403"], ["550403", "55040a"], ["551d13", "551d11"])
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
    c_v1 = _der_synthetic_cert(["550403"], [], [])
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


# ---------------------------------------------------------------------------
# 2. Passive PCAP ingest: TCP TLS 1.2 / 1.3, multi-segment reassembly, QUIC
# ---------------------------------------------------------------------------

def test_pcap_ingest_tls12_coalesced_and_multisegment_ja4s_ja4x(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pcap_ingest, "_ip_public", lambda ip: ip.startswith("198.51.100."))
    leaf_der = _der_synthetic_cert(["550406", "550403"], ["550403"], ["551d11"])
    expected_ja4x = ja4x_cert(leaf_der)
    sh = _build_sh(cipher=0xC02F, exts=[_alpn_ext((b"h2",)), _ext(0xFF01, b"\x00")])
    expected_ja4s = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, cipher_suite=0xC02F,
        extensions=(0x0010, 0xFF01), alpn_protocol=b"h2", complete=True,
    ))
    cert_hs = _build_cert_hs([leaf_der])

    # A) Coalesced ServerHello + Certificate in one TCP segment (two consecutive 0x16 records)
    wire_a = _tls_rec(sh) + _tls_rec(cert_hs)
    pkts_a = [_eth(_ipv4(_tcp(wire_a, 443, 52000, seq=2000), 6, "198.51.100.10", "10.0.0.5"))]
    sum_a = pcap_ingest.parse_pcap_bytes(_pcap(pkts_a))
    assert sum_a.parse_status == "ok"
    assert sum_a.flows[0].ja4s == {expected_ja4s}
    assert sum_a.flows[0].ja4x == {expected_ja4x}
    assert sum_a.flows[0].ja4 == set(), "Server JA4S must NEVER mix into client ja4"

    # B) Multi-segment out-of-order reassembly (ServerHello + split Certificate across 3 TCP segments)
    wire_b = _tls_rec(sh + cert_hs)  # coalesced inside single 0x16 record, split across TCP segments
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
    assert att is not None
    assert f"ja4s:{expected_ja4s}" in json.dumps(att)


def test_pcap_ingest_tls13_never_fabricates_ja4x_and_excludes_hrr() -> None:
    leaf_der = _der_synthetic_cert(["550403"], ["550403"], ["551d11"])
    sh13 = _build_sh(cipher=0x1301, exts=[_ext(0x002B, b"\x03\x04"), _ext(0x0033, b"\x00\x1d\x00\x02\xaa\xbb")])
    expected_ja4s = ja4s_server(TlsServerHelloFields(
        transport="tcp", legacy_version=0x0303, selected_version=0x0304,
        cipher_suite=0x1301, extensions=(0x002B, 0x0033), complete=True,
    ))
    # Even if a 0x17 encrypted record carries bytes looking like a Certificate handshake, NEVER emit JA4X
    wire13 = _tls_rec(sh13, 0x16) + _tls_rec(b"\x01", 0x14) + _tls_rec(_build_cert_hs([leaf_der]), 0x17)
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
    huge_cert_hdr = b"\x0b" + struct.pack("!I", 70000)[1:] + b"\x00" * 16000
    huge_segs = [
        _eth(_ipv4(_tcp(_tls_rec(sh12, 0x16), 443, 52004, seq=1000), 6, "198.51.100.14", "10.0.0.5")),
    ]
    seq = 1000 + len(_tls_rec(sh12, 0x16))
    for _ in range(5):
        rec = _tls_rec(huge_cert_hdr, 0x16)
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
    fp_x = ja4x_cert(_der_synthetic_cert(["550406", "550403"], ["550403"], ["551d11"]))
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
    assert info["consumed_bytes"] > len(der)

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
    assert res["alpn"] == "h3"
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
        tls_random_sni={"outcome": "failed", "refusal_shape": {"kind": "tls_alert", "alert_description": 112}},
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
        "alpn": "h3", "observed_at": "2026-12-15T00:00:00Z", "consumed_bytes": 120,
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
