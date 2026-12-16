"""Pure-stdlib CMS / X.509 DER parser: happy paths and adversarial inputs (synthetic only)."""

from __future__ import annotations

import hashlib
import importlib.util
import sys
import types

import pytest

from fxapk.core import cms_pkcs7
from fxapk.core.cms_pkcs7 import (
    MAX_DER_DEPTH,
    MAX_DER_NODES,
    MAX_OCTET_CHUNKS,
    OID_PKCS7_DATA,
    OID_PKCS7_SIGNED_DATA,
    OID_SPC_INDIRECT_DATA,
    DerError,
    decode_oid,
    parse_cms_signed_data,
    parse_x509_der,
    parse_x509_der_stdlib,
    read_der_tlv,
)

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None


# --- minimal DER / BER encoder -------------------------------------------------------------

def tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def ber(tag: int, *parts: bytes) -> bytes:
    """Indefinite-length constructed TLV terminated by End-Of-Contents."""
    return bytes([tag, 0x80]) + b"".join(parts) + b"\x00\x00"


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def int_der(value: int) -> bytes:
    return value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True)


def oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray()
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunk))
    return tlv(0x06, bytes(out))


def name(*attrs: tuple[str, int, bytes]) -> bytes:
    return seq(*(tlv(0x31, seq(oid(o), tlv(tag, val))) for o, tag, val in attrs))


CN, O, OU, C = "2.5.4.3", "2.5.4.10", "2.5.4.11", "2.5.4.6"
SUBJECT = name(
    (C, 0x13, b"US"), (O, 0x0C, b"Synthetic Corp"), (OU, 0x0C, b"TEAM000001"),
    (CN, 0x0C, b"Synthetic Signer"),
)
SHA256_RSA = seq(oid("1.2.840.113549.1.1.11"), tlv(0x05, b""))
SPKI = seq(
    seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b"")),
    tlv(0x03, b"\x00" + seq(tlv(0x02, b"\x00" + b"\xc1" * 64), tlv(0x02, b"\x01\x00\x01"))),
)
SIG_VALUE = tlv(0x03, b"\x00" + b"\x5a" * 32)
VERSION_V3 = tlv(0xA0, tlv(0x02, b"\x02"))
UTC_2020 = tlv(0x17, b"200101000000Z")
GEN_2050 = tlv(0x18, b"20500101000000Z")


def tbs_parts(
    subject: bytes = SUBJECT, issuer: bytes | None = None, *, serial: int = 0x1234,
    not_before: bytes = UTC_2020, not_after: bytes = GEN_2050,
) -> list[bytes]:
    return [
        VERSION_V3, tlv(0x02, int_der(serial)), SHA256_RSA,
        issuer if issuer is not None else subject, seq(not_before, not_after), subject, SPKI,
    ]


def assemble(parts: list[bytes], tail: tuple[bytes, ...] = (SHA256_RSA, SIG_VALUE)) -> bytes:
    return seq(seq(*parts), *tail)


def make_cert(
    subject: bytes = SUBJECT, issuer: bytes | None = None, *, serial: int = 0x1234,
    not_before: bytes = UTC_2020, not_after: bytes = GEN_2050,
) -> bytes:
    return assemble(tbs_parts(subject, issuer, serial=serial, not_before=not_before,
                              not_after=not_after))


DIGEST_ALGS = tlv(0x31, seq(oid("2.16.840.1.101.3.4.2.1"), tlv(0x05, b"")))


def signed_data(
    econtent: bytes | None, *, content_oid: str = OID_PKCS7_DATA, certs: list[bytes] | None = None,
) -> bytes:
    encap = [oid(content_oid)]
    if econtent is not None:
        encap.append(tlv(0xA0, econtent))
    fields = [tlv(0x02, b"\x01"), DIGEST_ALGS, seq(*encap)]
    if certs:
        fields.append(tlv(0xA0, b"".join(certs)))
    fields.append(tlv(0x31, b""))
    return seq(*fields)


def content_info(sd: bytes, *, outer_oid: str = OID_PKCS7_SIGNED_DATA) -> bytes:
    return seq(oid(outer_oid), tlv(0xA0, sd))


PAYLOAD = b"<?xml version=\"1.0\"?><plist><dict/></plist>"


def ber_profile(
    payload: bytes = PAYLOAD, *, certs: tuple[bytes, ...] = (), econtent: bool = True,
) -> bytes:
    """Apple-style BER CMS: indefinite envelopes and a multi-chunk constructed OCTET STRING."""
    chunks = ber(0x24, tlv(0x04, payload[:7]), tlv(0x04, payload[7:20]), tlv(0x04, payload[20:]))
    encap_parts = [oid(OID_PKCS7_DATA)] + ([ber(0xA0, chunks)] if econtent else [])
    fields = [tlv(0x02, b"\x01"), DIGEST_ALGS, ber(0x30, *encap_parts)]
    if certs:
        fields.append(ber(0xA0, *certs))
    fields.append(tlv(0x31, b""))
    return ber(0x30, oid(OID_PKCS7_SIGNED_DATA), ber(0xA0, ber(0x30, *fields)))


# --- CMS happy paths -----------------------------------------------------------------------

def test_content_info_primitive_octet_string() -> None:
    cert = make_cert()
    res = parse_cms_signed_data(
        content_info(signed_data(tlv(0x04, PAYLOAD), certs=[cert])), scheme="cms"
    )
    assert res.ok and res.errors == ()
    assert res.content_type_oid == OID_PKCS7_DATA
    assert res.encap_content == PAYLOAD
    assert len(res.certificates) == 1
    assert res.certificates[0].sha256 == hashlib.sha256(cert).hexdigest()
    assert res.certificates[0].schemes == ["cms"]
    assert res.cert_details[0].der_sha256 == res.cert_details[0].sha256
    assert res.cert_details[0].der_len == len(cert)
    assert res.warnings == ()


def test_constructed_octet_string_is_concatenated() -> None:
    chunks = tlv(0x24, tlv(0x04, PAYLOAD[:10]) + tlv(0x24, tlv(0x04, PAYLOAD[10:])))
    res = parse_cms_signed_data(content_info(signed_data(chunks)), scheme="cms")
    assert res.ok and res.encap_content == PAYLOAD


def test_direct_signed_data_without_content_info() -> None:
    res = parse_cms_signed_data(signed_data(tlv(0x04, PAYLOAD)), scheme="cms")
    assert res.ok and res.encap_content == PAYLOAD


def test_spc_indirect_data_sequence_econtent_and_zero_padding() -> None:
    spc = seq(seq(oid("1.3.6.1.4.1.311.2.1.15"), tlv(0x03, b"\x00")), seq(SHA256_RSA))
    blob = content_info(signed_data(spc, content_oid=OID_SPC_INDIRECT_DATA)) + b"\x00" * 8
    res = parse_cms_signed_data(blob, scheme="authenticode")
    assert res.ok
    assert res.content_type_oid == OID_SPC_INDIRECT_DATA
    assert res.encap_content == spc


def test_detached_content_and_duplicate_certs_deduplicated() -> None:
    cert = make_cert()
    other = make_cert(serial=0x99)
    res = parse_cms_signed_data(
        content_info(signed_data(None, certs=[cert, cert, tlv(0xA1, b"\x05\x00"), other])),
        scheme="cms",
    )
    assert res.ok and res.encap_content is None
    assert [c.sha256 for c in res.certificates] == [
        hashlib.sha256(cert).hexdigest(), hashlib.sha256(other).hexdigest(),
    ]
    assert "cms_non_x509_certificate_skipped" in res.warnings


def test_certificate_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cms_pkcs7, "MAX_CMS_CERTS", 1)
    certs = [make_cert(serial=1), make_cert(serial=2)]
    res = parse_cms_signed_data(content_info(signed_data(None, certs=certs)), scheme="cms")
    assert len(res.certificates) == 1
    assert "cms_certificate_cap_reached" in res.warnings


def test_certificate_cap_counts_unparseable_and_duplicate_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cms_pkcs7, "MAX_CMS_CERTS", 2)
    first, second = make_cert(serial=1), make_cert(serial=2)
    res = parse_cms_signed_data(
        content_info(signed_data(None, certs=[b"\x30\x00", first, second])), scheme="cms"
    )
    assert [c.sha256 for c in res.certificates] == [hashlib.sha256(first).hexdigest()]
    assert res.warnings == ("cms_certificate_unparseable", "cms_certificate_cap_reached")
    res = parse_cms_signed_data(
        content_info(signed_data(None, certs=[first, first, second])), scheme="cms"
    )
    assert [c.sha256 for c in res.certificates] == [hashlib.sha256(first).hexdigest()]
    assert res.warnings == ("cms_certificate_cap_reached",)


def test_signed_data_fields_in_rfc_order_accepted() -> None:
    sd = seq(tlv(0x02, b"\x01"), DIGEST_ALGS, seq(oid(OID_PKCS7_DATA)),
             tlv(0xA0, make_cert()), tlv(0xA1, b""), tlv(0x31, b""))
    res = parse_cms_signed_data(content_info(sd), scheme="cms")
    assert res.ok and len(res.certificates) == 1 and res.warnings == ()


@pytest.mark.parametrize(
    "extra",
    [
        (tlv(0xA0, b""), tlv(0xA0, b"")),
        (tlv(0xA1, b""), tlv(0xA0, b"")),
        (tlv(0xA1, b""), tlv(0xA1, b"")),
        (tlv(0x31, b""), tlv(0x31, b"")),
        (tlv(0x31, b""), tlv(0xA0, b"")),
        (tlv(0x31, b""), tlv(0xA1, b"")),
        (tlv(0x04, b""),),
    ],
    ids=["dup-certs", "crls-then-certs", "dup-crls", "dup-signers", "signers-then-certs",
         "signers-then-crls", "unknown-tag"],
)
def test_signed_data_field_order_and_uniqueness(extra: tuple[bytes, ...]) -> None:
    sd = seq(tlv(0x02, b"\x01"), DIGEST_ALGS, seq(oid(OID_PKCS7_DATA)), *extra)
    res = parse_cms_signed_data(content_info(sd), scheme="cms")
    assert res.errors == ("cms_unexpected_signed_data_field",)


# --- BER indefinite-length envelopes -------------------------------------------------------

def test_ber_multi_chunk_profile_parses_structurally() -> None:
    cert = make_cert()
    blob = ber_profile(certs=(cert,))
    res = parse_cms_signed_data(blob, scheme="cms", allow_ber=True)
    assert res.ok, res.errors
    assert res.encap_content == PAYLOAD
    assert [c.sha256 for c in res.certificates] == [hashlib.sha256(cert).hexdigest()]
    assert parse_cms_signed_data(blob, scheme="cms").errors == ("der_indefinite_length",)


def test_ber_trailing_forged_plist_rejected() -> None:
    forged = ber_profile(econtent=False) + b"<plist><dict><key>PayloadType</key></dict></plist>"
    res = parse_cms_signed_data(forged, scheme="cms", allow_ber=True)
    assert res.errors == ("cms_trailing_garbage",)


def test_ber_missing_end_of_contents_is_truncated() -> None:
    blob = ber_profile()[:-2]
    assert parse_cms_signed_data(blob, scheme="cms", allow_ber=True).errors == ("der_truncated",)


def test_ber_primitive_indefinite_rejected() -> None:
    econtent = ber(0x24, b"\x04\x80" + PAYLOAD + b"\x00\x00")
    res = parse_cms_signed_data(content_info(signed_data(econtent)), scheme="cms", allow_ber=True)
    assert res.errors == ("der_indefinite_length",)
    with pytest.raises(DerError, match="der_indefinite_length"):
        read_der_tlv(memoryview(b"\x04\x80\x00\x00"), 0, 4, allow_ber=True)


def test_ber_certificates_must_stay_definite_der() -> None:
    cert = make_cert()
    header = 2 + (cert[1] & 0x7F if cert[1] & 0x80 else 0)
    indefinite_cert = b"\x30\x80" + cert[header:] + b"\x00\x00"
    res = parse_cms_signed_data(ber_profile(certs=(indefinite_cert,)), scheme="cms",
                                allow_ber=True)
    assert res.errors == ("der_indefinite_length",)


def test_read_der_tlv_ber_offsets() -> None:
    raw = memoryview(b"\x30\x80\x05\x00\x00\x00\xff")
    assert read_der_tlv(raw, 0, len(raw), allow_ber=True) == (0x30, 2, 4, 6)
    with pytest.raises(DerError, match="der_bad_end_of_contents"):
        read_der_tlv(memoryview(b"\x30\x80\x00\x01"), 0, 4, allow_ber=True)


# --- budgets -------------------------------------------------------------------------------

def test_node_budget_exceeded_on_dense_empty_tlvs() -> None:
    blob = b"\x30\x80" + b"\x05\x00" * (MAX_DER_NODES + 1) + b"\x00\x00"
    res = parse_cms_signed_data(blob, scheme="cms", allow_ber=True)
    assert res.errors == ("der_node_budget_exceeded",)


def test_children_budget_and_item_caps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cms_pkcs7, "MAX_DER_NODES", 8)
    raw = memoryview(b"\x05\x00" * 9)
    with pytest.raises(DerError, match="der_node_budget_exceeded"):
        cms_pkcs7._children(raw, 0, len(raw), 0, max_items=100, budget=[0])
    with pytest.raises(DerError, match="der_too_many_items"):
        cms_pkcs7._children(raw, 0, len(raw), 0, max_items=3, budget=[0])
    lazy = cms_pkcs7._iter_children(raw, 0, len(raw), 0, budget=[0])
    assert next(lazy)[0] == 0x05


@pytest.mark.parametrize("indefinite", [False, True], ids=["definite", "ber"])
def test_empty_constructed_octet_chunk_bomb_rejected(indefinite: bool) -> None:
    empties = b"\x24\x00" * (MAX_OCTET_CHUNKS + 1)
    bomb = ber(0x24, empties) if indefinite else tlv(0x24, empties)
    res = parse_cms_signed_data(content_info(signed_data(bomb)), scheme="cms", allow_ber=True)
    assert res.errors == ("cms_octet_chunks_exceeded",)


def test_octet_chunk_total_bytes_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    chunks = tlv(0x24, tlv(0x04, PAYLOAD) + tlv(0x04, PAYLOAD))
    blob = content_info(signed_data(chunks))
    monkeypatch.setattr(cms_pkcs7, "MAX_CMS_BYTES", len(blob))
    assert parse_cms_signed_data(blob, scheme="cms").ok
    monkeypatch.setattr(cms_pkcs7, "MAX_CMS_BYTES", len(PAYLOAD) + 1)
    with pytest.raises(DerError, match="cms_content_too_large"):
        out: list[bytes] = []
        raw = memoryview(chunks)
        cms_pkcs7._octet_chunks(raw, 2, len(raw), 0, out, budget=[0], chunks_seen=[1],
                                total=[0], allow_ber=False)


# --- X.509 parsing -------------------------------------------------------------------------

def test_stdlib_x509_fields() -> None:
    cert = make_cert()
    parsed = parse_x509_der_stdlib(cert, scheme="v1")
    assert parsed is not None
    info, detail = parsed
    assert info.subject == "CN=Synthetic Signer,OU=TEAM000001,O=Synthetic Corp,C=US"
    assert info.issuer == info.subject
    assert info.not_before == "2020-01-01T00:00:00+00:00"
    assert info.not_after == "2050-01-01T00:00:00+00:00"
    assert info.is_debug is False
    assert info.schemes == ["v1"]
    assert detail.is_self_issued is True
    assert detail.serial_number == "1234"
    assert detail.sha256 == hashlib.sha256(cert).hexdigest()


def test_stdlib_x509_utctime_century_bmpstring_and_escaping() -> None:
    issuer = name((CN, 0x0C, b"Synthetic Root"))
    subject = name((CN, 0x1E, "Synthetic, Signer".encode("utf-16-be")),
                   (O, 0x13, b"Synthetic Corp"))
    cert = make_cert(subject, issuer, not_before=tlv(0x17, b"991231235959Z"),
                     not_after=tlv(0x17, b"490101000000Z"))
    parsed = parse_x509_der_stdlib(cert, scheme="cms")
    assert parsed is not None
    info, detail = parsed
    assert info.subject == "O=Synthetic Corp,CN=Synthetic\\, Signer"
    assert info.issuer == "CN=Synthetic Root"
    assert info.not_before == "1999-12-31T23:59:59+00:00"
    assert info.not_after == "2049-01-01T00:00:00+00:00"
    assert detail.is_self_issued is False


def test_stdlib_x509_accepts_optional_trailers_and_fractional_generalized_time() -> None:
    parts = tbs_parts(not_after=tlv(0x18, b"20500101000000.5Z"))
    extensions = tlv(0xA3, seq(seq(oid("2.5.29.19"), tlv(0x04, seq()))))
    parsed = parse_x509_der_stdlib(
        assemble([*parts, tlv(0x81, b"\x00"), tlv(0x82, b"\x00"), extensions]), scheme="cms"
    )
    assert parsed is not None and parsed[0].not_after == "2050-01-01T00:00:00+00:00"


def test_android_debug_marker() -> None:
    subject = name((CN, 0x0C, b"Android Debug"), (O, 0x0C, b"Android"))
    parsed = parse_x509_der_stdlib(make_cert(subject), scheme="v1")
    assert parsed is not None and parsed[0].is_debug is True


def _with(index: int, value: bytes) -> list[bytes]:
    parts = tbs_parts()
    parts[index] = value
    return parts


@pytest.mark.parametrize(
    "cert",
    [
        assemble(tbs_parts(), tail=()),
        assemble(tbs_parts(), tail=(SHA256_RSA,)),
        assemble(tbs_parts(), tail=(SHA256_RSA, SIG_VALUE, tlv(0x05, b""))),
        assemble(tbs_parts(), tail=(seq(tlv(0x05, b"")), SIG_VALUE)),
        assemble(tbs_parts(), tail=(SHA256_RSA, tlv(0x03, b"\x00"))),
        assemble(tbs_parts(), tail=(SHA256_RSA, tlv(0x03, b"\x08\x00"))),
        assemble(tbs_parts(), tail=(SHA256_RSA, tlv(0x04, b"\x00\x00"))),
        assemble(_with(6, seq(seq(oid("1.2.840.113549.1.1.1"))))),
        assemble(_with(6, seq(seq(oid("1.2.840.113549.1.1.1")), tlv(0x04, b"\x00\x01")))),
        assemble(_with(6, seq(seq(tlv(0x05, b"")), tlv(0x03, b"\x00\x01")))),
        assemble(_with(2, seq(tlv(0x05, b"")))),
        assemble([*tbs_parts(), tlv(0xA3, seq()), tlv(0x81, b"\x00")]),
        assemble([*tbs_parts(), tlv(0x82, b"\x00"), tlv(0x81, b"\x00")]),
        assemble([*tbs_parts(), tlv(0x81, b"\x00"), tlv(0x81, b"\x00")]),
        assemble([*tbs_parts(), tlv(0xA4, b"")]),
        assemble([*tbs_parts(), tlv(0xA3, tlv(0x02, b"\x01"))]),
        assemble(_with(0, tlv(0xA0, tlv(0x02, b"\x00\x02")))),
        assemble(_with(0, tlv(0xA0, tlv(0x02, b"\x02") + tlv(0x02, b"\x02")))),
        assemble(_with(1, tlv(0x02, b"\x01" + b"\x00" * 32))),
        assemble(_with(1, tlv(0x02, b"\x00\x12"))),
        assemble(_with(1, tlv(0x02, b"\xff\x80"))),
        assemble(_with(1, tlv(0x02, b""))),
        make_cert(not_before=tlv(0x17, b"200101000000.123Z")),
        make_cert(not_before=tlv(0x17, b"2001010000Z0")),
        make_cert(not_after=tlv(0x18, b"20500101000000.junkZ")),
        make_cert(not_after=tlv(0x18, b"20500101000000.Z")),
        make_cert(not_after=tlv(0x18, b"20500101000000.1234567890Z")),
        make_cert(name((CN, 0x2C, tlv(0x0C, b"Synthetic")))),
        make_cert(name((CN, 0x0C, b"a" * (cms_pkcs7.MAX_DN_VALUE_BYTES + 1)))),
        make_cert(name(*[(CN, 0x0C, b"x")] * (cms_pkcs7.MAX_RDNS + 1))),
        make_cert(seq(tlv(0x31, b"".join(
            seq(oid(CN), tlv(0x0C, b"x")) for _ in range(cms_pkcs7.MAX_RDN_ATTRS + 1)
        )))),
    ],
    ids=[
        "no-sigalg-no-sigvalue", "no-sigvalue", "extra-outer-child", "sigalg-not-oid",
        "sigvalue-too-short", "sigvalue-unused-bits", "sigvalue-not-bitstring",
        "spki-one-child", "spki-key-not-bitstring", "spki-alg-not-oid", "tbs-sigalg-not-oid",
        "trailer-out-of-order", "trailer-82-before-81", "trailer-repeated", "trailer-unknown",
        "extensions-not-sequence", "version-non-minimal", "version-two-ints",
        "serial-too-long", "serial-leading-00", "serial-leading-ff", "serial-empty",
        "utctime-fraction", "utctime-garbage", "gentime-junk-fraction", "gentime-empty-fraction",
        "gentime-long-fraction", "constructed-dn-string", "dn-value-too-long", "too-many-rdns",
        "too-many-rdn-attrs",
    ],
)
def test_stdlib_x509_rejects_structural_violations(cert: bytes) -> None:
    assert parse_x509_der_stdlib(cert, scheme="cms") is None


@pytest.mark.parametrize("raw", [b"", b"\x30\x05\x30\x03", make_cert() + b"\x00", b"\x02\x01\x01"])
def test_stdlib_x509_rejects_malformed(raw: bytes) -> None:
    assert parse_x509_der_stdlib(raw, scheme="cms") is None


def test_stdlib_x509_accepts_max_serial_and_negative_serial() -> None:
    long_serial = assemble(_with(1, tlv(0x02, b"\x00" + b"\x81" * 31)))
    assert parse_x509_der_stdlib(long_serial, scheme="cms") is not None
    negative = parse_x509_der_stdlib(assemble(_with(1, tlv(0x02, b"\xff\x7f"))), scheme="cms")
    assert negative is not None and negative[1].serial_number == "-81"


@pytest.mark.parametrize(
    ("value", "expected"),
    [(" ", "\\ "), ("  ", "\\ \\ "), ("#a ", "\\#a\\ "), ("a,b", "a\\,b"), ("", "")],
)
def test_escape_dn_value(value: str, expected: str) -> None:
    assert cms_pkcs7._escape_dn_value(value) == expected


@pytest.mark.skipif(not HAS_CRYPTOGRAPHY, reason="cryptography not installed")
def test_cryptography_and_stdlib_agree() -> None:
    issuer = name((CN, 0x0C, b"Synthetic Root"), ("1.2.840.113549.1.9.1", 0x16,
                                                  b"ca@example.com"))
    cert = make_cert(SUBJECT, issuer)
    fast = parse_x509_der(cert, scheme="cms")
    slow = parse_x509_der_stdlib(cert, scheme="cms")
    assert fast is not None and slow is not None
    assert fast == slow


def test_parse_x509_der_falls_back_only_when_cryptography_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        cms_pkcs7, "_parse_x509_cryptography", lambda *_a, **_k: cms_pkcs7._CRYPTO_UNAVAILABLE
    )
    parsed = parse_x509_der(make_cert(), scheme="cms")
    assert parsed is not None and parsed[0].subject.startswith("CN=Synthetic Signer")
    monkeypatch.setattr(cms_pkcs7, "_parse_x509_cryptography", lambda *_a, **_k: None)
    assert parse_x509_der(make_cert(), scheme="cms") is None


def test_parse_x509_der_import_error_uses_stdlib(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "cryptography", None)
    assert cms_pkcs7._parse_x509_cryptography(make_cert(), scheme="cms") is (
        cms_pkcs7._CRYPTO_UNAVAILABLE
    )
    parsed = parse_x509_der(make_cert(), scheme="cms")
    assert parsed is not None and parsed[1].serial_number == "1234"


@pytest.mark.parametrize("exc_type", [ValueError, TypeError])
def test_parse_x509_der_no_stdlib_fallback_when_cryptography_rejects(
    monkeypatch: pytest.MonkeyPatch, exc_type: type[Exception],
) -> None:
    def reject(_der: bytes) -> object:
        raise exc_type("synthetic rejection")

    fake_x509 = types.ModuleType("cryptography.x509")
    setattr(fake_x509, "load_der_x509_certificate", reject)
    fake_pkg = types.ModuleType("cryptography")
    setattr(fake_pkg, "x509", fake_x509)
    monkeypatch.setitem(sys.modules, "cryptography", fake_pkg)
    monkeypatch.setitem(sys.modules, "cryptography.x509", fake_x509)
    stdlib_calls: list[bytes] = []

    def spy(cert_der: bytes, *, scheme: str) -> None:
        stdlib_calls.append(cert_der)

    monkeypatch.setattr(cms_pkcs7, "parse_x509_der_stdlib", spy)
    assert parse_x509_der(make_cert(), scheme="cms") is None
    assert stdlib_calls == []


# --- DER primitives ------------------------------------------------------------------------

def test_read_der_tlv_forms() -> None:
    long_value = b"\x00" * 200
    buf = memoryview(tlv(0x04, long_value))
    assert read_der_tlv(buf, 0, len(buf)) == (0x04, 3, 203, 203)
    multi = memoryview(b"\x9f\x81\x01\x01\xaa")
    assert read_der_tlv(multi, 0, len(multi)) == (0x9F8101, 4, 5, 5)
    high = memoryview(b"\x9f\x1f\x00")
    assert read_der_tlv(high, 0, len(high)) == (0x9F1F, 3, 3, 3)


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"\x30\x80\x00\x00", "der_indefinite_length"),
        (b"\x30\xff", "der_invalid_length"),
        (b"\x04\x81\x05" + b"\x00" * 5, "der_non_canonical_length"),
        (b"\x04\x82\x00\x90" + b"\x00" * 0x90, "der_non_canonical_length"),
        (b"\x04\x85\x01\x00\x00\x00\x00", "der_length_too_long"),
        (b"\x04\x05\x00", "der_truncated"),
        (b"\x1f\x81\x81\x81\x01\x00", "der_tag_too_long"),
        (b"\x1f\x80\x01\x00", "der_non_minimal_tag"),
        (b"\x1f\x05\x00", "der_non_minimal_tag"),
        (b"\x9f\x1e\x00", "der_non_minimal_tag"),
    ],
)
def test_read_der_tlv_rejects(raw: bytes, reason: str) -> None:
    with pytest.raises(DerError, match=reason):
        read_der_tlv(memoryview(raw), 0, len(raw))


def test_read_der_tlv_depth_cap() -> None:
    buf = memoryview(b"\x05\x00")
    with pytest.raises(DerError, match="der_depth_exceeded"):
        read_der_tlv(buf, 0, 2, depth=MAX_DER_DEPTH + 1)


def test_ber_scan_depth_capped() -> None:
    nested = b"\x05\x00"
    for _ in range(MAX_DER_DEPTH + 2):
        nested = ber(0x30, nested)
    with pytest.raises(DerError, match="der_depth_exceeded"):
        read_der_tlv(memoryview(nested), 0, len(nested), allow_ber=True)


def test_decode_oid() -> None:
    assert decode_oid(oid(OID_PKCS7_SIGNED_DATA)[2:]) == OID_PKCS7_SIGNED_DATA
    assert decode_oid(b"\x88\x37") == "2.999"
    for bad, reason in [(b"", "oid_empty"), (b"\x2a\x86", "oid_truncated"),
                        (b"\x2a\x80\x01", "oid_non_minimal"), (b"\x01" * 65, "oid_too_long")]:
        with pytest.raises(DerError, match=reason):
            decode_oid(bad)


# --- CMS adversarial inputs ----------------------------------------------------------------

def test_empty_and_oversized(monkeypatch: pytest.MonkeyPatch) -> None:
    assert parse_cms_signed_data(b"", scheme="cms").errors == ("cms_empty",)
    blob = content_info(signed_data(tlv(0x04, PAYLOAD)))
    monkeypatch.setattr(cms_pkcs7, "MAX_CMS_BYTES", len(blob) - 1)
    res = parse_cms_signed_data(blob, scheme="cms")
    assert not res.ok and res.errors == ("cms_too_large",)
    assert res.encap_content is None and res.certificates == ()


def test_truncated_and_indefinite() -> None:
    blob = content_info(signed_data(tlv(0x04, PAYLOAD)))
    for cut in (1, 5, len(blob) // 2, len(blob) - 1):
        res = parse_cms_signed_data(blob[:cut], scheme="cms")
        assert not res.ok and res.encap_content is None
    ber_blob = b"\x30\x80" + oid(OID_PKCS7_SIGNED_DATA) + b"\xa0\x80\x00\x00\x00\x00"
    assert parse_cms_signed_data(ber_blob, scheme="cms").errors == ("der_indefinite_length",)


def test_deep_nesting_rejected() -> None:
    nested = tlv(0x04, PAYLOAD)
    for _ in range(MAX_DER_DEPTH + 2):
        nested = tlv(0x24, nested)
    res = parse_cms_signed_data(content_info(signed_data(nested)), scheme="cms")
    assert res.errors == ("der_depth_exceeded",)


def test_wrong_outer_oid_and_non_minimal_oid() -> None:
    sd = signed_data(tlv(0x04, PAYLOAD))
    assert parse_cms_signed_data(content_info(sd, outer_oid=OID_PKCS7_DATA), scheme="cms").errors \
        == ("cms_not_signed_data",)
    bad_oid = tlv(0x06, b"\x2a\x80\x86\x48")
    res = parse_cms_signed_data(seq(bad_oid, tlv(0xA0, sd)), scheme="cms")
    assert res.errors == ("oid_non_minimal",)


def test_trailing_garbage_and_excess_padding_rejected() -> None:
    blob = content_info(signed_data(tlv(0x04, PAYLOAD)))
    forged = blob + b"<plist><dict><key>PayloadType</key></dict></plist>"
    assert parse_cms_signed_data(forged, scheme="cms").errors == ("cms_trailing_garbage",)
    assert parse_cms_signed_data(blob + b"\x00" * 17, scheme="cms").errors == (
        "cms_trailing_garbage",
    )
    assert parse_cms_signed_data(blob + b"\x00" * 15 + b"\x01", scheme="cms").errors == (
        "cms_trailing_garbage",
    )


def test_large_trailing_region_rejected_without_copy(monkeypatch: pytest.MonkeyPatch) -> None:
    blob = content_info(signed_data(tlv(0x04, PAYLOAD))) + b"\x00" * (1024 * 1024)

    def no_copy(*_a: object, **_k: object) -> bool:
        raise AssertionError("trailing region must be rejected by length first")

    monkeypatch.setattr("builtins.all", no_copy)
    res = parse_cms_signed_data(blob, scheme="cms")
    assert res.errors == ("cms_trailing_garbage",)


def test_plist_inside_certificate_not_returned_as_content() -> None:
    forged = name((CN, 0x0C, b"<plist><dict><key>PayloadType</key></dict></plist>"))
    cert = make_cert(forged)
    res = parse_cms_signed_data(content_info(signed_data(None, certs=[cert])), scheme="cms")
    assert res.ok and res.encap_content is None
    assert len(res.certificates) == 1


def test_unexpected_econtent_tag_rejected() -> None:
    res = parse_cms_signed_data(content_info(signed_data(tlv(0x02, b"\x01"))), scheme="cms")
    assert res.errors == ("cms_bad_econtent",)


def test_cms_module_imports_stay_lean() -> None:
    import ast
    from pathlib import Path

    tree = ast.parse(Path(str(cms_pkcs7.__file__)).read_text(encoding="utf-8"))
    roots = {
        alias.name.split(".")[0]
        for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names
    } | {
        (node.module or "").split(".")[0]
        for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
    }
    assert not roots & {"androguard", "requests", "marshal", "pickle"}
