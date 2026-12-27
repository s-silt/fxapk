"""C4e：Authenticode 验签（合成 PE + 合成密钥；摘要用独立的线性排除法计算）。"""

from __future__ import annotations

import datetime
import hashlib
import struct
from typing import Any

import pytest

pytest.importorskip("cryptography")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from fxapk.core.pe_static import SPC_INDIRECT_DATA_OID, parse_pe
from tests.test_macho_static import oid, seq, tlv
from tests.test_pe_static import TEXT_CHARS, S, build_pe, win_cert

_SHA256 = seq(oid("2.16.840.1.101.3.4.2.1"), tlv(0x05, b""))
_KEYS = {
    "rsa": lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
    "ec": lambda: ec.generate_private_key(ec.SECP256R1()),
}


def _self_signed(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Signer")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(0x5EED).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _issuer_serial(cert_der: bytes) -> bytes:
    cert = x509.load_der_x509_certificate(cert_der)
    serial = cert.serial_number.to_bytes((cert.serial_number.bit_length() + 8) // 8, "big")
    return seq(cert.issuer.public_bytes(), tlv(0x02, serial))


def _pe(text: bytes = b"\x48\x31\xc0\xc3", cms: bytes = b"\x00" * 16) -> bytes:
    return build_pe([S(b".text", 0x1000, text, TEXT_CHARS)], overlay=b"OVLY" * 4, win_certs=win_cert(cms))


def _linear_digest(pe: bytes) -> bytes:
    """独立实现：整份文件去掉 CheckSum、证书表目录项与证书表本身。"""
    opt = struct.unpack_from("<I", pe, 0x3C)[0] + 24
    certdir = opt + 112 + 8 * 4
    sec_off, sec_size = struct.unpack_from("<II", pe, certdir)
    parts = pe[:opt + 64] + pe[opt + 68:certdir] + pe[certdir + 8:sec_off] + pe[sec_off + sec_size:]
    return hashlib.sha256(parts).digest()


def _cms(
    image_digest: bytes,
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    cert_der: bytes,
    *,
    message_digest: bytes | None = None,
    signed_attrs: bool = True,
    flip_signature: bool = False,
    content_type_value: bytes | None = None,
) -> bytes:
    spc_body = seq(oid("1.3.6.1.4.1.311.2.1.15"), seq()) + seq(_SHA256, tlv(0x04, image_digest))
    spc = tlv(0x30, spc_body)
    content_type = oid(SPC_INDIRECT_DATA_OID) if content_type_value is None else content_type_value
    attrs = seq(oid("1.2.840.113549.1.9.3"), tlv(0x31, content_type)) + seq(
        oid("1.2.840.113549.1.9.4"),
        tlv(0x31, tlv(0x04, message_digest or hashlib.sha256(spc_body).digest())),
    )
    to_sign = tlv(0x31, attrs)
    if isinstance(key, rsa.RSAPrivateKey):
        sig_alg = seq(oid("1.2.840.113549.1.1.1"), tlv(0x05, b""))
        signature = key.sign(to_sign, padding.PKCS1v15(), hashes.SHA256())
    else:
        sig_alg = seq(oid("1.2.840.10045.4.3.2"))
        signature = key.sign(to_sign, ec.ECDSA(hashes.SHA256()))
    if flip_signature:
        signature = signature[:-1] + bytes([signature[-1] ^ 1])
    signer = seq(
        tlv(0x02, b"\x01"), _issuer_serial(cert_der), _SHA256,
        *((tlv(0xA0, attrs),) if signed_attrs else ()),
        sig_alg, tlv(0x04, signature),
    )
    signed_data = seq(
        tlv(0x02, b"\x01"), tlv(0x31, _SHA256), seq(oid(SPC_INDIRECT_DATA_OID), tlv(0xA0, spc)),
        tlv(0xA0, cert_der), tlv(0x31, signer),
    )
    return seq(oid("1.2.840.113549.1.7.2"), tlv(0xA0, signed_data))


def _signed_pe(kind: str = "rsa", **cms_kwargs: object) -> tuple[bytes, bytes, bytes]:
    key = _KEYS[kind]()
    cert_der = _self_signed(key)
    digest = _linear_digest(_pe())
    pe = _pe(cms=_cms(digest, key, cert_der, **cms_kwargs))  # type: ignore[arg-type]
    assert _linear_digest(pe) == digest
    return pe, cert_der, digest


@pytest.mark.parametrize("kind", ["rsa", "ec"])
def test_valid_signature_is_verified_with_leaf_hash(kind: str) -> None:
    pe, cert_der, _ = _signed_pe(kind)
    res = parse_pe(pe)
    assert res.authenticode_status == "cms_envelope_unverified"
    assert res.authenticode_verification == "verified"
    assert res.authenticode_verified_signer_sha256 == hashlib.sha256(cert_der).hexdigest()
    assert res.summary()["authenticode_verification"] == "verified"


def test_checksum_field_is_outside_the_digest() -> None:
    pe = bytearray(_signed_pe()[0])
    opt = struct.unpack_from("<I", pe, 0x3C)[0] + 24
    struct.pack_into("<I", pe, opt + 64, 0xDEADBEEF)
    assert parse_pe(bytes(pe)).authenticode_verification == "verified"


def test_grafted_signature_fails_on_another_image() -> None:
    donor = _signed_pe()[0]
    sec_off, sec_size = struct.unpack_from("<II", donor, struct.unpack_from("<I", donor, 0x3C)[0] + 24 + 112 + 32)
    blob = donor[sec_off + 8:sec_off + sec_size]
    n_len = blob[1] & 0x7F if blob[1] & 0x80 else 0
    grafted_cms = blob[:2 + n_len + (int.from_bytes(blob[2:2 + n_len], "big") if n_len else blob[1])]
    victim = _pe(text=b"\x90\x90\xc3", cms=grafted_cms)
    res = parse_pe(victim)
    assert res.authenticode_verification == "unverified:image_digest_mismatch"
    assert res.authenticode_verified_signer_sha256 == ""


@pytest.mark.parametrize(("kwargs", "reason"), [
    ({"flip_signature": True}, "unverified:signature_invalid"),
    ({"kind": "ec", "flip_signature": True}, "unverified:signature_invalid"),
    ({"message_digest": b"\x00" * 32}, "unverified:message_digest_mismatch"),
    ({"signed_attrs": False}, "unverified:signed_attrs_missing"),
    ({"content_type_value": tlv(0x06, b"")}, "unverified:signed_attrs_malformed"),
    ({"content_type_value": tlv(0x06, b"\x80")}, "unverified:signed_attrs_malformed"),
    ({"content_type_value": tlv(0x04, b"\x01")}, "unverified:signed_attrs_malformed"),
    ({"content_type_value": oid("1.2.840.113549.1.7.1")}, "unverified:content_type_mismatch"),
])
def test_broken_signer_info_is_not_verified(kwargs: dict[str, Any], reason: str) -> None:
    res = parse_pe(_signed_pe(**kwargs)[0])
    assert res.authenticode_verification == reason
    assert res.authenticode_verified_signer_sha256 == ""


def test_tampered_section_breaks_image_digest() -> None:
    pe = bytearray(_signed_pe()[0])
    pe[0x400] ^= 0xFF
    assert parse_pe(bytes(pe)).authenticode_verification == "unverified:image_digest_mismatch"


def test_unsigned_image_has_no_verification() -> None:
    res = parse_pe(build_pe([S(b".text", 0x1000, b"\xc3", TEXT_CHARS)]))
    assert res.authenticode_verification == "" and res.authenticode_verified_signer_sha256 == ""


@pytest.mark.parametrize("tamper", [False, True])
def test_signed_exe_reaches_corpus_anchor_only_when_verified(tmp_path, tamper: bool) -> None:
    from fxapk.core import corpus, pipeline, windows_loader
    from fxapk.core.models import AnalysisConfig
    from fxapk.core.sample_intake import KIND_WINDOWS_PE
    from fxapk.report import json as report_json

    pe, cert_der, _ = _signed_pe()
    if tamper:
        pe = pe[:0x400] + bytes([pe[0x400] ^ 0xFF]) + pe[0x401:]
    exe = tmp_path / "sample.exe"
    exe.write_bytes(pe)
    cfg = AnalysisConfig(online=False)
    report = pipeline.run(windows_loader.load_windows_sample(exe, cfg, KIND_WINDOWS_PE), cfg)
    win = report.meta["windows_pe"]
    signer = hashlib.sha256(cert_der).hexdigest()
    anchors = corpus.manifest_entry(report_json.to_dict(report)).get("platform_anchors")
    if tamper:
        assert win["authenticode_verification"] == "unverified:image_digest_mismatch"
        assert anchors == [{"kind": "authenticode_signer", "value": signer, "weak_reason": "authenticode_unverified"}]
    else:
        assert win["authenticode_verified_signer_sha256"] == signer
        assert anchors == [{"kind": "authenticode_signer", "value": signer}]


def test_section_gap_fails_closed() -> None:
    from fxapk.core.authenticode import ImageLayout, image_digest

    buf = bytes(0x2000)
    layout = ImageLayout(checksum_offset=0xD8, cert_dir_offset=0x128, size_of_headers=0x400,
                         sections=[(0x600, 0x200)], security=(0x1800, 0x2000))
    assert image_digest(buf, layout, "sha256") is None
    contiguous = ImageLayout(checksum_offset=0xD8, cert_dir_offset=0x128, size_of_headers=0x400,
                             sections=[(0x400, 0x200)], security=(0x1800, 0x2000))
    assert image_digest(buf, contiguous, "sha256") is not None


def test_unsupported_key_algorithm_is_unverified_not_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.exceptions import UnsupportedAlgorithm

    from fxapk.core import authenticode
    from fxapk.core.cms_pkcs7 import CmsSignerRecord

    class _Cert:
        def public_key(self) -> None:
            raise UnsupportedAlgorithm("synthetic")

    monkeypatch.setattr(x509, "load_der_x509_certificate", lambda _der: _Cert())
    record = CmsSignerRecord("2.16.840.1.101.3.4.2.1", b"\x31\x00", "1.2.840.113549.1.1.1", b"\x00", b"\x30\x00")
    assert authenticode._check_signature(record, b"\x30\x00", b"\x31\x00", "sha256") == (  # pyright: ignore[reportPrivateUsage]
        "unverified:signer_cert_unparseable"
    )


def test_certificate_table_trailing_bytes_are_not_verified() -> None:
    pe = bytearray(_signed_pe()[0])
    certdir = struct.unpack_from("<I", pe, 0x3C)[0] + 24 + 112 + 8 * 4
    off, size = struct.unpack_from("<II", pe, certdir)
    struct.pack_into("<II", pe, certdir, off, size + 4)
    res = parse_pe(bytes(pe) + b"\x00" * 4)
    assert "win_certificate_trailing_bytes" in res.warnings and "win_certificate_bad_length" not in res.warnings
    assert res.authenticode_verification == "unverified:multiple_or_invalid_entries"
