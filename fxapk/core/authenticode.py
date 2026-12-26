"""Authenticode signature check for one PE image (offline, no chain or revocation trust).

``verified`` means the leaf certificate's key really signed this file's image digest:
the SignerInfo signature over ``signedAttrs`` checks out, ``messageDigest`` matches the
``SpcIndirectDataContent`` and the latter's digest matches the PE image. It says nothing
about who owns the key, whether the chain reaches a trusted root, or revocation. Anything
that cannot be checked is ``unverified:<reason>``; a grafted certificate fails here.

Image digest layout follows the Authenticode PE specification: headers without CheckSum and
the Certificate Table entry, sections in file order, trailing data without the certificate table.
"""

# https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#process-for-generating-the-authenticode-pe-image-hash  leak-scan: allow 外部规范链接

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

from fxapk.core import cms_pkcs7

VERIFIED = "verified"

_DIGESTS = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
_RSA_SIGNATURES = {
    "1.2.840.113549.1.1.1": None,  # rsaEncryption: hash taken from the SignerInfo digest
    "1.2.840.113549.1.1.5": "sha1",
    "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384",
    "1.2.840.113549.1.1.13": "sha512",
}
_ECDSA_SIGNATURES = {
    "1.2.840.10045.2.1": None,  # id-ecPublicKey
    "1.2.840.10045.4.1": "sha1",
    "1.2.840.10045.4.3.2": "sha256",
    "1.2.840.10045.4.3.3": "sha384",
    "1.2.840.10045.4.3.4": "sha512",
}
_OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
_MAX_ATTRS = 64


@dataclass(frozen=True)
class ImageLayout:
    """File offsets the Authenticode image digest skips or orders by."""

    checksum_offset: int
    cert_dir_offset: int
    size_of_headers: int
    #: ``(raw_offset, raw_size)`` of every section with raw data, in header order.
    sections: Sequence[tuple[int, int]]
    #: ``(start, end)`` of the attribute certificate table.
    security: tuple[int, int]


def image_digest(buf: bytes, layout: ImageLayout, hash_name: str) -> bytes | None:
    """Authenticode digest of ``buf``; ``None`` when the layout cannot be hashed faithfully."""
    n = len(buf)
    sec_lo, sec_hi = layout.security
    headers_end = layout.size_of_headers
    if not (
        0 < layout.checksum_offset
        and layout.checksum_offset + 4 <= layout.cert_dir_offset
        and layout.cert_dir_offset + 8 <= headers_end <= n
        and 0 < sec_lo <= sec_hi <= n
    ):
        return None
    h = hashlib.new(hash_name)
    h.update(buf[:layout.checksum_offset])
    h.update(buf[layout.checksum_offset + 4:layout.cert_dir_offset])
    h.update(buf[layout.cert_dir_offset + 8:headers_end])
    end = headers_end
    for raw_off, raw_size in sorted((o, s) for o, s in layout.sections if s):
        if raw_off != end or raw_off + raw_size > n or raw_off + raw_size > sec_lo:
            return None
        h.update(buf[raw_off:raw_off + raw_size])
        end = raw_off + raw_size
    if end > sec_lo:
        return None
    h.update(buf[end:sec_lo])
    h.update(buf[sec_hi:])
    return h.digest()


def _tlv(buf: memoryview, start: int, end: int) -> tuple[int, int, int, int]:
    return cms_pkcs7.read_der_tlv(buf, start, end, depth=0, allow_ber=False)


def _spc_digest(encap: bytes) -> tuple[str, bytes, bytes] | None:
    """``(digest name, image digest, SEQUENCE body)`` from ``SpcIndirectDataContent``."""
    view = memoryview(encap)
    tag, start, end, nxt = _tlv(view, 0, len(view))
    if tag != 0x30 or nxt != len(view):
        return None
    after_attr = _tlv(view, start, end)[3]
    tag2, s2, e2, after_digest = _tlv(view, after_attr, end)
    if tag2 != 0x30 or after_digest != end:
        return None
    alg_tag, alg_start, alg_end, digest_pos = _tlv(view, s2, e2)
    oid_tag, oid_start, oid_end, _ = _tlv(view, alg_start, alg_end)
    dig_tag, dig_start, dig_end, _ = _tlv(view, digest_pos, e2)
    if alg_tag != 0x30 or oid_tag != 0x06 or dig_tag != 0x04:
        return None
    name = _DIGESTS.get(cms_pkcs7.decode_oid(bytes(view[oid_start:oid_end])))
    if name is None:
        return None
    return name, bytes(view[dig_start:dig_end]), bytes(view[start:end])


def _signed_attr_values(signed_attrs: bytes) -> dict[str, list[tuple[int, bytes]]]:
    view = memoryview(signed_attrs)
    tag, start, end, nxt = _tlv(view, 0, len(view))
    if tag != 0x31 or nxt != len(view):
        raise cms_pkcs7.DerError("signed_attrs_not_set")
    out: dict[str, list[tuple[int, bytes]]] = {}
    pos = start
    while pos < end:
        if len(out) >= _MAX_ATTRS:
            raise cms_pkcs7.DerError("signed_attrs_too_many")
        a_tag, a_start, a_end, pos = _tlv(view, pos, end)
        oid_tag, oid_start, oid_end, values_pos = _tlv(view, a_start, a_end)
        set_tag, v_start, v_end, _ = _tlv(view, values_pos, a_end)
        if a_tag != 0x30 or oid_tag != 0x06 or set_tag != 0x31:
            raise cms_pkcs7.DerError("signed_attr_malformed")
        oid = cms_pkcs7.decode_oid(bytes(view[oid_start:oid_end]))
        if oid in out:
            raise cms_pkcs7.DerError("signed_attr_duplicate")
        values: list[tuple[int, bytes]] = []
        vpos = v_start
        while vpos < v_end:
            val_tag, val_start, val_end, vpos = _tlv(view, vpos, v_end)
            values.append((val_tag, bytes(view[val_start:val_end])))
        out[oid] = values
    return out


def _check_signature(
    record: cms_pkcs7.CmsSignerRecord, cert_der: bytes, signed_attrs: bytes, signer_hash: str
) -> str:
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    except ImportError:
        return "unverified:crypto_unavailable"
    try:
        key = x509.load_der_x509_certificate(cert_der).public_key()
    except (ValueError, UnsupportedAlgorithm):
        return "unverified:signer_cert_unparseable"
    algorithms = {"sha1": hashes.SHA1, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
    try:
        if isinstance(key, rsa.RSAPublicKey) and record.signature_oid in _RSA_SIGNATURES:
            hash_name = _RSA_SIGNATURES[record.signature_oid] or signer_hash
            key.verify(record.signature, signed_attrs, padding.PKCS1v15(), algorithms[hash_name]())
        elif isinstance(key, ec.EllipticCurvePublicKey) and record.signature_oid in _ECDSA_SIGNATURES:
            hash_name = _ECDSA_SIGNATURES[record.signature_oid] or signer_hash
            key.verify(record.signature, signed_attrs, ec.ECDSA(algorithms[hash_name]()))
        else:
            return "unverified:unsupported_signature"
    except (InvalidSignature, UnsupportedAlgorithm, ValueError):
        return "unverified:signature_invalid"
    return VERIFIED


def verify(buf: bytes, layout: ImageLayout, cms: cms_pkcs7.CmsParseResult) -> str:
    """Check the single SignerInfo of one ``WIN_CERTIFICATE`` against ``buf``."""
    if len(cms.signer_records) != 1 or cms.encap_content is None:
        return "unverified:signer_count"
    record = cms.signer_records[0]
    cert_der, signed_attrs = record.cert_der, record.signed_attrs
    if cert_der is None:
        return "unverified:signer_cert_missing"
    if signed_attrs is None:
        return "unverified:signed_attrs_missing"
    signer_hash = _DIGESTS.get(record.digest_oid)
    if signer_hash is None:
        return "unverified:unsupported_digest"
    try:
        spc = _spc_digest(cms.encap_content)
        attrs = _signed_attr_values(signed_attrs)
    except cms_pkcs7.DerError:
        return "unverified:structure_malformed"
    if spc is None:
        return "unverified:unsupported_digest"
    image_hash, expected_image, spc_body = spc
    message_digest = attrs.get(_OID_MESSAGE_DIGEST) or []
    content_type = attrs.get(_OID_CONTENT_TYPE) or []
    if (
        len(message_digest) != 1 or message_digest[0][0] != 0x04
        or len(content_type) != 1 or content_type[0][0] != 0x06
    ):
        return "unverified:signed_attrs_malformed"
    try:
        content_oid = cms_pkcs7.decode_oid(content_type[0][1])
    except cms_pkcs7.DerError:
        return "unverified:signed_attrs_malformed"
    if content_oid != cms_pkcs7.OID_SPC_INDIRECT_DATA:
        return "unverified:content_type_mismatch"
    if hashlib.new(signer_hash, spc_body).digest() != message_digest[0][1]:
        return "unverified:message_digest_mismatch"
    actual_image = image_digest(buf, layout, image_hash)
    if actual_image is None:
        return "unverified:layout_unsupported"
    if actual_image != expected_image:
        return "unverified:image_digest_mismatch"
    return _check_signature(record, cert_der, signed_attrs, signer_hash)
