"""Bounded, pure-stdlib CMS / PKCS#7 SignedData and X.509 parsing.

Used by the multi-platform intake (iOS provisioning profiles, signed ``.mobileconfig``,
Authenticode ``WIN_CERTIFICATE`` blobs). The parser is strict DER by default: indefinite
lengths, non-canonical lengths and tags, oversized tags and excessive nesting are rejected
fail-closed. ``allow_ber=True`` structurally accepts BER indefinite lengths on constructed
CMS envelopes (Apple's default profile encoding); embedded X.509 certificates are always
parsed as strict DER. Every TLV walk shares one node budget so dense or deeply nested input
cannot exhaust CPU or memory. ``cryptography`` is an optional accelerator only; the stdlib
DER fallback is complete so a minimal ``pip install fxapk`` keeps working. Nothing here
verifies signatures: the result is structure and certificate identity, never a trust verdict.
"""

from __future__ import annotations

import enum
import hashlib
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator

from fxapk.core.models import CertInfo

logger = logging.getLogger(__name__)

MAX_CMS_BYTES = 16 * 1024 * 1024
# Dual-signed Microsoft Authenticode blobs (spcNestedSignature + RFC 3161 timestamp inside
# SignerInfo unauthenticatedAttributes) routinely nest ~30-36 levels deep; still bounded by MAX_DER_NODES.
MAX_DER_DEPTH = 48
MAX_DER_NODES = 16_384
MAX_CMS_CERTS = 64
MAX_OID_BYTES = 64
MAX_SERIAL_BYTES = 32
MAX_RDNS = 64
MAX_RDN_ATTRS = 16
MAX_DN_VALUE_BYTES = 2048
#: Authenticode WIN_CERTIFICATE pads bCertificate to 8-byte alignment with zero bytes.
MAX_TRAILING_ZERO_PADDING = 16
MAX_OCTET_CHUNKS = 4096

OID_PKCS7_DATA = "1.2.840.113549.1.7.1"
OID_PKCS7_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"

_TAG_INTEGER = 0x02
_TAG_BIT_STRING = 0x03
_TAG_OCTET_STRING = 0x04
_TAG_OID = 0x06
_TAG_SEQUENCE = 0x30
_TAG_SET = 0x31
_TAG_CONSTRUCTED_OCTET_STRING = 0x24
_TAG_CTX0 = 0xA0
_TAG_CTX1 = 0xA1
_TAG_UTC_TIME = 0x17
_TAG_GENERALIZED_TIME = 0x18
#: Optional TBSCertificate trailers: issuerUniqueID, subjectUniqueID, extensions.
_TBS_OPTIONAL_TAGS = (0x81, 0x82, 0xA3)

_UTC_TIME_RE = re.compile(r"[0-9]{10}(?:[0-9]{2})?")
_GENERALIZED_TIME_RE = re.compile(r"([0-9]{14})(?:\.[0-9]{1,9})?")

#: RDN attribute short names, aligned with cryptography's RFC 4514 output plus overrides.
_RDN_NAMES: dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "STREET",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber",
    "2.5.4.15": "businessCategory",
    "0.9.2342.19200300.100.1.1": "UID",
    "0.9.2342.19200300.100.1.25": "DC",
    "1.2.840.113549.1.9.1": "emailAddress",
    "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
}
#: Attribute names cryptography does not emit by default; passed as rfc4514 overrides.
_CRYPTO_NAME_OVERRIDES = ("2.5.4.5", "2.5.4.15", "1.2.840.113549.1.9.1", "1.3.6.1.4.1.311.60.2.1.3")

#: ``(tag, tlv_start, value_start, value_end, next_offset)``. For BER indefinite lengths
#: ``value_end`` is the start of the End-Of-Contents marker and ``next_offset`` follows it.
_Tlv = tuple[int, int, int, int, int]


class DerError(ValueError):
    """Malformed, truncated or out-of-budget DER input."""


class _Sentinel(enum.Enum):
    CRYPTO_UNAVAILABLE = "crypto_unavailable"


#: Returned by the cryptography path only when the library cannot be imported.
_CRYPTO_UNAVAILABLE = _Sentinel.CRYPTO_UNAVAILABLE


@dataclass(frozen=True)
class ParsedCertDetail:
    sha256: str
    serial_number: str
    subject: str
    issuer: str
    not_before: str
    not_after: str
    is_self_issued: bool
    der_len: int
    is_ca: bool | None = None

    @property
    def der_sha256(self) -> str:
        return self.sha256


@dataclass(frozen=True)
class CmsSignerRecord:
    """Raw SignerInfo fields needed to check the signature; parsing never verifies them."""

    digest_oid: str
    #: DER of ``signedAttrs`` re-tagged as ``SET OF`` (the bytes the signature covers), if present.
    signed_attrs: bytes | None
    signature_oid: str
    signature: bytes
    #: DER of the certificate matched to ``sid``; ``None`` when absent or ambiguous.
    cert_der: bytes | None


@dataclass(frozen=True)
class CmsParseResult:
    content_type_oid: str
    encap_content: bytes | None
    certificates: tuple[CertInfo, ...]
    cert_details: tuple[ParsedCertDetail, ...]
    #: Fatal problems; when non-empty nothing else in the result is trustworthy.
    errors: tuple[str, ...] = ()
    #: Non-fatal anomalies (unparseable certificate, certificate cap reached, ...).
    warnings: tuple[str, ...] = ()
    #: Count of parsed SignerInfo entries in ``signerInfos``.
    signer_count: int = 0
    #: Subset of ``certificates`` matched to ``SignerInfo.sid`` (order-independent of cert set).
    signer_certificates: tuple[CertInfo, ...] = ()
    signer_cert_details: tuple[ParsedCertDetail, ...] = ()
    #: One entry per parsed SignerInfo, in ``signerInfos`` order.
    signer_records: tuple[CmsSignerRecord, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.errors


def _spend(budget: list[int]) -> None:
    budget[0] += 1
    if budget[0] > MAX_DER_NODES:
        raise DerError("der_node_budget_exceeded")


def read_der_tlv(
    buf: memoryview,
    offset: int,
    end: int,
    *,
    depth: int = 0,
    allow_ber: bool = False,
    budget: list[int] | None = None,
) -> tuple[int, int, int, int]:
    """Read one TLV; return ``(tag, value_start, value_end, next_offset)``.

    With ``allow_ber`` a constructed TLV may use the indefinite length form: its children are
    scanned (bounded by ``end``, depth and ``budget``) up to the End-Of-Contents marker;
    ``value_end`` is the marker's offset and ``next_offset`` the byte after it.
    """
    if depth > MAX_DER_DEPTH:
        raise DerError("der_depth_exceeded")
    if offset < 0 or end > len(buf) or offset >= end:
        raise DerError("der_truncated")
    first_tag = buf[offset]
    tag = first_tag
    pos = offset + 1
    if first_tag & 0x1F == 0x1F:
        tag_bytes = 1
        number = 0
        while True:
            if pos >= end:
                raise DerError("der_truncated")
            byte = buf[pos]
            if tag_bytes == 1 and byte == 0x80:
                raise DerError("der_non_minimal_tag")
            tag = (tag << 8) | byte
            number = (number << 7) | (byte & 0x7F)
            pos += 1
            tag_bytes += 1
            if tag_bytes > 4:
                raise DerError("der_tag_too_long")
            if not byte & 0x80:
                break
        if number <= 30:  # X.690 high-tag-number rule: low tag numbers must use the single-byte form.
            raise DerError("der_non_minimal_tag")
    if pos >= end:
        raise DerError("der_truncated")
    first = buf[pos]
    pos += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        if not allow_ber or not first_tag & 0x20:
            raise DerError("der_indefinite_length")
        return _scan_indefinite(buf, tag, pos, end, depth, budget if budget is not None else [0])
    elif first == 0xFF:
        raise DerError("der_invalid_length")
    else:
        count = first & 0x7F
        if count > 4:
            raise DerError("der_length_too_long")
        if pos + count > end:
            raise DerError("der_truncated")
        if buf[pos] == 0:
            raise DerError("der_non_canonical_length")
        length = int.from_bytes(buf[pos:pos + count], "big")
        if length < 0x80:
            raise DerError("der_non_canonical_length")
        pos += count
    value_end = pos + length
    if value_end > end:
        raise DerError("der_truncated")
    return tag, pos, value_end, value_end


def _scan_indefinite(
    buf: memoryview, tag: int, value_start: int, end: int, depth: int, budget: list[int]
) -> tuple[int, int, int, int]:
    pos = value_start
    while True:
        if pos + 2 > end:
            raise DerError("der_truncated")
        if buf[pos] == 0:
            if buf[pos + 1] != 0:
                raise DerError("der_bad_end_of_contents")
            return tag, value_start, pos, pos + 2
        _spend(budget)
        _t, _vs, _ve, pos = read_der_tlv(
            buf, pos, end, depth=depth + 1, allow_ber=True, budget=budget
        )


def _iter_children(
    buf: memoryview,
    start: int,
    end: int,
    depth: int,
    *,
    budget: list[int],
    max_items: int | None = None,
    allow_ber: bool = False,
) -> Iterator[_Tlv]:
    """Lazily yield the TLVs inside ``[start, end)``; every node is charged to ``budget``."""
    pos = start
    count = 0
    while pos < end:
        count += 1
        if max_items is not None and count > max_items:
            raise DerError("der_too_many_items")
        _spend(budget)
        tag, v_start, v_end, nxt = read_der_tlv(
            buf, pos, end, depth=depth, allow_ber=allow_ber, budget=budget
        )
        yield tag, pos, v_start, v_end, nxt
        pos = nxt


def _children(
    buf: memoryview,
    start: int,
    end: int,
    depth: int,
    *,
    max_items: int,
    budget: list[int],
    allow_ber: bool = False,
) -> list[_Tlv]:
    return list(
        _iter_children(
            buf, start, end, depth, budget=budget, max_items=max_items, allow_ber=allow_ber
        )
    )


def _validate_algorithm_identifier(
    buf: memoryview,
    tlv: _Tlv,
    depth: int,
    *,
    budget: list[int],
    allow_ber: bool,
    err_code: str,
) -> None:
    if tlv[0] != _TAG_SEQUENCE:
        raise DerError(err_code)
    try:
        alg_kids = _children(
            buf, tlv[2], tlv[3], depth, max_items=2, budget=budget, allow_ber=allow_ber
        )
    except DerError as exc:
        raise DerError(err_code) from exc
    if not alg_kids or alg_kids[0][0] != _TAG_OID:
        raise DerError(err_code)
    decode_oid(bytes(buf[alg_kids[0][2]:alg_kids[0][3]]))


def decode_oid(raw: bytes) -> str:
    if not raw:
        raise DerError("oid_empty")
    if len(raw) > MAX_OID_BYTES:
        raise DerError("oid_too_long")
    if raw[-1] & 0x80:
        raise DerError("oid_truncated")
    arcs: list[int] = []
    value = 0
    fresh = True
    for byte in raw:
        if fresh and byte == 0x80:
            raise DerError("oid_non_minimal")
        value = (value << 7) | (byte & 0x7F)
        fresh = not byte & 0x80
        if fresh:
            arcs.append(value)
            value = 0
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(arc) for arc in head + arcs[1:])


def _leading_tag_byte(tag: int) -> int:
    while tag > 0xFF:
        tag >>= 8
    return tag


def _decode_string(tag: int, raw: bytes) -> str:
    if _leading_tag_byte(tag) & 0x20:
        raise DerError("x509_constructed_string")
    if len(raw) > MAX_DN_VALUE_BYTES:
        raise DerError("x509_dn_value_too_long")
    if tag == 0x14:
        return raw.decode("latin-1")
    if tag == 0x03:
        return raw.hex()
    try:
        if tag == 0x1E:
            return raw.decode("utf-16-be", errors="strict")
        if tag == 0x1C:
            return raw.decode("utf-32-be", errors="strict")
        if tag in (0x13, 0x16, 0x12, 0x1A):
            return raw.decode("ascii", errors="strict")
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise DerError("x509_bad_dn_string") from exc


def _escape_dn_value(val: str) -> str:
    if not val:
        return ""
    if val == " ":
        return "\\ "
    for char in ("\\", '"', "+", ",", ";", "<", ">"):
        val = val.replace(char, "\\" + char)
    val = val.replace("\0", "\\00")
    lead = "\\" if val[0] in ("#", " ") else ""
    if val[-1] == " ":
        val = val[:-1] + "\\ "
    return lead + val


def _parse_name(
    buf: memoryview, start: int, end: int, depth: int, budget: list[int],
    *, allow_ber: bool = False,
) -> str:
    rdns: list[str] = []
    for tag, _tlv, r_start, r_end, _n in _iter_children(
        buf, start, end, depth, budget=budget, max_items=MAX_RDNS, allow_ber=allow_ber
    ):
        if tag != _TAG_SET:
            raise DerError("x509_bad_rdn")
        parts: list[str] = []
        for a_tag, _a, a_start, a_end, _an in _iter_children(
            buf, r_start, r_end, depth + 1, budget=budget, max_items=MAX_RDN_ATTRS,
            allow_ber=allow_ber,
        ):
            if a_tag != _TAG_SEQUENCE:
                raise DerError("x509_bad_attribute")
            pair = _children(
                buf, a_start, a_end, depth + 2, max_items=2, budget=budget, allow_ber=allow_ber
            )
            if len(pair) != 2 or pair[0][0] != _TAG_OID:
                raise DerError("x509_bad_attribute")
            oid = decode_oid(bytes(buf[pair[0][2]:pair[0][3]]))
            value = _decode_string(pair[1][0], bytes(buf[pair[1][2]:pair[1][3]]))
            parts.append(f"{_RDN_NAMES.get(oid, oid)}={_escape_dn_value(value)}")
        rdns.append("+".join(parts))
    return ",".join(reversed(rdns))


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _parse_time(tag: int, raw: bytes) -> str:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise DerError("x509_bad_time") from exc
    if not text.endswith("Z"):
        raise DerError("x509_time_not_utc")
    body = text[:-1]
    if tag == _TAG_UTC_TIME:
        if "." in body or not _UTC_TIME_RE.fullmatch(body):
            raise DerError("x509_bad_time")
        fmt = "%y%m%d%H%M%S" if len(body) == 12 else "%y%m%d%H%M"
    elif tag == _TAG_GENERALIZED_TIME:
        match = _GENERALIZED_TIME_RE.fullmatch(body)
        if match is None:
            raise DerError("x509_bad_time")
        body = match.group(1)
        fmt = "%Y%m%d%H%M%S"
    else:
        raise DerError("x509_bad_time_tag")
    try:
        parsed = datetime.strptime(body, fmt)
    except ValueError as exc:
        raise DerError("x509_bad_time") from exc
    if tag == _TAG_UTC_TIME:  # RFC 5280: YY >= 50 -> 19YY, else 20YY.
        year = parsed.year % 100
        parsed = parsed.replace(year=(1900 if year >= 50 else 2000) + year)
    return _iso_utc(parsed)


def _check_canonical_integer(raw: bytes | memoryview, reason: str) -> None:
    if len(raw) >= 2 and (
        (raw[0] == 0x00 and not raw[1] & 0x80) or (raw[0] == 0xFF and raw[1] & 0x80)
    ):
        raise DerError(reason)


def _check_algorithm_identifier(
    buf: memoryview, field: _Tlv, depth: int, budget: list[int]
) -> None:
    if field[0] != _TAG_SEQUENCE:
        raise DerError("x509_bad_algorithm")
    kids = _children(buf, field[2], field[3], depth, max_items=2, budget=budget)
    if not kids or kids[0][0] != _TAG_OID:
        raise DerError("x509_bad_algorithm")
    decode_oid(bytes(buf[kids[0][2]:kids[0][3]]))
    if (
        len(kids) == 2
        and (_leading_tag_byte(kids[1][0]) & 0x20) != 0
        and kids[1][2] < kids[1][3]
    ):
        _validate_der_subtree(
            buf, kids[1][2], kids[1][3], depth + 2, budget=budget, allow_ber=False
        )


def _check_bit_string(buf: memoryview, field: _Tlv, reason: str) -> None:
    if field[0] != _TAG_BIT_STRING or field[3] - field[2] < 2 or buf[field[2]] > 7:
        raise DerError(reason)


def _check_version(buf: memoryview, field: _Tlv, depth: int, budget: list[int]) -> None:
    kids = _children(buf, field[2], field[3], depth, max_items=1, budget=budget)
    if len(kids) != 1 or kids[0][0] != _TAG_INTEGER or not 1 <= kids[0][3] - kids[0][2] <= 4:
        raise DerError("x509_bad_version")
    raw = buf[kids[0][2]:kids[0][3]]
    _check_canonical_integer(raw, "x509_bad_version")
    if int.from_bytes(raw, "big", signed=True) not in {0, 1, 2}:
        raise DerError("x509_bad_version")


def _parse_serial(buf: memoryview, field: _Tlv) -> int:
    size = field[3] - field[2]
    if field[0] != _TAG_INTEGER or not 1 <= size <= MAX_SERIAL_BYTES:
        raise DerError("x509_bad_serial")
    raw = bytes(buf[field[2]:field[3]])
    _check_canonical_integer(raw, "x509_bad_serial")
    return int.from_bytes(raw, "big", signed=True)


def _check_spki(buf: memoryview, field: _Tlv, depth: int, budget: list[int]) -> None:
    if field[0] != _TAG_SEQUENCE:
        raise DerError("x509_bad_spki")
    kids = _children(buf, field[2], field[3], depth, max_items=2, budget=budget)
    if len(kids) != 2:
        raise DerError("x509_bad_spki")
    _check_algorithm_identifier(buf, kids[0], depth + 1, budget)
    _check_bit_string(buf, kids[1], "x509_bad_spki")


def _check_tbs_trailers(
    buf: memoryview, trailers: list[_Tlv], depth: int, budget: list[int]
) -> None:
    last = -1
    for field in trailers:
        if field[0] not in _TBS_OPTIONAL_TAGS:
            raise DerError("x509_bad_tbs_trailer")
        rank = _TBS_OPTIONAL_TAGS.index(field[0])
        if rank <= last:
            raise DerError("x509_bad_tbs_trailer")
        last = rank
        if field[0] == 0xA3:
            kids = _children(buf, field[2], field[3], depth, max_items=1, budget=budget)
            if len(kids) != 1 or kids[0][0] != _TAG_SEQUENCE:
                raise DerError("x509_bad_extensions")
            if kids[0][2] < kids[0][3]:
                _validate_der_subtree(
                    buf, kids[0][2], kids[0][3], depth + 2, budget=budget, allow_ber=False
                )


def _build(
    cert_der: bytes, scheme: str, *, subject: str, issuer: str, serial: int,
    not_before: str, not_after: str, is_ca: bool | None = None,
) -> tuple[CertInfo, ParsedCertDetail]:
    sha256 = hashlib.sha256(cert_der).hexdigest()
    lowered = f"{subject}\n{issuer}".lower()
    info = CertInfo(
        subject=subject, issuer=issuer, sha256=sha256, not_before=not_before,
        not_after=not_after, is_debug="android debug" in lowered,
        schemes=[scheme] if scheme else [],
    )
    detail = ParsedCertDetail(
        sha256=sha256, serial_number=format(serial, "x"),
        subject=subject, issuer=issuer, not_before=not_before, not_after=not_after,
        is_self_issued=bool(subject and subject == issuer), der_len=len(cert_der),
        is_ca=is_ca,
    )
    return info, detail


def parse_x509_der_stdlib(
    cert_der: bytes, *, scheme: str
) -> tuple[CertInfo, ParsedCertDetail] | None:
    """Pure-stdlib X.509 identity extraction; ``None`` when the DER is malformed."""
    budget = [0]
    try:
        buf = memoryview(cert_der)
        tag, c_start, c_end, nxt = read_der_tlv(buf, 0, len(buf), depth=0)
        if tag != _TAG_SEQUENCE or nxt != len(buf):
            raise DerError("x509_not_certificate")
        top = _children(buf, c_start, c_end, 1, max_items=3, budget=budget)
        if len(top) != 3:
            raise DerError("x509_not_certificate")
        tbs, sig_alg, sig_value = top
        if tbs[0] != _TAG_SEQUENCE:
            raise DerError("x509_bad_tbs")
        _check_algorithm_identifier(buf, sig_alg, 2, budget)
        _check_bit_string(buf, sig_value, "x509_bad_signature_value")
        fields = _children(buf, tbs[2], tbs[3], 2, max_items=10, budget=budget)
        if fields and fields[0][0] == _TAG_CTX0:
            _check_version(buf, fields[0], 3, budget)
            fields = fields[1:]
        if len(fields) < 6:
            raise DerError("x509_tbs_truncated")
        serial_f, sig_f, issuer_f, validity_f, subject_f, spki_f = fields[:6]
        serial = _parse_serial(buf, serial_f)
        _check_algorithm_identifier(buf, sig_f, 3, budget)
        if any(f[0] != _TAG_SEQUENCE for f in (issuer_f, validity_f, subject_f)):
            raise DerError("x509_bad_tbs_field")
        times = _children(buf, validity_f[2], validity_f[3], 3, max_items=2, budget=budget)
        if len(times) != 2:
            raise DerError("x509_bad_validity")
        not_before = _parse_time(times[0][0], bytes(buf[times[0][2]:times[0][3]]))
        not_after = _parse_time(times[1][0], bytes(buf[times[1][2]:times[1][3]]))
        issuer = _parse_name(buf, issuer_f[2], issuer_f[3], 3, budget)
        subject = _parse_name(buf, subject_f[2], subject_f[3], 3, budget)
        _check_spki(buf, spki_f, 3, budget)
        _check_tbs_trailers(buf, fields[6:], 3, budget)
        is_ca: bool | None = None
        for trailer in fields[6:]:
            if trailer[0] != 0xA3:
                continue
            ext_wrap = _children(buf, trailer[2], trailer[3], 3, max_items=1, budget=budget)
            if not ext_wrap or ext_wrap[0][0] != _TAG_SEQUENCE:
                break
            for ext_tag, _, e_start, e_end, _ in _iter_children(
                buf, ext_wrap[0][2], ext_wrap[0][3], 4, budget=budget, max_items=64
            ):
                if ext_tag != _TAG_SEQUENCE:
                    continue
                ekids = _children(buf, e_start, e_end, 5, max_items=3, budget=budget)
                if len(ekids) >= 2 and ekids[0][0] == _TAG_OID:
                    if decode_oid(bytes(buf[ekids[0][2]:ekids[0][3]])) == "2.5.29.19":
                        val_f = ekids[-1]
                        if val_f[0] == _TAG_OCTET_STRING:
                            bc_tag, bc_vs, bc_ve, bc_nxt = read_der_tlv(
                                buf, val_f[2], val_f[3], depth=6, budget=budget
                            )
                            if bc_tag == _TAG_SEQUENCE and bc_nxt == val_f[3]:
                                bc_kids = _children(buf, bc_vs, bc_ve, 7, max_items=2, budget=budget)
                                if bc_kids and bc_kids[0][0] == 0x01 and bc_kids[0][3] - bc_kids[0][2] == 1:
                                    is_ca = buf[bc_kids[0][2]] != 0
                                else:
                                    is_ca = False
                        break
    except DerError as exc:
        logger.debug("stdlib X.509 parse rejected certificate (%s)", exc)
        return None
    return _build(
        cert_der, scheme, subject=subject, issuer=issuer, serial=serial,
        not_before=not_before, not_after=not_after, is_ca=is_ca,
    )


def _cert_stdlib_ias_and_ski(
    cert_der: bytes,
) -> tuple[tuple[str, str] | None, bytes | None]:
    """Extract stdlib ``(issuer_dn_lower, serial_hex)`` and optional SKI (OID 2.5.29.14)."""
    budget = [0]
    try:
        buf = memoryview(cert_der)
        tag, c_start, c_end, nxt = read_der_tlv(buf, 0, len(buf), depth=0)
        if tag != _TAG_SEQUENCE or nxt != len(buf):
            return None, None
        tbs_tag, t_start, t_end, _ = read_der_tlv(buf, c_start, c_end, depth=1, budget=budget)
        if tbs_tag != _TAG_SEQUENCE:
            return None, None
        fields = _children(buf, t_start, t_end, 2, max_items=10, budget=budget)
        if fields and fields[0][0] == _TAG_CTX0:
            fields = fields[1:]
        if len(fields) < 6 or fields[2][0] != _TAG_SEQUENCE:
            return None, None
        serial = _parse_serial(buf, fields[0])
        issuer = _parse_name(buf, fields[2][2], fields[2][3], 3, budget)
        ias = (issuer.lower(), format(serial, "x"))
        ski: bytes | None = None
        for trailer in fields[6:]:
            if trailer[0] != 0xA3:
                continue
            ext_wrap = _children(buf, trailer[2], trailer[3], 3, max_items=1, budget=budget)
            if not ext_wrap or ext_wrap[0][0] != _TAG_SEQUENCE:
                break
            for ext_tag, _, e_start, e_end, _ in _iter_children(
                buf, ext_wrap[0][2], ext_wrap[0][3], 4, budget=budget, max_items=64
            ):
                if ext_tag != _TAG_SEQUENCE:
                    continue
                ekids = _children(buf, e_start, e_end, 5, max_items=3, budget=budget)
                if len(ekids) < 2 or ekids[0][0] != _TAG_OID:
                    continue
                if decode_oid(bytes(buf[ekids[0][2]:ekids[0][3]])) == "2.5.29.14":
                    val_f = ekids[-1]
                    if val_f[0] == _TAG_OCTET_STRING:
                        s_tag, s_vs, s_ve, s_nxt = read_der_tlv(
                            buf, val_f[2], val_f[3], depth=6, budget=budget
                        )
                        if s_tag == _TAG_OCTET_STRING and s_nxt == val_f[3] and 1 <= s_ve - s_vs <= 128:
                            ski = bytes(buf[s_vs:s_ve])
                    break
        return ias, ski
    except DerError as exc:
        logger.debug("Skipping stdlib IAS/SKI extraction (%s)", exc)
        return None, None


def _parse_x509_cryptography(
    cert_der: bytes, *, scheme: str
) -> tuple[CertInfo, ParsedCertDetail] | _Sentinel | None:
    """``_CRYPTO_UNAVAILABLE`` only on ``ImportError``; ``None`` when the DER is rejected."""
    try:
        from cryptography import x509
    except ImportError:
        logger.debug("cryptography unavailable; using stdlib X.509 parser")
        return _CRYPTO_UNAVAILABLE
    try:
        cert = x509.load_der_x509_certificate(cert_der)
        overrides = {x509.ObjectIdentifier(o): _RDN_NAMES[o] for o in _CRYPTO_NAME_OVERRIDES}
        subject = cert.subject.rfc4514_string(overrides)
        issuer = cert.issuer.rfc4514_string(overrides)
        before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        serial = cert.serial_number
        is_ca: bool | None = None
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
            is_ca = bool(bc.value.ca)
        except x509.ExtensionNotFound:
            is_ca = None
    except Exception as exc:  # noqa: BLE001 - untrusted DER: any rejection is final, no fallback
        logger.debug("cryptography rejected X.509 DER (%s)", type(exc).__name__)
        return None
    return _build(
        cert_der, scheme, subject=subject, issuer=issuer, serial=serial,
        not_before=_iso_utc(before), not_after=_iso_utc(after), is_ca=is_ca,
    )


def parse_x509_der(cert_der: bytes, *, scheme: str) -> tuple[CertInfo, ParsedCertDetail] | None:
    """Parse one certificate; the stdlib parser runs only when cryptography is not importable."""
    if not cert_der or len(cert_der) > MAX_CMS_BYTES:
        logger.debug("X.509 DER rejected: size %d out of bounds", len(cert_der))
        return None
    parsed = _parse_x509_cryptography(cert_der, scheme=scheme)
    if parsed is _Sentinel.CRYPTO_UNAVAILABLE:
        return parse_x509_der_stdlib(cert_der, scheme=scheme)
    return parsed


def _octet_chunks(
    buf: memoryview,
    start: int,
    end: int,
    depth: int,
    out: list[bytes],
    *,
    budget: list[int],
    chunks_seen: list[int],
    total: list[int],
    allow_ber: bool,
) -> None:
    """Flatten a constructed OCTET STRING; every primitive and constructed node is counted."""
    for tag, _tlv, v_start, v_end, _n in _iter_children(
        buf, start, end, depth, budget=budget, allow_ber=allow_ber
    ):
        chunks_seen[0] += 1
        if chunks_seen[0] > MAX_OCTET_CHUNKS:
            raise DerError("cms_octet_chunks_exceeded")
        if tag == _TAG_OCTET_STRING:
            total[0] += v_end - v_start
            if total[0] > MAX_CMS_BYTES:
                raise DerError("cms_content_too_large")
            out.append(bytes(buf[v_start:v_end]))
        elif tag == _TAG_CONSTRUCTED_OCTET_STRING:
            _octet_chunks(
                buf, v_start, v_end, depth + 1, out, budget=budget,
                chunks_seen=chunks_seen, total=total, allow_ber=allow_ber,
            )
        else:
            raise DerError("cms_bad_octet_chunk")


def _parse_encap(
    buf: memoryview, start: int, end: int, depth: int, budget: list[int], allow_ber: bool
) -> tuple[str, bytes | None]:
    parts = _children(buf, start, end, depth, max_items=2, budget=budget, allow_ber=allow_ber)
    if not parts or parts[0][0] != _TAG_OID:
        raise DerError("cms_bad_encap_content_info")
    oid = decode_oid(bytes(buf[parts[0][2]:parts[0][3]]))
    if len(parts) == 1:
        return oid, None
    if parts[1][0] != _TAG_CTX0:
        raise DerError("cms_bad_encap_content_info")
    inner = _children(
        buf, parts[1][2], parts[1][3], depth + 1, max_items=1, budget=budget, allow_ber=allow_ber
    )
    if len(inner) != 1:
        raise DerError("cms_bad_econtent")
    tag, tlv_start, v_start, v_end, nxt = inner[0]
    if tag == _TAG_OCTET_STRING:
        return oid, bytes(buf[v_start:v_end])
    if tag == _TAG_CONSTRUCTED_OCTET_STRING:
        chunks: list[bytes] = []
        _octet_chunks(
            buf, v_start, v_end, depth + 2, chunks, budget=budget, chunks_seen=[1], total=[0],
            allow_ber=allow_ber,
        )
        return oid, b"".join(chunks)
    if tag == _TAG_SEQUENCE:  # e.g. Authenticode SpcIndirectDataContent: full TLV.
        if v_start < v_end:
            _validate_der_subtree(
                buf, v_start, v_end, depth + 2, budget=budget, allow_ber=allow_ber
            )
        return oid, bytes(buf[tlv_start:nxt])
    raise DerError("cms_bad_econtent")


def _validate_der_subtree(
    buf: memoryview,
    start: int,
    end: int,
    depth: int,
    *,
    budget: list[int],
    allow_ber: bool,
) -> None:
    """Recursively validate all child TLVs under the active depth and node budgets."""
    for c_tag, _tlv, c_start, c_end, _n in _iter_children(
        buf, start, end, depth, budget=budget, allow_ber=allow_ber
    ):
        if (_leading_tag_byte(c_tag) & 0x20) != 0 and c_start < c_end:
            _validate_der_subtree(
                buf, c_start, c_end, depth + 1, budget=budget, allow_ber=allow_ber
            )


def _algorithm_oid(buf: memoryview, alg: _Tlv) -> str:
    """OID of an already-validated ``AlgorithmIdentifier``."""
    _tag, _tlv, start, end, _next = alg
    oid_tag, oid_start, oid_end, _ = read_der_tlv(buf, start, end, depth=0, allow_ber=True)
    return decode_oid(bytes(buf[oid_start:oid_end])) if oid_tag == _TAG_OID else ""


def _failure(reason: str) -> CmsParseResult:
    return CmsParseResult("", None, (), (), errors=(reason,))


def parse_cms_signed_data(
    data: bytes, *, scheme: str, allow_ber: bool = False
) -> CmsParseResult:
    """Parse ``ContentInfo(SignedData)`` or a bare ``SignedData``; fail-closed on malformed input.

    ``allow_ber`` admits BER indefinite lengths on constructed envelope nodes only; the
    embedded certificates are still parsed as strict definite-length DER.
    """
    if not data:
        return _failure("cms_empty")
    if len(data) > MAX_CMS_BYTES:
        return _failure("cms_too_large")
    buf = memoryview(data)
    budget = [0]
    try:
        tag, o_start, o_end, nxt = read_der_tlv(
            buf, 0, len(buf), depth=0, allow_ber=allow_ber, budget=budget
        )
        if tag != _TAG_SEQUENCE:
            raise DerError("cms_not_sequence")
        if len(buf) - nxt > MAX_TRAILING_ZERO_PADDING:
            raise DerError("cms_trailing_garbage")
        if not all(byte == 0 for byte in buf[nxt:]):
            raise DerError("cms_trailing_garbage")
        outer = _children(buf, o_start, o_end, 1, max_items=6, budget=budget, allow_ber=allow_ber)
        if not outer:
            raise DerError("cms_empty_sequence")
        if outer[0][0] == _TAG_OID:
            if decode_oid(bytes(buf[outer[0][2]:outer[0][3]])) != OID_PKCS7_SIGNED_DATA:
                raise DerError("cms_not_signed_data")
            if len(outer) != 2 or outer[1][0] != _TAG_CTX0:
                raise DerError("cms_bad_content_info")
            wrapped = _children(
                buf, outer[1][2], outer[1][3], 2, max_items=1, budget=budget, allow_ber=allow_ber
            )
            if len(wrapped) != 1 or wrapped[0][0] != _TAG_SEQUENCE:
                raise DerError("cms_bad_content_info")
            sd_depth = 3
            fields = _children(
                buf, wrapped[0][2], wrapped[0][3], sd_depth, max_items=6, budget=budget,
                allow_ber=allow_ber,
            )
        elif outer[0][0] == _TAG_INTEGER:
            sd_depth = 1
            fields = outer
        else:
            raise DerError("cms_unrecognized_structure")
        if len(fields) < 3 or fields[0][0] != _TAG_INTEGER or fields[1][0] != _TAG_SET:
            raise DerError("cms_bad_signed_data")
        ver_raw = buf[fields[0][2]:fields[0][3]]
        if not 1 <= len(ver_raw) <= 4:
            raise DerError("cms_bad_signed_data_version")
        _check_canonical_integer(ver_raw, "cms_bad_signed_data_version")
        version = int.from_bytes(ver_raw, "big", signed=True)
        if version not in {0, 1, 2, 3, 4, 5}:
            raise DerError("cms_bad_signed_data_version")
        for da_tag, _dt, da_start, da_end, _dn in _iter_children(
            buf, fields[1][2], fields[1][3], sd_depth + 1, budget=budget, allow_ber=allow_ber
        ):
            if da_tag != _TAG_SEQUENCE:
                raise DerError("cms_bad_digest_algorithm")
            da_kids = _children(
                buf, da_start, da_end, sd_depth + 2, max_items=2, budget=budget, allow_ber=allow_ber
            )
            if not da_kids or da_kids[0][0] != _TAG_OID:
                raise DerError("cms_bad_digest_algorithm")
            decode_oid(bytes(buf[da_kids[0][2]:da_kids[0][3]]))
            if len(da_kids) == 2 and (_leading_tag_byte(da_kids[1][0]) & 0x20) != 0:
                _validate_der_subtree(
                    buf, da_kids[1][2], da_kids[1][3], sd_depth + 3,
                    budget=budget, allow_ber=allow_ber,
                )
        if fields[2][0] != _TAG_SEQUENCE:
            raise DerError("cms_bad_encap_content_info")
        content_oid, encap = _parse_encap(
            buf, fields[2][2], fields[2][3], sd_depth + 1, budget, allow_ber
        )
        warnings: dict[str, None] = {}
        certs: list[CertInfo] = []
        details: list[ParsedCertDetail] = []
        cert_ias_ski: list[tuple[tuple[str, str] | None, bytes | None]] = []
        seen: set[str] = set()
        signer_count = 0
        signer_ids: list[tuple[str, tuple[str, str] | bytes]] = []
        signer_raw: list[tuple[str, bytes | None, str, bytes]] = []
        cert_ders: list[bytes] = []
        stage = 0  # RFC 5652 5.1: [0] certificates, then [1] crls, then signerInfos SET.
        for f_tag, _tlv, f_start, f_end, _n in fields[3:]:
            rank = {_TAG_CTX0: 1, _TAG_CTX1: 2, _TAG_SET: 3}.get(f_tag)
            if rank is None or rank <= stage:
                raise DerError("cms_unexpected_signed_data_field")
            stage = rank
            if f_tag == _TAG_CTX1:
                _validate_der_subtree(
                    buf, f_start, f_end, sd_depth + 1, budget=budget, allow_ber=allow_ber
                )
                continue
            if f_tag == _TAG_SET:
                for si_tag, _st, si_start, si_end, _sn in _iter_children(
                    buf, f_start, f_end, sd_depth + 1, budget=budget, allow_ber=allow_ber
                ):
                    if si_tag != _TAG_SEQUENCE:
                        raise DerError("cms_bad_signer_info")
                    _validate_der_subtree(
                        buf, si_start, si_end, sd_depth + 2, budget=budget, allow_ber=allow_ber
                    )
                    try:
                        si_kids = _children(
                            buf, si_start, si_end, sd_depth + 2,
                            max_items=8, budget=budget, allow_ber=allow_ber,
                        )
                        if len(si_kids) < 5:
                            raise DerError("cms_signer_info_truncated")
                        v_tag, _, v_start, v_end, _ = si_kids[0]
                        sid_tag, _, sid_start, sid_end, _ = si_kids[1]
                        if v_tag != _TAG_INTEGER or not 1 <= v_end - v_start <= 2:
                            raise DerError("cms_signer_info_bad_version")
                        _check_canonical_integer(buf[v_start:v_end], "cms_signer_info_bad_version")
                        ver_int = int.from_bytes(buf[v_start:v_end], "big", signed=False)
                        parsed_sid: tuple[str, tuple[str, str] | bytes]
                        if ver_int == 1 and sid_tag == _TAG_SEQUENCE:
                            ias = _children(
                                buf, sid_start, sid_end, sd_depth + 3,
                                max_items=2, budget=budget, allow_ber=allow_ber,
                            )
                            if (
                                len(ias) != 2
                                or ias[0][0] != _TAG_SEQUENCE
                                or ias[1][0] != _TAG_INTEGER
                                or not 1 <= ias[1][3] - ias[1][2] <= MAX_SERIAL_BYTES
                            ):
                                raise DerError("cms_signer_info_bad_sid")
                            serial_int = _parse_serial(buf, ias[1])
                            issuer_dn = _parse_name(
                                buf, ias[0][2], ias[0][3], sd_depth + 4, budget,
                                allow_ber=allow_ber,
                            )
                            parsed_sid = ("ias", (issuer_dn.lower(), format(serial_int, "x")))
                        elif ver_int == 3 and sid_tag == 0x80 and 1 <= sid_end - sid_start <= 128:
                            parsed_sid = ("ski", bytes(buf[sid_start:sid_end]))
                        else:
                            raise DerError("cms_signer_info_bad_sid")
                        k_idx = 2
                        _validate_algorithm_identifier(
                            buf, si_kids[k_idx], sd_depth + 3,
                            budget=budget, allow_ber=allow_ber,
                            err_code="cms_signer_info_bad_digest_alg",
                        )
                        digest_oid = _algorithm_oid(buf, si_kids[k_idx])
                        k_idx += 1
                        signed_attrs: bytes | None = None
                        if k_idx < len(si_kids) and si_kids[k_idx][0] == _TAG_CTX0:  # signedAttrs
                            _a_tag, a_tlv, a_start, a_end, a_next = si_kids[k_idx]
                            if a_next == a_end:  # definite length: re-tag [0] IMPLICIT as SET OF
                                signed_attrs = b"\x31" + bytes(buf[a_tlv + 1:a_next])
                            k_idx += 1
                        if k_idx + 1 >= len(si_kids):
                            raise DerError("cms_signer_info_truncated")
                        _validate_algorithm_identifier(
                            buf, si_kids[k_idx], sd_depth + 3,
                            budget=budget, allow_ber=allow_ber,
                            err_code="cms_signer_info_bad_sig_alg",
                        )
                        signature_oid = _algorithm_oid(buf, si_kids[k_idx])
                        sig_tlv = si_kids[k_idx + 1]
                        if sig_tlv[0] == _TAG_OCTET_STRING:
                            if sig_tlv[3] <= sig_tlv[2]:
                                raise DerError("cms_signer_info_bad_signature")
                            signature = bytes(buf[sig_tlv[2]:sig_tlv[3]])
                        elif allow_ber and sig_tlv[0] == _TAG_CONSTRUCTED_OCTET_STRING:
                            sig_chunks: list[bytes] = []
                            _octet_chunks(
                                buf, sig_tlv[2], sig_tlv[3], sd_depth + 3, sig_chunks,
                                budget=budget, chunks_seen=[1], total=[0], allow_ber=True,
                            )
                            if sum(len(chunk) for chunk in sig_chunks) == 0:
                                raise DerError("cms_signer_info_bad_signature")
                            signature = b"".join(sig_chunks)
                        else:
                            raise DerError("cms_signer_info_bad_signature")
                        k_idx += 2
                        if k_idx < len(si_kids) and si_kids[k_idx][0] == _TAG_CTX1:  # unsignedAttrs
                            k_idx += 1
                        if k_idx != len(si_kids):
                            raise DerError("cms_signer_info_trailing_field")
                        signer_count += 1
                        signer_ids.append(parsed_sid)
                        signer_raw.append((digest_oid, signed_attrs, signature_oid, signature))
                    except DerError as exc:
                        warnings["cms_signer_info_malformed"] = None
                        logger.debug("Skipping malformed SignerInfo (%s)", exc)
                continue
            attempted = 0
            # An indefinite [0] already excludes its EOC from [f_start, f_end); the
            # certificates themselves must be definite-length DER.
            for c_tag, c_tlv, _cs, _ce, c_next in _iter_children(
                buf, f_start, f_end, sd_depth + 1, budget=budget, allow_ber=False
            ):
                attempted += 1
                if attempted > MAX_CMS_CERTS:
                    warnings["cms_certificate_cap_reached"] = None
                    break
                if c_tag != _TAG_SEQUENCE:
                    logger.debug("Skipping non-X.509 CMS certificate choice tag 0x%x", c_tag)
                    warnings["cms_non_x509_certificate_skipped"] = None
                    continue
                cert_der = bytes(buf[c_tlv:c_next])
                parsed = parse_x509_der(cert_der, scheme=scheme)
                if parsed is None:
                    warnings["cms_certificate_unparseable"] = None
                    continue
                if parsed[1].sha256 in seen:
                    continue
                seen.add(parsed[1].sha256)
                certs.append(parsed[0])
                details.append(parsed[1])
                cert_ders.append(cert_der)
                cert_ias_ski.append(_cert_stdlib_ias_and_ski(cert_der))
        if stage < 3:
            warnings["cms_signer_infos_missing"] = None
    except DerError as exc:
        logger.debug("CMS SignedData rejected (%s)", exc)
        return _failure(str(exc))
    signer_certs: list[CertInfo] = []
    signer_details: list[ParsedCertDetail] = []
    signer_cert_ders: list[bytes | None] = [None] * len(signer_ids)
    if signer_ids and details:
        by_ias: dict[tuple[str, str], tuple[CertInfo, ParsedCertDetail, bytes] | None] = {}
        by_ski: dict[bytes, tuple[CertInfo, ParsedCertDetail, bytes] | None] = {}
        for c, d, (std_ias, ski), der in zip(certs, details, cert_ias_ski, cert_ders):
            ias_key = std_ias if std_ias is not None else (
                d.issuer.lower(), d.serial_number.lower().lstrip("0") or "0"
            )
            if ias_key in by_ias:
                prev_ias = by_ias[ias_key]
                if prev_ias is not None and prev_ias[1].sha256 != d.sha256:
                    by_ias[ias_key] = None
            else:
                by_ias[ias_key] = (c, d, der)
            if ski is not None:
                if ski in by_ski:
                    prev_ski = by_ski[ski]
                    if prev_ski is not None and prev_ski[1].sha256 != d.sha256:
                        by_ski[ski] = None
                else:
                    by_ski[ski] = (c, d, der)
        seen_signers: set[str] = set()
        for signer_index, (sid_kind, sid_val) in enumerate(signer_ids):
            hit: tuple[CertInfo, ParsedCertDetail, bytes] | None = None
            if sid_kind == "ias" and isinstance(sid_val, tuple):
                if sid_val in by_ias:
                    hit = by_ias[sid_val]
                    if hit is None:
                        warnings["cms_signer_cert_ambiguous"] = None
                        continue
            elif sid_kind == "ski" and isinstance(sid_val, bytes):
                if sid_val in by_ski:
                    hit = by_ski[sid_val]
                    if hit is None:
                        warnings["cms_signer_cert_ambiguous"] = None
                        continue
            if hit is not None:
                signer_cert_ders[signer_index] = hit[2]
            if hit is not None and hit[1].sha256 not in seen_signers:
                seen_signers.add(hit[1].sha256)
                signer_certs.append(hit[0])
                signer_details.append(hit[1])
    return CmsParseResult(
        content_type_oid=content_oid, encap_content=encap, certificates=tuple(certs),
        cert_details=tuple(details), warnings=tuple(warnings), signer_count=signer_count,
        signer_certificates=tuple(signer_certs), signer_cert_details=tuple(signer_details),
        signer_records=tuple(
            CmsSignerRecord(digest, attrs, sig_oid, sig, der)
            for (digest, attrs, sig_oid, sig), der in zip(signer_raw, signer_cert_ders)
        ),
    )
