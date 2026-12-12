"""Offline cryptographic verifier for APK Signature Scheme v2 and v3.

Verifies ZIP structure, 1 MiB chunked Merkle content digests, signer public-key
binding against leaf X.509 certificate, signature over signed_data, algorithm
list parity, v2->v3/v3.1 anti-stripping attributes, and unique signed manifest
package name without TOCTOU re-open or unbounded ZIP decompression.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import logging
import os
import re
import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fxapk.core.bounded_io import has_unsafe_link_in_chain, is_symlink_or_reparse_stat

logger = logging.getLogger(__name__)

MAX_APK_VERIFY_BYTES: int = 512 * 1024 * 1024
MAX_CD_BYTES: int = 16 * 1024 * 1024
MAX_CD_ENTRIES: int = 65_534
MAX_SIGNING_BLOCK_PAIRS: int = 1024
_MAX_SIGNING_BLOCK_PAIRS: int = MAX_SIGNING_BLOCK_PAIRS
MAX_SIGNER_SIGNATURES: int = 32
MAX_SIGNER_DIGESTS: int = 32
MAX_SIGNER_CERTS: int = 16
MAX_SIGNER_ATTRS: int = 256
_MAX_ADDITIONAL_ATTRS: int = MAX_SIGNER_ATTRS
_MAX_V2_SIGNERS: int = 10
_MAX_SIGNING_BLOCK_BYTES: int = 16 * 1024 * 1024
_MAX_MANIFEST_BYTES: int = 4 * 1024 * 1024
_CHUNK_SIZE: int = 1024 * 1024

_EOCD_MAGIC: bytes = b"PK\x05\x06"
_ZIP64_LOCATOR_MAGIC: bytes = b"PK\x06\x07"
_APK_SIG_BLOCK_MAGIC: bytes = b"APK Sig Block 42"

_APK_SIG_V2_BLOCK_ID: int = 0x7109871A
_APK_SIG_V3_BLOCK_ID: int = 0xF05368C0
_APK_SIG_V31_BLOCK_ID: int = 0x1B93AD61
_KNOWN_SCHEME_BLOCK_IDS: frozenset[int] = frozenset(
    {_APK_SIG_V2_BLOCK_ID, _APK_SIG_V3_BLOCK_ID, _APK_SIG_V31_BLOCK_ID}
)
_STRIPPING_PROTECTION_ATTR_ID: int = 0xBEEFF00D
_PROOF_OF_ROTATION_ATTR_ID: int = 0x3BA06F8C
_ROTATION_MIN_SDK_VERSION_ATTR_ID: int = 0x559F8B02

_RES_XML_TYPE: int = 0x0003
_RES_STRING_POOL_TYPE: int = 0x0001
_RES_XML_START_NAMESPACE_TYPE: int = 0x0100
_RES_XML_END_NAMESPACE_TYPE: int = 0x0101
_RES_XML_START_ELEMENT_TYPE: int = 0x0102
_RES_XML_RESOURCE_MAP_TYPE: int = 0x0180
_RES_STRING_POOL_UTF8_FLAG: int = 0x0100
_RES_TYPE_STRING: int = 0x03
_AXML_NO_NS: int = 0xFFFFFFFF

_VERITY_CHUNK_SIZE: int = 4096
_VERITY_SALT: bytes = b"\x00" * 8
_SPLIT_ID_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")

# Official AOSP build/target/product/security/*.x509.pem public certificate SHA-256 digests
# (testkey, platform, shared, media). Private keys are public in AOSP and must never be trusted.
AOSP_PUBLIC_CERT_DIGESTS: frozenset[str] = frozenset(
    {
        "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc",
        "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8",
        "28bbfe4a7b97e74681dc55c2fbb6ccb8d6c74963733f6af6ae74d8c3a6e879fd",
        "465983f7791f2abeb43ea2cbdc7f21a8260b72bc08a55c839fc1a43bc741a81e",
    }
)
_AOSP_BUILD_CN_EXACT: frozenset[str] = frozenset(
    {
        "android",
        "testkey",
        "platform",
        "media",
        "shared",
        "networkstack",
        "releasekey",
        "verity",
        "sdk_sandbox",
        "bluetooth",
        "nfc",
    }
)
_AOSP_EXACT_CN_OR_OU: frozenset[str] = frozenset(
    {
        "testkey",
        "aosp testkey",
        "aosp platform",
        "android test",
        "android platform",
    }
)
_TEST_EXACT_DN_VALUES: frozenset[str] = frozenset(
    {
        "test",
        "tests",
        "testing",
        "demo",
        "sample",
        "example",
        "debug",
        "localhost",
    }
)
_GENERIC_PLACEHOLDER_DN_VALUES: frozenset[str] = frozenset({"unknown", "default"})
_TEST_SUFFIX_DN_VALUES: tuple[str, ...] = (".test", ".invalid", ".example", ".localhost")
_TEST_SUBSTRING_DN_VALUES: tuple[str, ...] = (
    "test only",
    "for test",
    "testing only",
    "do not trust",
    "untrusted",
    "synthetic",
    "fixture",
    "apktool",
    "mt manager",
    "np manager",
    "signapk",
    "mkcert",
    "internet widgits",
    "default company ltd",
)
_DN_SEP_RE = re.compile(r"[\s_-]+")
_DER_NON_ALNUM_RE = re.compile(rb"[^a-z0-9@.]+")
_TEST_SIGNER_PRIORITY: dict[str, int] = {
    "debug_signer": 3,
    "aosp_test_signer": 2,
    "test_or_placeholder_signer": 1,
}

# Supported Android APK Signature Scheme v2/v3 algorithm IDs -> (sig_kind, hash_name, tier).
# Priority matches AOSP ApkSigningBlockUtils.compareContentDigestAlgorithm:
# tier 1 = CHUNKED_SHA256, tier 2 = VERITY_CHUNKED_SHA256, tier 3 = CHUNKED_SHA512.
_SUPPORTED_ALGOS: dict[int, tuple[str, str, int]] = {
    0x0301: ("dsa", "sha256", 1),
    0x0103: ("rsa_pkcs1", "sha256", 1),
    0x0101: ("rsa_pss", "sha256", 1),
    0x0201: ("ecdsa", "sha256", 1),
    0x0425: ("dsa", "verity_sha256", 2),
    0x0421: ("rsa_pkcs1", "verity_sha256", 2),
    0x0423: ("ecdsa", "verity_sha256", 2),
    0x0104: ("rsa_pkcs1", "sha512", 3),
    0x0102: ("rsa_pss", "sha512", 3),
    0x0202: ("ecdsa", "sha512", 3),
}


@dataclass(frozen=True, slots=True)
class ApkSignatureVerification:
    """Result of offline APK Signature Scheme v2/v3/v3.1 cryptographic verification."""

    verified: bool
    verified_schemes: tuple[str, ...]
    signer_cert_sha256: str | None
    is_debug_cert: bool
    signed_package_name: str | None
    sample_sha256: str | None
    reason_code: str
    all_verified_signer_sha256s: tuple[str, ...] = ()
    signed_split_name: str | None = None
    test_signer_reason: str | None = None


class _BlockError(ValueError):
    """Internal fixed-code structural or cryptographic verification error."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class _ParsedScheme:
    scheme: str
    cert_sha256: str
    signer_cert_sha256s: tuple[str, ...]
    is_debug_cert: bool
    expected_digests: tuple[tuple[str, bytes], ...]
    stripping_protection_ids: tuple[int, ...]
    min_sdk: int | None = None
    max_sdk: int | None = None
    rotation_min_sdk_version: int | None = None
    lineage_cert_sha256s: tuple[str, ...] = ()
    test_signer_reason: str | None = None


@dataclass(frozen=True, slots=True)
class _ParsedSigner:
    cert_sha256: str
    is_debug_cert: bool
    expected_digests: tuple[tuple[str, bytes], ...]
    stripping_protection_ids: tuple[int, ...]
    min_sdk: int | None = None
    max_sdk: int | None = None
    rotation_min_sdk_version: int | None = None
    lineage_cert_sha256s: tuple[str, ...] = ()
    test_signer_reason: str | None = None


class _LenReader:
    """Bounded little-endian length-prefixed binary cursor."""

    __slots__ = ("_buf", "_pos", "_end")

    def __init__(self, buf: bytes | memoryview) -> None:
        self._buf = memoryview(buf)
        self._pos = 0
        self._end = len(self._buf)

    @property
    def remaining(self) -> int:
        return self._end - self._pos

    def read_rest(self) -> bytes:
        out = self._buf[self._pos : self._end].tobytes()
        self._pos = self._end
        return out

    def read_u32(self) -> int:
        if self.remaining < 4:
            raise _BlockError("invalid_signing_block")
        val = struct.unpack_from("<I", self._buf, self._pos)[0]
        self._pos += 4
        return int(val)

    def read_prefixed(self) -> bytes:
        length = self.read_u32()
        if length > self.remaining:
            raise _BlockError("invalid_signing_block")
        out = self._buf[self._pos : self._pos + length].tobytes()
        self._pos += length
        return out

    def require_eof(self) -> None:
        if self._pos != self._end:
            raise _BlockError("invalid_signing_block")


@dataclass(frozen=True, slots=True)
class _ManifestCdEntry:
    orig_name: str
    is_dir: bool
    flags: int
    compress_type: int
    crc32: int
    compressed_size: int
    uncompressed_size: int
    local_header_offset: int


def _locate_zip_sections(
    fh: Any,
    file_size: int,
    *,
    max_cd_bytes: int = MAX_CD_BYTES,
    max_cd_entries: int = MAX_CD_ENTRIES,
    max_sig_block_pairs: int = MAX_SIGNING_BLOCK_PAIRS,
) -> tuple[int, int, int, bytes, bytes, bytes, bytes, int, dict[int, bytes]]:
    """Locate EOCD, bounded Central Directory, and APK Signing Block ID-value pairs."""
    if file_size < 22:
        raise _BlockError("invalid_zip_eocd")
    tail_len = min(file_size, 65535 + 22)
    fh.seek(file_size - tail_len)
    tail = fh.read(tail_len)
    if len(tail) != tail_len:
        raise _BlockError("file_unreadable")

    eocd_rel = -1
    search_end = len(tail) - 22
    for idx in range(search_end, -1, -1):
        if tail[idx : idx + 4] == _EOCD_MAGIC:
            comment_len = struct.unpack_from("<H", tail, idx + 20)[0]
            if idx + 22 + comment_len == len(tail):
                eocd_rel = idx
                break
    if eocd_rel < 0:
        raise _BlockError("invalid_zip_eocd")

    eocd_offset = file_size - tail_len + eocd_rel
    eocd_bytes = tail[eocd_rel:]

    if eocd_offset >= 20:
        fh.seek(eocd_offset - 20)
        if fh.read(4) == _ZIP64_LOCATOR_MAGIC:
            raise _BlockError("zip64_unsupported")

    disk_no, cd_disk, entries_disk, entries_total, cd_size, cd_offset = struct.unpack_from(
        "<HHHHII", eocd_bytes, 4
    )
    if (
        disk_no != 0
        or cd_disk != 0
        or entries_disk == 0xFFFF
        or entries_total == 0xFFFF
        or cd_size == 0xFFFFFFFF
        or cd_offset == 0xFFFFFFFF
    ):
        raise _BlockError("zip64_unsupported")
    if (
        entries_disk != entries_total
        or entries_total == 0
        or cd_size == 0
        or cd_offset <= 0
        or cd_offset + cd_size != eocd_offset
    ):
        raise _BlockError("invalid_zip_eocd")
    if entries_total > max_cd_entries or cd_size > max_cd_bytes:
        raise _BlockError("central_directory_budget_exceeded")

    if cd_offset < 32:
        raise _BlockError("missing_signing_block")
    fh.seek(cd_offset - 24)
    footer = fh.read(24)
    if len(footer) != 24 or footer[8:24] != _APK_SIG_BLOCK_MAGIC:
        raise _BlockError("missing_signing_block")

    block_size_footer = struct.unpack_from("<Q", footer, 0)[0]
    if block_size_footer < 24 or block_size_footer > _MAX_SIGNING_BLOCK_BYTES:
        raise _BlockError("invalid_signing_block")
    total_block_size = block_size_footer + 8
    if total_block_size > cd_offset:
        raise _BlockError("invalid_signing_block")

    sig_block_offset = cd_offset - total_block_size
    if sig_block_offset >= 0xFFFFFFFF:
        raise _BlockError("zip64_unsupported")

    fh.seek(sig_block_offset)
    block = fh.read(total_block_size)
    if len(block) != total_block_size:
        raise _BlockError("invalid_signing_block")

    block_size_header = struct.unpack_from("<Q", block, 0)[0]
    if block_size_header != block_size_footer:
        raise _BlockError("invalid_signing_block")

    pairs_view = memoryview(block)[8 : total_block_size - 24]
    pos = 0
    end = len(pairs_view)
    pair_count = 0
    seen_block_ids: set[int] = set()
    id_values: dict[int, bytes] = {}
    while pos < end:
        pair_count += 1
        if pair_count > max_sig_block_pairs:
            raise _BlockError("signing_block_budget_exceeded")
        if end - pos < 12:
            raise _BlockError("invalid_signing_block")
        pair_len = struct.unpack_from("<Q", pairs_view, pos)[0]
        pos += 8
        if pair_len < 4 or pair_len > end - pos:
            raise _BlockError("invalid_signing_block")
        block_id = struct.unpack_from("<I", pairs_view, pos)[0]
        if block_id in seen_block_ids:
            raise _BlockError("invalid_signing_block")
        seen_block_ids.add(block_id)
        if block_id in _KNOWN_SCHEME_BLOCK_IDS:
            id_values[block_id] = pairs_view[pos + 4 : pos + pair_len].tobytes()
        pos += pair_len

    fh.seek(cd_offset)
    cd_bytes = fh.read(cd_size)
    if len(cd_bytes) != cd_size:
        raise _BlockError("file_unreadable")

    patched_eocd = bytearray(eocd_bytes)
    struct.pack_into("<I", patched_eocd, 16, sig_block_offset)
    return (
        sig_block_offset,
        cd_offset,
        eocd_offset,
        block,
        cd_bytes,
        eocd_bytes,
        bytes(patched_eocd),
        entries_total,
        id_values,
    )


def _verify_raw_signature(
    cert_pub: Any,
    algo_id: int,
    sig_bytes: bytes,
    payload_bytes: bytes,
) -> None:
    """Verify a single APK Signature Scheme v2/v3/v3.1 cryptographic signature."""
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, rsa

    sig_kind, hash_name, _priority = _SUPPORTED_ALGOS[algo_id]
    is_sha256 = hash_name in ("sha256", "verity_sha256")
    hash_alg = hashes.SHA256() if is_sha256 else hashes.SHA512()
    salt_len = 32 if is_sha256 else 64

    try:
        if sig_kind == "rsa_pss":
            if not isinstance(cert_pub, rsa.RSAPublicKey):
                raise _BlockError("signature_invalid")
            cert_pub.verify(
                sig_bytes,
                payload_bytes,
                padding.PSS(mgf=padding.MGF1(hash_alg), salt_length=salt_len),
                hash_alg,
            )
        elif sig_kind == "rsa_pkcs1":
            if not isinstance(cert_pub, rsa.RSAPublicKey):
                raise _BlockError("signature_invalid")
            cert_pub.verify(sig_bytes, payload_bytes, padding.PKCS1v15(), hash_alg)
        elif sig_kind == "ecdsa":
            if not isinstance(cert_pub, ec.EllipticCurvePublicKey):
                raise _BlockError("signature_invalid")
            cert_pub.verify(sig_bytes, payload_bytes, ec.ECDSA(hash_alg))
        elif sig_kind == "dsa":
            if not isinstance(cert_pub, dsa.DSAPublicKey):
                raise _BlockError("signature_invalid")
            cert_pub.verify(sig_bytes, payload_bytes, hash_alg)
        else:
            raise _BlockError("unsupported_algorithm")
    except UnsupportedAlgorithm:
        raise _BlockError("unsupported_algorithm") from None
    except InvalidSignature:
        raise _BlockError("signature_invalid") from None
    except (ValueError, TypeError):
        raise _BlockError("signature_invalid") from None


def _merge_test_signer_reason(first: str | None, second: str | None) -> str | None:
    if first is None:
        return second
    if second is None:
        return first
    if _TEST_SIGNER_PRIORITY.get(second, 0) > _TEST_SIGNER_PRIORITY.get(first, 0):
        return second
    return first


def _norm_dn_value(val: str) -> str:
    """Normalize whitespace and _/- separators so Android_Debug / Android  Debug collapse."""
    return _DN_SEP_RE.sub(" ", val.strip().lower()).strip()


def _der_fallback_haystacks(cert_der: bytes) -> tuple[bytes, bytes, bytes]:
    """Return raw, NUL-stripped (BMPString/UniversalString), and separator-normalized DER bytes."""
    der_low = cert_der.lower()
    no_nul = der_low.replace(b"\x00", b"")
    norm_no_nul = _DER_NON_ALNUM_RE.sub(b" ", no_nul)
    return der_low, no_nul, norm_no_nul


def _is_debug_x509_cert(cert: Any, cert_der: bytes) -> bool:
    """Detect Android Debug X.509 certificates, falling back to raw/BMP-safe DER on DN errors."""
    fallback_needed = False
    for name_kind in ("subject", "issuer"):
        try:
            name_obj = getattr(cert, name_kind)
            rfc_norm = _norm_dn_value(name_obj.rfc4514_string())
            if "android debug" in rfc_norm:
                return True
        except Exception as exc:
            logger.debug(
                "X.509 %s rfc4514_string failed (%s); falling back to raw DER scan",
                name_kind,
                type(exc).__name__,
            )
            fallback_needed = True
    if fallback_needed:
        der_low, no_nul, norm_no_nul = _der_fallback_haystacks(cert_der)
        return (
            b"android debug" in der_low
            or b"android debug" in no_nul
            or b"android debug" in norm_no_nul
        )
    return False


def _extract_x509_rdn_map(name_obj: Any) -> tuple[dict[str, list[str]], str, bool]:
    """Extract normalized RDN values and RFC4514 string without raising on malformed DNs."""
    from cryptography.x509.oid import NameOID

    oid_tags = {
        NameOID.COMMON_NAME: "CN",
        NameOID.ORGANIZATION_NAME: "O",
        NameOID.ORGANIZATIONAL_UNIT_NAME: "OU",
        NameOID.LOCALITY_NAME: "L",
        NameOID.STATE_OR_PROVINCE_NAME: "ST",
        NameOID.COUNTRY_NAME: "C",
        NameOID.EMAIL_ADDRESS: "EMAIL",
    }
    values: dict[str, list[str]] = {}
    rfc_text = ""
    had_error = False
    try:
        for attr in name_obj:
            tag = oid_tags.get(attr.oid)
            if tag is not None:
                val = attr.value
                if isinstance(val, bytes):
                    val_str = val.decode("utf-8", errors="ignore").strip().lower()
                else:
                    val_str = str(val).strip().lower()
                values.setdefault(tag, []).append(val_str)
    except Exception as exc:
        logger.debug("X.509 RDN iteration failed (%s); falling back to DER scan", type(exc).__name__)
        had_error = True
    try:
        rfc_text = name_obj.rfc4514_string().lower()
    except Exception as exc:
        logger.debug("X.509 rfc4514_string failed (%s); falling back to DER scan", type(exc).__name__)
        had_error = True
    return values, rfc_text, had_error


def _classify_test_or_debug_x509_cert(
    cert: Any, cert_der: bytes, cert_sha256: str
) -> str | None:
    """Classify Android Debug, AOSP public test, or synthetic/repack test certificates."""
    if _is_debug_x509_cert(cert, cert_der):
        return "debug_signer"

    reason: str | None = None
    had_dn_error = False
    if cert_sha256 in AOSP_PUBLIC_CERT_DIGESTS:
        reason = _merge_test_signer_reason(reason, "aosp_test_signer")

    for name_kind in ("subject", "issuer"):
        try:
            name_obj = getattr(cert, name_kind)
        except Exception as exc:
            logger.debug(
                "X.509 %s ASN.1 parse failed (%s); falling back to DER scan",
                name_kind,
                type(exc).__name__,
            )
            had_dn_error = True
            continue
        rdn_map, rfc_text, dn_err = _extract_x509_rdn_map(name_obj)
        had_dn_error = had_dn_error or dn_err

        cn_vals = rdn_map.get("CN", [])
        o_vals = rdn_map.get("O", [])
        ou_vals = rdn_map.get("OU", [])
        l_vals = rdn_map.get("L", [])
        st_vals = rdn_map.get("ST", [])
        c_vals = rdn_map.get("C", [])
        email_vals = rdn_map.get("EMAIL", [])

        cn_norm = [_norm_dn_value(v) for v in cn_vals]
        o_norm = [_norm_dn_value(v) for v in o_vals]
        ou_norm = [_norm_dn_value(v) for v in ou_vals]
        rfc_norm = _norm_dn_value(rfc_text)

        for val in (*cn_norm, *ou_norm):
            if "android debug" in val or "uber apk signer" in val:
                return "debug_signer"
        if "android debug" in rfc_norm or "uber apk signer" in rfc_norm:
            return "debug_signer"

        if (
            "android@android.com" in email_vals
            or "android@android.com" in rfc_text
            or any(val in _AOSP_EXACT_CN_OR_OU for val in (*cn_vals, *ou_vals, *cn_norm, *ou_norm))
            or (
                "android" in o_norm
                and "android" in ou_norm
                and (
                    "mountain view" in [_norm_dn_value(v) for v in l_vals]
                    or "california" in [_norm_dn_value(v) for v in st_vals]
                    or "us" in [_norm_dn_value(v) for v in c_vals]
                )
                and any(cn in _AOSP_BUILD_CN_EXACT for cn in (*cn_vals, *cn_norm))
            )
        ):
            reason = _merge_test_signer_reason(reason, "aosp_test_signer")

        # Bare CN="android" is test/placeholder only when O is absent or also "android"
        # (preserves official Google certs: CN=Android, OU=Android, O=Google Inc.).
        if "android" in cn_norm and (not o_norm or all(o == "android" for o in o_norm)):
            reason = _merge_test_signer_reason(reason, "test_or_placeholder_signer")

        # Generic placeholders (unknown/default) flag only when CN itself is a placeholder or
        # every present identity RDN is a placeholder (avoids legacy keytool OU=Unknown FP).
        present_id_vals = [v for v in (*cn_norm, *o_norm, *ou_norm) if v]
        if any(v in _GENERIC_PLACEHOLDER_DN_VALUES for v in cn_norm) or (
            present_id_vals
            and all(
                v in (_GENERIC_PLACEHOLDER_DN_VALUES | _TEST_EXACT_DN_VALUES)
                for v in present_id_vals
            )
        ):
            reason = _merge_test_signer_reason(reason, "test_or_placeholder_signer")

        for raw_val, norm_val in zip((*cn_vals, *o_vals, *ou_vals), (*cn_norm, *o_norm, *ou_norm)):
            if (
                raw_val in _TEST_EXACT_DN_VALUES
                or norm_val in _TEST_EXACT_DN_VALUES
                or raw_val.endswith(_TEST_SUFFIX_DN_VALUES)
                or any(sub in norm_val for sub in _TEST_SUBSTRING_DN_VALUES)
            ):
                reason = _merge_test_signer_reason(reason, "test_or_placeholder_signer")

    if had_dn_error:
        der_low, no_nul, norm_no_nul = _der_fallback_haystacks(cert_der)
        if any(
            needle in hay
            for hay in (der_low, no_nul, norm_no_nul)
            for needle in (b"android debug", b"uber apk signer", b"uber-apk-signer")
        ):
            return "debug_signer"
        if any(
            needle in hay
            for hay in (der_low, no_nul, norm_no_nul)
            for needle in (b"android@android.com", b"aosp testkey", b"aosp platform")
        ):
            reason = _merge_test_signer_reason(reason, "aosp_test_signer")
        if any(
            sub.encode("ascii") in norm_no_nul for sub in _TEST_SUBSTRING_DN_VALUES
        ):
            reason = _merge_test_signer_reason(reason, "test_or_placeholder_signer")
    return reason


def _verify_proof_of_rotation_with_meta(
    attr_val: bytes, active_leaf_der: bytes
) -> tuple[tuple[str, ...], bool, str | None]:
    """Cryptographically verify AOSP v3/v3.1 ProofOfRotation (0x3BA06F8C) lineage."""
    try:
        from cryptography import x509
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        raise _BlockError("crypto_backend_unavailable") from None

    reader = _LenReader(attr_val)
    version = reader.read_u32()
    if version != 1:
        raise _BlockError("invalid_signing_block")

    # AOSP wire format places length-prefixed SigningCertificateNode entries
    # directly after uint32 version (no outer list length prefix).
    level_blobs: list[bytes] = []
    while reader.remaining > 0:
        if len(level_blobs) >= 32:
            raise _BlockError("invalid_signing_block")
        level_blobs.append(reader.read_prefixed())
    if not level_blobs:
        raise _BlockError("invalid_signing_block")

    lineage_shas: list[str] = []
    seen_shas: set[str] = set()
    any_debug = False
    por_test_reason: str | None = None
    prev_pub: Any = None
    prev_next_algo: int = 0
    last_cert_der = b""

    for idx, lvl_blob in enumerate(level_blobs):
        lr = _LenReader(lvl_blob)
        level_sd = lr.read_prefixed()
        _flags = lr.read_u32()
        next_algo = lr.read_u32()
        sig_bytes = lr.read_prefixed()
        lr.require_eof()

        lsd = _LenReader(level_sd)
        node_cert_der = lsd.read_prefixed()
        parent_algo = lsd.read_u32()
        lsd.require_eof()

        try:
            cert = x509.load_der_x509_certificate(node_cert_der)
            if not hmac.compare_digest(
                cert.public_bytes(serialization.Encoding.DER), node_cert_der
            ):
                raise _BlockError("public_key_mismatch")
            cert_pub = cert.public_key()
        except UnsupportedAlgorithm:
            raise _BlockError("unsupported_algorithm") from None
        except _BlockError:
            raise
        except Exception as exc:
            logger.debug("Malformed X.509 certificate in ProofOfRotation: %s", type(exc).__name__)
            raise _BlockError("public_key_mismatch") from None

        cert_sha = hashlib.sha256(node_cert_der).hexdigest()
        if cert_sha in seen_shas:
            raise _BlockError("invalid_signing_block")
        seen_shas.add(cert_sha)
        lineage_shas.append(cert_sha)

        node_test_reason = _classify_test_or_debug_x509_cert(cert, node_cert_der, cert_sha)
        por_test_reason = _merge_test_signer_reason(por_test_reason, node_test_reason)
        if node_test_reason == "debug_signer" or _is_debug_x509_cert(cert, node_cert_der):
            any_debug = True

        if idx == 0:
            if sig_bytes != b"":
                raise _BlockError("invalid_signing_block")
        else:
            if not sig_bytes or parent_algo != prev_next_algo:
                raise _BlockError("invalid_signing_block")
            if parent_algo not in _SUPPORTED_ALGOS:
                raise _BlockError("unsupported_algorithm")
            _verify_raw_signature(prev_pub, parent_algo, sig_bytes, level_sd)

        prev_pub = cert_pub
        prev_next_algo = next_algo
        last_cert_der = node_cert_der

    if not hmac.compare_digest(last_cert_der, active_leaf_der):
        raise _BlockError("public_key_mismatch")
    return tuple(lineage_shas), any_debug, por_test_reason


def _verify_proof_of_rotation(
    attr_val: bytes, active_leaf_der: bytes
) -> tuple[tuple[str, ...], bool]:
    """Compatibility wrapper returning (lineage_cert_sha256s, any_debug)."""
    lineage_shas, any_debug, _reason = _verify_proof_of_rotation_with_meta(
        attr_val, active_leaf_der
    )
    return lineage_shas, any_debug


def _verify_signature_crypto(
    cert_der: bytes,
    signer_pub_der: bytes,
    algo_id: int,
    sig_bytes: bytes,
    signed_data_bytes: bytes,
    *,
    extra_sigs: tuple[tuple[int, bytes], ...] = (),
) -> tuple[str, bool, str | None]:
    """Verify canonical DER, raw SPKI public-key binding, and signature(s) over signed_data."""
    try:
        from cryptography import x509
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:
        logger.debug(
            "cryptography backend unavailable during APK signature check: %s",
            type(exc).__name__,
        )
        raise _BlockError("crypto_backend_unavailable") from None

    try:
        cert = x509.load_der_x509_certificate(cert_der)
        if not hmac.compare_digest(
            cert.public_bytes(serialization.Encoding.DER), cert_der
        ):
            raise _BlockError("public_key_mismatch")
        cert_pub = cert.public_key()
        declared_pub = serialization.load_der_public_key(signer_pub_der)
        cert_spki = cert_pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        declared_spki = declared_pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except UnsupportedAlgorithm:
        raise _BlockError("unsupported_algorithm") from None
    except _BlockError:
        raise
    except Exception as exc:
        logger.debug("Malformed X.509 certificate or SPKI public key: %s", type(exc).__name__)
        raise _BlockError("public_key_mismatch") from None

    if not (
        hmac.compare_digest(cert_spki, declared_spki)
        and hmac.compare_digest(cert_spki, signer_pub_der)
    ):
        raise _BlockError("public_key_mismatch")

    _verify_raw_signature(cert_pub, algo_id, sig_bytes, signed_data_bytes)
    for extra_algo_id, extra_sig_bytes in extra_sigs:
        _verify_raw_signature(cert_pub, extra_algo_id, extra_sig_bytes, signed_data_bytes)

    cert_sha256 = hashlib.sha256(cert_der).hexdigest()
    test_reason = _classify_test_or_debug_x509_cert(cert, cert_der, cert_sha256)
    is_debug = test_reason == "debug_signer" or _is_debug_x509_cert(cert, cert_der)
    return cert_sha256, is_debug, test_reason


def _parse_and_verify_single_signer(scheme: str, signer_blob: bytes) -> _ParsedSigner:
    """Parse and cryptographically verify one signer entry inside a v2, v3, or v3.1 block."""
    is_v3_family = scheme in ("v3", "v3.1")
    sr = _LenReader(signer_blob)
    signed_data_bytes = sr.read_prefixed()
    signer_min_sdk: int | None = None
    signer_max_sdk: int | None = None
    if is_v3_family:
        signer_min_sdk = sr.read_u32()
        signer_max_sdk = sr.read_u32()
    signatures_raw = sr.read_prefixed()
    public_key_bytes = sr.read_prefixed()
    sr.require_eof()

    sig_reader = _LenReader(signatures_raw)
    sig_order: list[int] = []
    signatures: dict[int, bytes] = {}
    while sig_reader.remaining > 0:
        if len(sig_order) >= MAX_SIGNER_SIGNATURES:
            raise _BlockError("signing_block_budget_exceeded")
        entry = _LenReader(sig_reader.read_prefixed())
        algo_id = entry.read_u32()
        sig_bytes = entry.read_prefixed()
        entry.require_eof()
        if algo_id in signatures:
            raise _BlockError("invalid_signing_block")
        sig_order.append(algo_id)
        signatures[algo_id] = sig_bytes

    supported_candidates = [aid for aid in sig_order if aid in _SUPPORTED_ALGOS]
    if not supported_candidates:
        raise _BlockError("unsupported_algorithm")
    best_algo = max(supported_candidates, key=lambda aid: _SUPPORTED_ALGOS[aid][2])

    sd = _LenReader(signed_data_bytes)
    digests_raw = sd.read_prefixed()
    certs_raw = sd.read_prefixed()
    if is_v3_family:
        sd_min_sdk = sd.read_u32()
        sd_max_sdk = sd.read_u32()
        if sd_min_sdk != signer_min_sdk or sd_max_sdk != signer_max_sdk:
            raise _BlockError("invalid_signing_block")
        if not (1 <= sd_min_sdk <= sd_max_sdk <= 0x7FFFFFFF):
            raise _BlockError("v3_sdk_range_unsupported")
    attrs_raw = sd.read_prefixed()
    # AOSP apksig V2SchemeSigner intentionally appends a 4-byte zero length element
    # (b"\x00\x00\x00\x00") after additionalAttributes inside signed_data.
    if sd.remaining > 0:
        trailing = sd.read_rest()
        if not (scheme == "v2" and trailing == b"\x00\x00\x00\x00"):
            raise _BlockError("invalid_signing_block")

    digests_reader = _LenReader(digests_raw)
    digest_order: list[int] = []
    digests: dict[int, bytes] = {}
    while digests_reader.remaining > 0:
        if len(digest_order) >= MAX_SIGNER_DIGESTS:
            raise _BlockError("signing_block_budget_exceeded")
        entry = _LenReader(digests_reader.read_prefixed())
        algo_id = entry.read_u32()
        digest_bytes = entry.read_prefixed()
        entry.require_eof()
        if algo_id in digests:
            raise _BlockError("invalid_signing_block")
        digest_order.append(algo_id)
        digests[algo_id] = digest_bytes

    # AOSP v2/v3 parity requirement: signatures and digests must declare identical
    # algorithm lists in the exact same order (blocks downgrade stripping).
    if sig_order != digest_order or best_algo not in digests:
        raise _BlockError("digest_algorithm_mismatch")

    certs_reader = _LenReader(certs_raw)
    certs: list[bytes] = []
    while certs_reader.remaining > 0:
        if len(certs) >= MAX_SIGNER_CERTS:
            raise _BlockError("signing_block_budget_exceeded")
        certs.append(certs_reader.read_prefixed())
    if not certs:
        raise _BlockError("invalid_signing_block")

    attrs_reader = _LenReader(attrs_raw)
    stripping_ids: list[int] = []
    por_attr_bytes: bytes | None = None
    rotation_min_sdk: int | None = None
    attr_count = 0
    while attrs_reader.remaining > 0:
        attr_count += 1
        if attr_count > _MAX_ADDITIONAL_ATTRS:
            raise _BlockError("signing_block_budget_exceeded")
        attr_blob = attrs_reader.read_prefixed()
        if len(attr_blob) < 4:
            raise _BlockError("invalid_signing_block")
        attr_id = struct.unpack_from("<I", attr_blob, 0)[0]
        attr_val = attr_blob[4:]
        if is_v3_family and attr_id == _PROOF_OF_ROTATION_ATTR_ID:
            if por_attr_bytes is not None:
                raise _BlockError("invalid_signing_block")
            por_attr_bytes = attr_val
        if scheme == "v3" and attr_id == _ROTATION_MIN_SDK_VERSION_ATTR_ID:
            if len(attr_val) != 4 or rotation_min_sdk is not None:
                raise _BlockError("invalid_signing_block")
            rotation_min_sdk = int(struct.unpack_from("<I", attr_val, 0)[0])
        if attr_id == _STRIPPING_PROTECTION_ATTR_ID:
            if len(attr_val) != 4:
                raise _BlockError("invalid_signing_block")
            stripping_ids.append(int(struct.unpack_from("<I", attr_val, 0)[0]))

    extra_sigs = tuple(
        (aid, signatures[aid]) for aid in supported_candidates if aid != best_algo
    )
    cert_sha256, is_debug, test_reason = _verify_signature_crypto(
        certs[0],
        public_key_bytes,
        best_algo,
        signatures[best_algo],
        signed_data_bytes,
        extra_sigs=extra_sigs,
    )
    lineage_shas: tuple[str, ...] = (cert_sha256,) if is_v3_family else ()
    if por_attr_bytes is not None:
        lineage_shas, por_debug, por_test_reason = _verify_proof_of_rotation_with_meta(
            por_attr_bytes, certs[0]
        )
        is_debug = is_debug or por_debug
        test_reason = _merge_test_signer_reason(test_reason, por_test_reason)

    ordered_algos = [best_algo, *(aid for aid in supported_candidates if aid != best_algo)]
    expected_digests: list[tuple[str, bytes]] = []
    for aid in ordered_algos:
        pair = (_SUPPORTED_ALGOS[aid][1], digests[aid])
        if pair not in expected_digests:
            expected_digests.append(pair)

    return _ParsedSigner(
        cert_sha256=cert_sha256,
        is_debug_cert=is_debug,
        expected_digests=tuple(expected_digests),
        stripping_protection_ids=tuple(stripping_ids),
        min_sdk=signer_min_sdk,
        max_sdk=signer_max_sdk,
        rotation_min_sdk_version=rotation_min_sdk,
        lineage_cert_sha256s=lineage_shas,
        test_signer_reason=test_reason,
    )


def _parse_and_verify_scheme(scheme: str, block_bytes: bytes) -> _ParsedScheme:
    """Parse a v2, v3, or v3.1 signing block, verify signer crypto + PoR, return expected digests."""
    top = _LenReader(block_bytes)
    signers_raw = top.read_prefixed()
    top.require_eof()

    signers_reader = _LenReader(signers_raw)
    if signers_reader.remaining == 0:
        raise _BlockError("invalid_signing_block")

    max_signers = _MAX_V2_SIGNERS if scheme == "v2" else 1
    signer_blobs: list[bytes] = []
    while signers_reader.remaining > 0:
        if len(signer_blobs) >= max_signers:
            next_len = signers_reader.read_u32()
            if next_len > signers_reader.remaining:
                raise _BlockError("invalid_signing_block")
            raise _BlockError("ambiguous_multiple_signers")
        signer_blobs.append(signers_reader.read_prefixed())

    parsed_signers = [_parse_and_verify_single_signer(scheme, blob) for blob in signer_blobs]
    signer_shas_ordered: list[str] = []
    expected_digests_ordered: list[tuple[str, bytes]] = []
    stripping_ids: list[int] = []
    any_debug = False
    scheme_test_reason: str | None = None
    for signer in parsed_signers:
        any_debug = any_debug or signer.is_debug_cert
        scheme_test_reason = _merge_test_signer_reason(
            scheme_test_reason, signer.test_signer_reason
        )
        if signer.cert_sha256 not in signer_shas_ordered:
            signer_shas_ordered.append(signer.cert_sha256)
        for digest_pair in signer.expected_digests:
            if digest_pair not in expected_digests_ordered:
                expected_digests_ordered.append(digest_pair)
        stripping_ids.extend(signer.stripping_protection_ids)

    first = parsed_signers[0]
    return _ParsedScheme(
        scheme=scheme,
        cert_sha256=signer_shas_ordered[0],
        signer_cert_sha256s=tuple(signer_shas_ordered),
        is_debug_cert=any_debug,
        expected_digests=tuple(expected_digests_ordered),
        stripping_protection_ids=tuple(stripping_ids),
        min_sdk=first.min_sdk,
        max_sdk=first.max_sdk,
        rotation_min_sdk_version=first.rotation_min_sdk_version,
        lineage_cert_sha256s=first.lineage_cert_sha256s,
        test_signer_reason=scheme_test_reason,
    )


def _member_key_for_manifest(orig_name: str) -> tuple[str, bool]:
    """Canonical ZIP member key from raw central-directory spelling (PR #331 parity)."""
    text = orig_name.partition("\x00")[0].replace("\\", "/")
    is_dir = text.endswith("/")
    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
        else:
            parts.append(part)
    return "/".join(parts), is_dir


def _canonical_manifest_alias(orig_name: str) -> bool:
    """Detect AndroidManifest.xml including path-alias and NUL-suffix variants."""
    key, _is_dir = _member_key_for_manifest(orig_name)
    return key == "AndroidManifest.xml" or (
        "\x00" in orig_name and "AndroidManifest.xml" in orig_name
    )


def _parse_central_directory_manifest(
    cd_bytes: bytes,
    entries_total: int,
    sig_block_offset: int,
    max_cd_entries: int,
) -> tuple[_ManifestCdEntry | None, str | None]:
    """Validate bounded Central Directory headers and locate unique AndroidManifest.xml."""
    cd_len = len(cd_bytes)
    pos = 0
    actual_entries = 0
    matches: list[_ManifestCdEntry] = []

    while pos < cd_len:
        actual_entries += 1
        if actual_entries > max_cd_entries:
            raise _BlockError("central_directory_budget_exceeded")
        if pos + 46 > cd_len or cd_bytes[pos : pos + 4] != b"PK\x01\x02":
            raise _BlockError("invalid_zip_eocd")
        (
            _ver_made,
            _ver_need,
            flags,
            compress_type,
            _mod_time,
            _mod_date,
            crc32,
            comp_size,
            uncomp_size,
            name_len,
            extra_len,
            comment_len,
            _disk_start,
            _int_attr,
            _ext_attr,
            local_hdr_off,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", cd_bytes, pos + 4)
        next_pos = pos + 46 + name_len + extra_len + comment_len
        if next_pos > cd_len:
            raise _BlockError("invalid_zip_eocd")
        name_raw = cd_bytes[pos + 46 : pos + 46 + name_len]
        try:
            orig_name = name_raw.decode("utf-8" if (flags & 0x800) else "cp437", errors="strict")
        except UnicodeDecodeError:
            raise _BlockError("invalid_zip_eocd") from None
        if _canonical_manifest_alias(orig_name):
            if (
                comp_size == 0xFFFFFFFF
                or uncomp_size == 0xFFFFFFFF
                or local_hdr_off == 0xFFFFFFFF
            ):
                raise _BlockError("zip64_unsupported")
            _key, is_dir = _member_key_for_manifest(orig_name)
            matches.append(
                _ManifestCdEntry(
                    orig_name=orig_name,
                    is_dir=is_dir,
                    flags=flags,
                    compress_type=compress_type,
                    crc32=crc32,
                    compressed_size=comp_size,
                    uncompressed_size=uncomp_size,
                    local_header_offset=local_hdr_off,
                )
            )
        pos = next_pos

    if pos != cd_len or actual_entries != entries_total:
        raise _BlockError("invalid_zip_eocd")
    if len(matches) == 0:
        return None, "missing_manifest"
    if len(matches) > 1 or matches[0].orig_name != "AndroidManifest.xml" or matches[0].is_dir:
        return None, "ambiguous_manifest_entries"

    entry = matches[0]
    if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        return None, "unsupported_manifest_compression"
    if (
        entry.uncompressed_size > _MAX_MANIFEST_BYTES
        or entry.compressed_size > _MAX_MANIFEST_BYTES + 65536
    ):
        return None, "manifest_size_exceeded"
    if entry.local_header_offset + 30 > sig_block_offset:
        return None, "manifest_unreadable"
    return entry, None


def _compute_merkle_digests_and_file_sha256(
    fh: Any,
    file_size: int,
    sig_block_offset: int,
    sig_block_bytes: bytes,
    cd_bytes: bytes,
    raw_eocd: bytes,
    patched_eocd: bytes,
    hash_names: set[str],
    manifest_cd: _ManifestCdEntry | None = None,
    *,
    check_fd_stat: bool = True,
) -> tuple[dict[str, bytes], str, bytes | None]:
    """Stream section 1 once while hashing in-memory sig block, CD, EOCD, and capturing manifest.

    Every byte of the APK is read from the OS descriptor at most once so in-place
    same-length writes cannot splice hashes and manifest bytes across snapshots.
    """
    file_hasher = hashlib.sha256()
    chunked_hash_names = hash_names - {"verity_sha256"}
    need_verity = "verity_sha256" in hash_names
    chunk_lists: dict[str, list[bytes]] = {name: [] for name in chunked_hash_names}
    total_chunks = 0
    verity_buf = bytearray()
    verity_leaves: list[bytes] = []
    verity_content_len = 0

    def _feed_verity(data: bytes) -> None:
        nonlocal verity_content_len
        if not need_verity or not data:
            return
        verity_content_len += len(data)
        if verity_buf:
            need = _VERITY_CHUNK_SIZE - len(verity_buf)
            if len(data) < need:
                verity_buf.extend(data)
                return
            verity_buf.extend(data[:need])
            verity_leaves.append(hashlib.sha256(_VERITY_SALT + bytes(verity_buf)).digest())
            verity_buf.clear()
            mv = memoryview(data)[need:]
        else:
            mv = memoryview(data)
        n_mv = len(mv)
        full_end = n_mv - (n_mv % _VERITY_CHUNK_SIZE)
        for off in range(0, full_end, _VERITY_CHUNK_SIZE):
            verity_leaves.append(
                hashlib.sha256(_VERITY_SALT + mv[off : off + _VERITY_CHUNK_SIZE]).digest()
            )
        if full_end < n_mv:
            verity_buf.extend(mv[full_end:])

    def _feed_chunk(chunk: bytes) -> None:
        nonlocal total_chunks
        if chunked_hash_names:
            total_chunks += 1
            prefix = b"\xa5" + struct.pack("<I", len(chunk))
            for name in chunked_hash_names:
                h = hashlib.new(name)
                h.update(prefix)
                h.update(chunk)
                chunk_lists[name].append(h.digest())
        _feed_verity(chunk)

    cap_start = 0
    cap_end = 0
    captured: bytearray | None = None
    if manifest_cd is not None:
        cap_start = manifest_cd.local_header_offset
        cap_end = min(
            sig_block_offset,
            cap_start + 30 + 65535 + 65535 + manifest_cd.compressed_size,
        )
        captured = bytearray()

    fh.seek(0)
    offset = 0
    while offset < sig_block_offset:
        to_read = min(_CHUNK_SIZE, sig_block_offset - offset)
        buf = fh.read(to_read)
        if len(buf) != to_read:
            raise _BlockError("file_unreadable")
        file_hasher.update(buf)
        _feed_chunk(buf)
        if captured is not None:
            seg_start = max(offset, cap_start)
            seg_end = min(offset + to_read, cap_end)
            if seg_start < seg_end:
                captured.extend(buf[seg_start - offset : seg_end - offset])
        offset += to_read

    file_hasher.update(sig_block_bytes)

    file_hasher.update(cd_bytes)
    pos = 0
    while pos < len(cd_bytes):
        _feed_chunk(cd_bytes[pos : pos + _CHUNK_SIZE])
        pos += _CHUNK_SIZE

    if len(raw_eocd) != len(patched_eocd):
        raise _BlockError("file_unreadable")
    file_hasher.update(raw_eocd)
    pos = 0
    while pos < len(patched_eocd):
        _feed_chunk(patched_eocd[pos : pos + _CHUNK_SIZE])
        pos += _CHUNK_SIZE

    if check_fd_stat:
        st_end = os.fstat(fh.fileno())
        if st_end.st_size != file_size:
            raise _BlockError("file_unreadable")
    fh.seek(file_size)
    if fh.read(1) != b"":
        raise _BlockError("file_unreadable")

    top_digests: dict[str, bytes] = {}
    if chunked_hash_names:
        top_prefix = b"\x5a" + struct.pack("<I", total_chunks)
        for name in chunked_hash_names:
            h = hashlib.new(name)
            h.update(top_prefix)
            for item in chunk_lists[name]:
                h.update(item)
            top_digests[name] = h.digest()
    if need_verity:
        if verity_buf or not verity_leaves:
            verity_buf.extend(b"\x00" * (_VERITY_CHUNK_SIZE - len(verity_buf)))
            verity_leaves.append(hashlib.sha256(_VERITY_SALT + bytes(verity_buf)).digest())
            verity_buf.clear()
        level = b"".join(verity_leaves)
        while len(level) > 32:
            rem = len(level) % _VERITY_CHUNK_SIZE
            if rem:
                level += b"\x00" * (_VERITY_CHUNK_SIZE - rem)
            level = b"".join(
                hashlib.sha256(_VERITY_SALT + level[i : i + _VERITY_CHUNK_SIZE]).digest()
                for i in range(0, len(level), _VERITY_CHUNK_SIZE)
            )
        top_digests["verity_sha256"] = level + struct.pack("<Q", verity_content_len)
    return top_digests, file_hasher.hexdigest(), (bytes(captured) if captured is not None else None)


def _parse_binary_axml_manifest_identity(
    raw: bytes,
) -> tuple[str | None, str | None, str | None]:
    """Pure-stdlib bounded binary AXML <manifest package=... split=...> parser."""
    n = len(raw)
    if n < 8:
        return None, None, "manifest_unreadable"
    file_type, file_hdr_size, file_size = struct.unpack_from("<HHI", raw, 0)
    if (
        file_type != _RES_XML_TYPE
        or file_hdr_size < 8
        or file_size < file_hdr_size
        or file_size > n
    ):
        return None, None, "manifest_unreadable"

    str_pool_parsed = False
    string_count = 0
    is_utf8 = False
    offsets_base = 0
    data_base = 0
    pool_end = 0

    def _decode_pool_str(idx: int) -> str | None:
        if idx == _AXML_NO_NS:
            return None
        if not str_pool_parsed or idx < 0 or idx >= string_count:
            raise _BlockError("manifest_unreadable")
        rel_off = struct.unpack_from("<I", raw, offsets_base + 4 * idx)[0]
        p = data_base + rel_off
        if p < data_base or p >= pool_end:
            raise _BlockError("manifest_unreadable")
        if is_utf8:
            if p >= pool_end:
                raise _BlockError("manifest_unreadable")
            char_len_b = raw[p]
            p += 1
            if char_len_b & 0x80:
                if p >= pool_end:
                    raise _BlockError("manifest_unreadable")
                p += 1
            if p >= pool_end:
                raise _BlockError("manifest_unreadable")
            byte_len_b = raw[p]
            p += 1
            if byte_len_b & 0x80:
                if p >= pool_end:
                    raise _BlockError("manifest_unreadable")
                byte_len = ((byte_len_b & 0x7F) << 8) | raw[p]
                p += 1
            else:
                byte_len = byte_len_b
            if byte_len > _MAX_MANIFEST_BYTES or p + byte_len > pool_end:
                raise _BlockError("manifest_unreadable")
            try:
                text = raw[p : p + byte_len].decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                raise _BlockError("manifest_unreadable") from None
            if "\x00" in text:
                raise _BlockError("manifest_unreadable")
            return text

        if p + 2 > pool_end:
            raise _BlockError("manifest_unreadable")
        char_len = struct.unpack_from("<H", raw, p)[0]
        p += 2
        if char_len & 0x8000:
            if p + 2 > pool_end:
                raise _BlockError("manifest_unreadable")
            char_len = ((char_len & 0x7FFF) << 16) | struct.unpack_from("<H", raw, p)[0]
            p += 2
        byte_len = char_len * 2
        if byte_len > _MAX_MANIFEST_BYTES or p + byte_len > pool_end:
            raise _BlockError("manifest_unreadable")
        try:
            text = raw[p : p + byte_len].decode("utf-16-le", errors="strict")
        except UnicodeDecodeError:
            raise _BlockError("manifest_unreadable") from None
        if "\x00" in text:
            raise _BlockError("manifest_unreadable")
        return text

    pos = file_hdr_size
    chunk_iter = 0
    try:
        while pos + 8 <= file_size:
            chunk_iter += 1
            if chunk_iter > 65_536:
                return None, None, "manifest_unreadable"
            ctype, chdr_size, csize = struct.unpack_from("<HHI", raw, pos)
            if chdr_size < 8 or csize < chdr_size or pos + csize > file_size:
                return None, None, "manifest_unreadable"

            if ctype == _RES_STRING_POOL_TYPE:
                if str_pool_parsed or chdr_size < 28:
                    return None, None, "manifest_unreadable"
                string_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
                    "<IIIII", raw, pos + 8
                )
                if (
                    string_count == 0
                    or string_count > 1_000_000
                    or style_count > 1_000_000
                    or chdr_size + 4 * string_count + 4 * style_count > csize
                    or strings_start < chdr_size + 4 * string_count + 4 * style_count
                    or strings_start > csize
                ):
                    return None, None, "manifest_unreadable"
                if styles_start != 0 and (styles_start < strings_start or styles_start > csize):
                    return None, None, "manifest_unreadable"
                offsets_base = pos + chdr_size
                data_base = pos + strings_start
                pool_end = pos + csize
                is_utf8 = bool(flags & _RES_STRING_POOL_UTF8_FLAG)
                str_pool_parsed = True
            elif ctype in (
                _RES_XML_RESOURCE_MAP_TYPE,
                _RES_XML_START_NAMESPACE_TYPE,
                _RES_XML_END_NAMESPACE_TYPE,
            ):
                pass
            elif ctype == _RES_XML_START_ELEMENT_TYPE:
                if not str_pool_parsed or chdr_size < 16 or chdr_size + 20 > csize:
                    return None, None, "manifest_unreadable"
                (
                    elem_ns_idx,
                    elem_name_idx,
                    attr_start,
                    attr_size,
                    attr_count,
                    _id_idx,
                    _cls_idx,
                    _style_idx,
                ) = struct.unpack_from("<IIHHHHHH", raw, pos + chdr_size)
                if elem_ns_idx != _AXML_NO_NS or _decode_pool_str(elem_name_idx) != "manifest":
                    return None, None, "manifest_unreadable"
                if attr_start < 20 or attr_size < 20:
                    return None, None, "manifest_unreadable"
                attrs_base = pos + chdr_size + attr_start
                if attrs_base + attr_count * attr_size > pos + csize:
                    return None, None, "manifest_unreadable"

                pkg_count = 0
                pkg_attr: tuple[int, int, int] | None = None
                split_count = 0
                split_attr: tuple[int, int, int] | None = None
                for idx in range(attr_count):
                    ap = attrs_base + idx * attr_size
                    (
                        a_ns,
                        a_name_idx,
                        a_raw_idx,
                        _v_size,
                        _v_res0,
                        a_val_type,
                        a_val_data,
                    ) = struct.unpack_from("<IIIHBBI", raw, ap)
                    a_name = _decode_pool_str(a_name_idx)
                    if a_ns == _AXML_NO_NS and a_name == "package":
                        pkg_count += 1
                        if pkg_count > 1:
                            return None, None, "ambiguous_manifest_entries"
                        pkg_attr = (a_raw_idx, a_val_type, a_val_data)
                    elif a_ns == _AXML_NO_NS and a_name == "split":
                        split_count += 1
                        if split_count > 1:
                            return None, None, "ambiguous_manifest_entries"
                        split_attr = (a_raw_idx, a_val_type, a_val_data)

                if pkg_count == 0 or pkg_attr is None:
                    return None, None, "manifest_unreadable"
                raw_idx, val_type, val_data = pkg_attr
                raw_val = _decode_pool_str(raw_idx) if raw_idx != _AXML_NO_NS else None
                if val_type == _RES_TYPE_STRING:
                    if val_data == _AXML_NO_NS:
                        return None, None, "manifest_unreadable"
                    typed_val = _decode_pool_str(val_data)
                else:
                    typed_val = None
                if raw_val is not None and typed_val is not None and raw_val != typed_val:
                    return None, None, "ambiguous_manifest_entries"
                pkg = (typed_val if typed_val is not None else (raw_val or "")).strip()
                if not pkg:
                    return None, None, "manifest_unreadable"

                split_name: str | None = None
                if split_attr is not None:
                    s_raw_idx, s_val_type, s_val_data = split_attr
                    s_raw = _decode_pool_str(s_raw_idx) if s_raw_idx != _AXML_NO_NS else None
                    if s_val_type != _RES_TYPE_STRING or s_val_data == _AXML_NO_NS:
                        return None, None, "manifest_unreadable"
                    s_typed = _decode_pool_str(s_val_data)
                    if s_raw is not None and s_typed is not None and s_raw != s_typed:
                        return None, None, "ambiguous_manifest_entries"
                    s_clean = (s_typed or "").strip()
                    if not s_clean or _SPLIT_ID_RE.fullmatch(s_clean) is None:
                        return None, None, "manifest_unreadable"
                    split_name = s_clean
                return pkg, split_name, None
            else:
                return None, None, "manifest_unreadable"

            pos += csize
    except _BlockError as err:
        return None, None, err.reason_code

    return None, None, "manifest_unreadable"


def _parse_binary_axml_package_name(raw: bytes) -> tuple[str | None, str | None]:
    """Compatibility wrapper returning (package_name, error_code)."""
    pkg, _split_name, err = _parse_binary_axml_manifest_identity(raw)
    return pkg, err


def _extract_signed_manifest_identity_from_slice(
    manifest_cd: _ManifestCdEntry, manifest_slice: bytes | None
) -> tuple[str | None, str | None, str | None]:
    """Decode AndroidManifest.xml package and optional split name from the already-hashed slice."""
    if manifest_slice is None or len(manifest_slice) < 30 or manifest_slice[:4] != b"PK\x03\x04":
        return None, None, "manifest_unreadable"
    l_flags, l_method = struct.unpack_from("<HH", manifest_slice, 6)
    l_crc32, l_comp_size, l_uncomp_size = struct.unpack_from("<III", manifest_slice, 14)
    l_name_len, l_extra_len = struct.unpack_from("<HH", manifest_slice, 26)
    if l_method != manifest_cd.compress_type:
        return None, None, "manifest_unreadable"
    if (l_flags & 0x08) == 0 and (
        l_crc32 != manifest_cd.crc32
        or l_comp_size != manifest_cd.compressed_size
        or l_uncomp_size != manifest_cd.uncompressed_size
    ):
        return None, None, "invalid_zip_structure"
    data_start = 30 + l_name_len + l_extra_len
    data_end = data_start + manifest_cd.compressed_size
    if data_end > len(manifest_slice):
        return None, None, "manifest_unreadable"
    local_name_raw = manifest_slice[30 : 30 + l_name_len]
    try:
        local_name = local_name_raw.decode(
            "utf-8" if (l_flags & 0x800) else "cp437", errors="strict"
        )
    except UnicodeDecodeError:
        return None, None, "manifest_unreadable"
    if local_name != "AndroidManifest.xml":
        return None, None, "ambiguous_manifest_entries"

    comp_data = manifest_slice[data_start:data_end]
    try:
        if manifest_cd.compress_type == zipfile.ZIP_STORED:
            raw = comp_data
        else:
            decomp = zlib.decompressobj(-15)
            raw = decomp.decompress(comp_data, _MAX_MANIFEST_BYTES + 1)
            if len(raw) > _MAX_MANIFEST_BYTES or decomp.unconsumed_tail:
                return None, None, "manifest_size_exceeded"
            tail_raw = decomp.flush()
            if len(raw) + len(tail_raw) > _MAX_MANIFEST_BYTES:
                return None, None, "manifest_size_exceeded"
            raw += tail_raw
            if not decomp.eof:
                return None, None, "manifest_unreadable"
    except (zlib.error, ValueError):
        return None, None, "manifest_unreadable"

    if (
        not raw
        or len(raw) != manifest_cd.uncompressed_size
        or (zlib.crc32(raw) & 0xFFFFFFFF) != manifest_cd.crc32
    ):
        return None, None, "manifest_unreadable"

    if raw.lstrip().startswith(b"<"):
        try:
            xml_text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None, None, "manifest_unreadable"
        try:
            from fxapk.core.xmlutil import UnsafeXmlError, safe_fromstring

            root = safe_fromstring(xml_text)
        except (UnsafeXmlError, ValueError, Exception) as exc:
            logger.debug("Plaintext XML manifest parse failed: %s", type(exc).__name__)
            return None, None, "manifest_unreadable"
        if root.tag != "manifest":
            return None, None, "manifest_unreadable"
        pkg = (root.get("package") or "").strip()
        if not pkg:
            return None, None, "manifest_unreadable"
        split_raw = root.get("split")
        split_name: str | None = None
        if split_raw is not None:
            split_clean = split_raw.strip()
            if not split_clean or _SPLIT_ID_RE.fullmatch(split_clean) is None:
                return None, None, "manifest_unreadable"
            split_name = split_clean
        return pkg, split_name, None

    return _parse_binary_axml_manifest_identity(raw)


def _extract_signed_package_name_from_slice(
    manifest_cd: _ManifestCdEntry, manifest_slice: bytes | None
) -> tuple[str | None, str | None]:
    """Compatibility wrapper returning (package_name, error_code)."""
    pkg, _split_name, err = _extract_signed_manifest_identity_from_slice(
        manifest_cd, manifest_slice
    )
    return pkg, err


def _hash_open_regular_stream(
    fh: Any, expected_size: int, max_bytes: int
) -> tuple[str | None, str | None]:
    """Compute SHA-256 from an already-open regular FD without re-opening the path."""
    try:
        fh.seek(0)
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, "size_exceeded"
            digest.update(chunk)
    except OSError:
        return None, "file_unreadable"
    if total != expected_size:
        return None, "file_unreadable"
    return digest.hexdigest(), None


def _verify_apk_v2_v3_stream(
    fh: Any,
    file_size: int,
    *,
    check_fd_stat: bool,
    max_bytes: int,
    max_cd_bytes: int,
    max_cd_entries: int,
    max_sig_block_pairs: int,
) -> ApkSignatureVerification:
    """Verify APK Signature Scheme v2/v3/v3.1 on an open seekable binary stream."""
    sample_sha256: str | None = None
    if file_size <= 0:
        return ApkSignatureVerification(
            False, (), None, False, None, None, "invalid_zip_eocd"
        )
    if file_size > max_bytes:
        return ApkSignatureVerification(
            False, (), None, False, None, None, "size_exceeded"
        )

    try:
        (
            sig_block_offset,
            _cd_offset,
            _eocd_offset,
            sig_block_bytes,
            cd_bytes,
            raw_eocd,
            patched_eocd,
            entries_total,
            id_values,
        ) = _locate_zip_sections(
            fh,
            file_size,
            max_cd_bytes=max_cd_bytes,
            max_cd_entries=max_cd_entries,
            max_sig_block_pairs=max_sig_block_pairs,
        )
        manifest_cd, manifest_cd_err = _parse_central_directory_manifest(
            cd_bytes, entries_total, sig_block_offset, max_cd_entries
        )
        has_v2 = _APK_SIG_V2_BLOCK_ID in id_values
        has_v3 = _APK_SIG_V3_BLOCK_ID in id_values
        has_v31 = _APK_SIG_V31_BLOCK_ID in id_values
        if not (has_v2 or has_v3 or has_v31):
            raise _BlockError("missing_v2_v3_block")
        if has_v31 and not has_v3:
            raise _BlockError("stripped_v3_detected")

        v2: _ParsedScheme | None = None
        v3: _ParsedScheme | None = None
        v31: _ParsedScheme | None = None
        parsed_schemes: list[_ParsedScheme] = []
        if has_v2:
            v2 = _parse_and_verify_scheme("v2", id_values[_APK_SIG_V2_BLOCK_ID])
            parsed_schemes.append(v2)
        if has_v3:
            v3 = _parse_and_verify_scheme("v3", id_values[_APK_SIG_V3_BLOCK_ID])
            parsed_schemes.append(v3)
        if has_v31:
            v31 = _parse_and_verify_scheme("v3.1", id_values[_APK_SIG_V31_BLOCK_ID])
            parsed_schemes.append(v31)

        for item in parsed_schemes:
            for sid in item.stripping_protection_ids:
                if sid == 3 and not has_v3:
                    raise _BlockError("stripped_v3_detected")
                if sid == 31 and not has_v31:
                    raise _BlockError("stripped_v31_detected")
                if sid > 3 and sid != 31:
                    raise _BlockError("stripped_higher_scheme_detected")

        # Enforce SDK coverage & V3.1 anti-stripping (check 0x559F8B02 BEFORE max_sdk).
        if v3 is not None and v31 is None:
            assert v3.max_sdk is not None
            if v3.rotation_min_sdk_version is not None:
                raise _BlockError("stripped_v31_detected")
            if v3.max_sdk < 33:
                raise _BlockError("v3_sdk_range_unsupported")
        elif v3 is not None and v31 is not None:
            assert v3.max_sdk is not None and v31.min_sdk is not None and v31.max_sdk is not None
            if (
                v3.rotation_min_sdk_version is not None
                and v3.rotation_min_sdk_version != v31.min_sdk
            ):
                raise _BlockError("stripped_v31_detected")
            if (
                v3.max_sdk >= 0x7FFFFFFF
                or v31.min_sdk < 33
                or v31.min_sdk != v3.max_sdk + 1
                or v31.max_sdk != 0x7FFFFFFF
            ):
                raise _BlockError("v3_sdk_range_unsupported")

        hash_names = {
            hash_name for item in parsed_schemes for hash_name, _digest in item.expected_digests
        }
        actual_digests, sample_sha256, manifest_slice = (
            _compute_merkle_digests_and_file_sha256(
                fh,
                file_size,
                sig_block_offset,
                sig_block_bytes,
                cd_bytes,
                raw_eocd,
                patched_eocd,
                hash_names,
                manifest_cd=manifest_cd,
                check_fd_stat=check_fd_stat,
            )
        )
        for item in parsed_schemes:
            for hash_name, expected_digest in item.expected_digests:
                computed = actual_digests[hash_name]
                if not hmac.compare_digest(computed, expected_digest):
                    raise _BlockError("content_digest_mismatch")

        # Cross-scheme cryptographic signer / ProofOfRotation lineage continuity.
        if v2 is not None and v3 is not None:
            if len(v2.signer_cert_sha256s) != 1 or not (
                v2.cert_sha256 == v3.cert_sha256
                or (
                    bool(v3.lineage_cert_sha256s)
                    and v2.cert_sha256 == v3.lineage_cert_sha256s[0]
                )
            ):
                raise _BlockError("scheme_signer_mismatch")
        if v3 is not None and v31 is not None:
            v3_lin = v3.lineage_cert_sha256s
            v31_lin = v31.lineage_cert_sha256s
            if not (
                v31.cert_sha256 == v3.cert_sha256
                or (
                    bool(v3_lin)
                    and len(v31_lin) >= len(v3_lin)
                    and v31_lin[: len(v3_lin)] == v3_lin
                )
            ):
                raise _BlockError("scheme_signer_mismatch")

        active_scheme = v31 or v3 or v2
        assert active_scheme is not None
        verified_cert_sha256 = active_scheme.cert_sha256
        all_signers_ordered: list[str] = [verified_cert_sha256]
        for item in reversed(parsed_schemes):
            for candidate_sha in (
                *item.signer_cert_sha256s,
                *reversed(item.lineage_cert_sha256s),
            ):
                if candidate_sha not in all_signers_ordered:
                    all_signers_ordered.append(candidate_sha)
        all_verified_signers = tuple(all_signers_ordered)
        is_debug = any(item.is_debug_cert for item in parsed_schemes)
        test_signer_reason: str | None = None
        for item in parsed_schemes:
            test_signer_reason = _merge_test_signer_reason(
                test_signer_reason, item.test_signer_reason
            )
        if is_debug:
            test_signer_reason = _merge_test_signer_reason(test_signer_reason, "debug_signer")
        schemes = tuple(item.scheme for item in parsed_schemes)

        if manifest_cd_err is not None or manifest_cd is None:
            raise _BlockError(manifest_cd_err or "manifest_unreadable")
        signed_pkg, signed_split, manifest_err = _extract_signed_manifest_identity_from_slice(
            manifest_cd, manifest_slice
        )
        if manifest_err is not None or not signed_pkg:
            raise _BlockError(manifest_err or "manifest_unreadable")
    except _BlockError as err:
        if sample_sha256 is None:
            computed_sha, hash_err = _hash_open_regular_stream(
                fh, file_size, max_bytes
            )
            if hash_err is not None:
                return ApkSignatureVerification(
                    False, (), None, False, None, None, hash_err
                )
            sample_sha256 = computed_sha
        return ApkSignatureVerification(
            False, (), None, False, None, sample_sha256, err.reason_code
        )

    return ApkSignatureVerification(
        verified=True,
        verified_schemes=schemes,
        signer_cert_sha256=verified_cert_sha256,
        is_debug_cert=is_debug,
        signed_package_name=signed_pkg,
        sample_sha256=sample_sha256,
        reason_code="verified",
        all_verified_signer_sha256s=all_verified_signers,
        signed_split_name=signed_split,
        test_signer_reason=test_signer_reason,
    )


def verify_apk_v2_v3_signature_bytes(
    raw: bytes,
    *,
    max_bytes: int = MAX_APK_VERIFY_BYTES,
    max_cd_bytes: int = MAX_CD_BYTES,
    max_cd_entries: int = MAX_CD_ENTRIES,
    max_sig_block_pairs: int = MAX_SIGNING_BLOCK_PAIRS,
) -> ApkSignatureVerification:
    """Cryptographically verify APK Signature Scheme v2/v3/v3.1 purely in memory."""
    if type(raw) is not bytes:
        return ApkSignatureVerification(
            False, (), None, False, None, None, "file_unreadable"
        )
    return _verify_apk_v2_v3_stream(
        io.BytesIO(raw),
        len(raw),
        check_fd_stat=False,
        max_bytes=max_bytes,
        max_cd_bytes=max_cd_bytes,
        max_cd_entries=max_cd_entries,
        max_sig_block_pairs=max_sig_block_pairs,
    )


def verify_apk_v2_v3_signature(
    apk_path: Path,
    *,
    max_bytes: int = MAX_APK_VERIFY_BYTES,
    max_cd_bytes: int = MAX_CD_BYTES,
    max_cd_entries: int = MAX_CD_ENTRIES,
    max_sig_block_pairs: int = MAX_SIGNING_BLOCK_PAIRS,
) -> ApkSignatureVerification:
    """Cryptographically verify APK Signature Scheme v2/v3 offline.

    Never trusts META-INF v1-only signatures or unverified certificate blobs.
    Operates on a single open file descriptor (O_NOFOLLOW | O_NONBLOCK | O_BINARY)
    with full ancestor symlink / NTFS reparse-point checks to prevent TOCTOU,
    FIFO hangs, and hash/verdict splicing.
    """
    try:
        path = Path(apk_path)
        if has_unsafe_link_in_chain(path, allow_missing=False) or path.is_symlink():
            return ApkSignatureVerification(
                False, (), None, False, None, None, "file_unreadable"
            )
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return ApkSignatureVerification(
            False, (), None, False, None, None, "file_unreadable"
        )

    try:
        fh = os.fdopen(fd, "rb")
    except OSError:
        try:
            os.close(fd)
        except OSError:
            logger.debug("Ignoring close error after failed fdopen")
        return ApkSignatureVerification(
            False, (), None, False, None, None, "file_unreadable"
        )

    try:
        with fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or is_symlink_or_reparse_stat(st):
                return ApkSignatureVerification(
                    False, (), None, False, None, None, "file_unreadable"
                )
            return _verify_apk_v2_v3_stream(
                fh,
                st.st_size,
                check_fd_stat=True,
                max_bytes=max_bytes,
                max_cd_bytes=max_cd_bytes,
                max_cd_entries=max_cd_entries,
                max_sig_block_pairs=max_sig_block_pairs,
            )
    except OSError:
        return ApkSignatureVerification(
            False, (), None, False, None, None, "file_unreadable"
        )
