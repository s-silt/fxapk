"""Offline cryptographic verifier for APK Signature Scheme v2 and v3.

Verifies ZIP structure, 1 MiB chunked Merkle content digests, signer public-key
binding against leaf X.509 certificate, signature over signed_data, algorithm
list parity, v2->v3/v3.1 anti-stripping attributes, and unique signed manifest
package name without TOCTOU re-open or unbounded ZIP decompression.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

MAX_APK_VERIFY_BYTES: int = 512 * 1024 * 1024
_MAX_SIGNING_BLOCK_BYTES: int = 16 * 1024 * 1024
_MAX_MANIFEST_BYTES: int = 4 * 1024 * 1024
_CHUNK_SIZE: int = 1024 * 1024

_EOCD_MAGIC: bytes = b"PK\x05\x06"
_ZIP64_LOCATOR_MAGIC: bytes = b"PK\x06\x07"
_APK_SIG_BLOCK_MAGIC: bytes = b"APK Sig Block 42"

_APK_SIG_V2_BLOCK_ID: int = 0x7109871A
_APK_SIG_V3_BLOCK_ID: int = 0xF05368C0
_APK_SIG_V31_BLOCK_ID: int = 0x1B93AD61
_STRIPPING_PROTECTION_ATTR_ID: int = 0xBEEFF00D
_PROOF_OF_ROTATION_ATTR_ID: int = 0x3BA06F8C
_ROTATION_MIN_SDK_VERSION_ATTR_ID: int = 0x559F8B02

# Supported Android APK Signature Scheme v2/v3 algorithm IDs -> (sig_kind, hash_name, priority).
# Priority follows AOSP digest strength ordering: SHA-512 strictly outranks SHA-256.
_SUPPORTED_ALGOS: dict[int, tuple[str, str, int]] = {
    0x0301: ("dsa", "sha256", 20),
    0x0103: ("rsa_pkcs1", "sha256", 30),
    0x0101: ("rsa_pss", "sha256", 40),
    0x0201: ("ecdsa", "sha256", 50),
    0x0104: ("rsa_pkcs1", "sha512", 60),
    0x0102: ("rsa_pss", "sha512", 70),
    0x0202: ("ecdsa", "sha512", 80),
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


class _BlockError(ValueError):
    """Internal fixed-code structural or cryptographic verification error."""

    def __init__(self, reason_code: str) -> None:
        super().__init__(reason_code)
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class _ParsedScheme:
    scheme: str
    cert_sha256: str
    is_debug_cert: bool
    digest_hash_name: str
    expected_content_digest: bytes
    stripping_protection_ids: tuple[int, ...]
    min_sdk: int | None = None
    max_sdk: int | None = None
    rotation_min_sdk_version: int | None = None
    lineage_cert_sha256s: tuple[str, ...] = ()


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


def _locate_zip_sections(
    fh: Any, file_size: int
) -> tuple[int, int, int, bytes, dict[int, bytes]]:
    """Locate EOCD, Central Directory, and APK Signing Block ID-value pairs."""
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
    id_values: dict[int, bytes] = {}
    while pos < end:
        if end - pos < 12:
            raise _BlockError("invalid_signing_block")
        pair_len = struct.unpack_from("<Q", pairs_view, pos)[0]
        pos += 8
        if pair_len < 4 or pair_len > end - pos:
            raise _BlockError("invalid_signing_block")
        block_id = struct.unpack_from("<I", pairs_view, pos)[0]
        if block_id in id_values:
            raise _BlockError("invalid_signing_block")
        id_values[block_id] = pairs_view[pos + 4 : pos + pair_len].tobytes()
        pos += pair_len

    patched_eocd = bytearray(eocd_bytes)
    struct.pack_into("<I", patched_eocd, 16, sig_block_offset)
    return sig_block_offset, cd_offset, eocd_offset, bytes(patched_eocd), id_values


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
    hash_alg = hashes.SHA256() if hash_name == "sha256" else hashes.SHA512()
    salt_len = 32 if hash_name == "sha256" else 64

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


def _verify_proof_of_rotation(
    attr_val: bytes, active_leaf_der: bytes
) -> tuple[tuple[str, ...], bool]:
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
    levels_raw = reader.read_prefixed()
    reader.require_eof()

    levels_reader = _LenReader(levels_raw)
    level_blobs: list[bytes] = []
    while levels_reader.remaining > 0:
        if len(level_blobs) >= 32:
            raise _BlockError("invalid_signing_block")
        level_blobs.append(levels_reader.read_prefixed())
    if not level_blobs:
        raise _BlockError("invalid_signing_block")

    lineage_shas: list[str] = []
    seen_shas: set[str] = set()
    any_debug = False
    prev_pub: Any = None
    last_cert_der = b""

    for idx, lvl_blob in enumerate(level_blobs):
        lr = _LenReader(lvl_blob)
        level_sd = lr.read_prefixed()
        _flags = lr.read_u32()
        sig_algo = lr.read_u32()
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
        except (ValueError, TypeError):
            raise _BlockError("public_key_mismatch") from None

        cert_sha = hashlib.sha256(node_cert_der).hexdigest()
        if cert_sha in seen_shas:
            raise _BlockError("invalid_signing_block")
        seen_shas.add(cert_sha)
        lineage_shas.append(cert_sha)

        subject_low = cert.subject.rfc4514_string().lower()
        issuer_low = cert.issuer.rfc4514_string().lower()
        if "android debug" in subject_low or "android debug" in issuer_low:
            any_debug = True

        if idx == 0:
            if sig_bytes != b"":
                raise _BlockError("invalid_signing_block")
        else:
            if sig_algo != parent_algo:
                raise _BlockError("invalid_signing_block")
            if sig_algo not in _SUPPORTED_ALGOS:
                raise _BlockError("unsupported_algorithm")
            _verify_raw_signature(prev_pub, sig_algo, sig_bytes, level_sd)

        prev_pub = cert_pub
        last_cert_der = node_cert_der

    if not hmac.compare_digest(last_cert_der, active_leaf_der):
        raise _BlockError("public_key_mismatch")
    return tuple(lineage_shas), any_debug


def _verify_signature_crypto(
    cert_der: bytes,
    signer_pub_der: bytes,
    algo_id: int,
    sig_bytes: bytes,
    signed_data_bytes: bytes,
) -> tuple[str, bool]:
    """Verify canonical DER, raw SPKI public-key binding, and signature over signed_data."""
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
    except (ValueError, TypeError):
        raise _BlockError("public_key_mismatch") from None

    if not (
        hmac.compare_digest(cert_spki, declared_spki)
        and hmac.compare_digest(cert_spki, signer_pub_der)
    ):
        raise _BlockError("public_key_mismatch")

    _verify_raw_signature(cert_pub, algo_id, sig_bytes, signed_data_bytes)

    subject_low = cert.subject.rfc4514_string().lower()
    issuer_low = cert.issuer.rfc4514_string().lower()
    is_debug = "android debug" in subject_low or "android debug" in issuer_low
    return hashlib.sha256(cert_der).hexdigest(), is_debug


def _parse_and_verify_scheme(scheme: str, block_bytes: bytes) -> _ParsedScheme:
    """Parse a v2, v3, or v3.1 signing block, verify signer crypto + PoR, return expected digest."""
    is_v3_family = scheme in ("v3", "v3.1")
    top = _LenReader(block_bytes)
    signers_raw = top.read_prefixed()
    top.require_eof()

    signers_reader = _LenReader(signers_raw)
    signer_blobs: list[bytes] = []
    while signers_reader.remaining > 0:
        signer_blobs.append(signers_reader.read_prefixed())
    if len(signer_blobs) == 0:
        raise _BlockError("invalid_signing_block")
    if len(signer_blobs) > 1:
        raise _BlockError("ambiguous_multiple_signers")

    sr = _LenReader(signer_blobs[0])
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
        certs.append(certs_reader.read_prefixed())
    if not certs:
        raise _BlockError("invalid_signing_block")

    attrs_reader = _LenReader(attrs_raw)
    stripping_ids: list[int] = []
    por_attr_bytes: bytes | None = None
    rotation_min_sdk: int | None = None
    while attrs_reader.remaining > 0:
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

    cert_sha256, is_debug = _verify_signature_crypto(
        certs[0], public_key_bytes, best_algo, signatures[best_algo], signed_data_bytes
    )
    lineage_shas: tuple[str, ...] = (cert_sha256,)
    if por_attr_bytes is not None:
        lineage_shas, por_debug = _verify_proof_of_rotation(por_attr_bytes, certs[0])
        is_debug = is_debug or por_debug

    digest_hash_name = _SUPPORTED_ALGOS[best_algo][1]
    return _ParsedScheme(
        scheme=scheme,
        cert_sha256=cert_sha256,
        is_debug_cert=is_debug,
        digest_hash_name=digest_hash_name,
        expected_content_digest=digests[best_algo],
        stripping_protection_ids=tuple(stripping_ids),
        min_sdk=signer_min_sdk,
        max_sdk=signer_max_sdk,
        rotation_min_sdk_version=rotation_min_sdk,
        lineage_cert_sha256s=lineage_shas,
    )


def _compute_merkle_digests_and_file_sha256(
    fh: Any,
    file_size: int,
    sig_block_offset: int,
    cd_offset: int,
    eocd_offset: int,
    patched_eocd: bytes,
    hash_names: set[str],
) -> tuple[dict[str, bytes], str]:
    """Stream APK once for full file SHA-256 and 1 MiB chunked v2/v3 Merkle digests."""
    file_hasher = hashlib.sha256()
    chunk_lists: dict[str, list[bytes]] = {name: [] for name in hash_names}
    total_chunks = 0

    def _feed_chunk(chunk: bytes) -> None:
        nonlocal total_chunks
        total_chunks += 1
        prefix = b"\xa5" + struct.pack("<I", len(chunk))
        for name in hash_names:
            h = hashlib.new(name)
            h.update(prefix)
            h.update(chunk)
            chunk_lists[name].append(h.digest())

    def _stream_range(start: int, end: int, *, include_in_merkle: bool) -> None:
        fh.seek(start)
        remaining = end - start
        while remaining > 0:
            to_read = min(_CHUNK_SIZE, remaining)
            buf = fh.read(to_read)
            if len(buf) != to_read:
                raise _BlockError("file_unreadable")
            file_hasher.update(buf)
            if include_in_merkle:
                _feed_chunk(buf)
            remaining -= to_read

    _stream_range(0, sig_block_offset, include_in_merkle=True)
    _stream_range(sig_block_offset, cd_offset, include_in_merkle=False)
    _stream_range(cd_offset, eocd_offset, include_in_merkle=True)

    fh.seek(eocd_offset)
    raw_eocd = fh.read(file_size - eocd_offset + 1)
    if len(raw_eocd) != file_size - eocd_offset or len(raw_eocd) != len(patched_eocd):
        raise _BlockError("file_unreadable")
    file_hasher.update(raw_eocd)
    pos = 0
    while pos < len(patched_eocd):
        _feed_chunk(patched_eocd[pos : pos + _CHUNK_SIZE])
        pos += _CHUNK_SIZE

    top_digests: dict[str, bytes] = {}
    top_prefix = b"\x5a" + struct.pack("<I", total_chunks)
    for name in hash_names:
        h = hashlib.new(name)
        h.update(top_prefix)
        for item in chunk_lists[name]:
            h.update(item)
        top_digests[name] = h.digest()
    return top_digests, file_hasher.hexdigest()


def _canonical_manifest_alias(name: str) -> bool:
    """Detect AndroidManifest.xml including path-alias variants (PR #331 parity)."""
    cleaned = name.replace("\\", "/").lstrip("/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned == "AndroidManifest.xml" or "\x00" in name and "AndroidManifest.xml" in name


def _extract_signed_package_name_from_stream(fh: Any) -> tuple[str | None, str | None]:
    """Read unique AndroidManifest.xml from the already-open verified file handle.

    Returns ``(package_name, error_reason_code)``. Rejects missing manifests,
    duplicate/aliased manifest entries, unsupported compression methods, and
    unbounded decompression bombs.
    """
    fh.seek(0)
    try:
        with zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            matches = [info for info in infos if _canonical_manifest_alias(info.filename)]
            if len(matches) == 0:
                return None, "missing_manifest"
            if len(matches) > 1 or matches[0].filename != "AndroidManifest.xml":
                return None, "ambiguous_manifest_entries"
            info = matches[0]
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                return None, "unsupported_manifest_compression"
            chunks: list[bytes] = []
            total = 0
            with zf.open(info, "r") as member:
                while True:
                    chunk = member.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > _MAX_MANIFEST_BYTES:
                        return None, "manifest_size_exceeded"
                    chunks.append(chunk)
            raw = b"".join(chunks)
    except (
        OSError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        zlib.error,
        RuntimeError,
        NotImplementedError,
        EOFError,
        ValueError,
    ):
        return None, "manifest_unreadable"

    if not raw:
        return None, "manifest_unreadable"

    xml_text: str | None = None
    if raw.lstrip().startswith(b"<"):
        try:
            xml_text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            xml_text = None
    else:
        try:
            from androguard.core.axml import AXMLPrinter

            raw_xml = AXMLPrinter(raw).get_xml()
            xml_text = (
                raw_xml.decode("utf-8", errors="replace")
                if isinstance(raw_xml, (bytes, bytearray))
                else str(raw_xml)
            )
        except Exception:
            logger.debug("AXML decoding skipped while reading signed manifest package name")
            xml_text = None

    if not xml_text:
        return None, None
    try:
        from fxapk.core.xmlutil import UnsafeXmlError, safe_fromstring

        root = safe_fromstring(xml_text)
    except (UnsafeXmlError, ValueError, Exception):
        return None, None
    if root.tag != "manifest":
        return None, None
    pkg = (root.get("package") or "").strip()
    return (pkg or None), None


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


def verify_apk_v2_v3_signature(
    apk_path: Path, *, max_bytes: int = MAX_APK_VERIFY_BYTES
) -> ApkSignatureVerification:
    """Cryptographically verify APK Signature Scheme v2/v3 offline.

    Never trusts META-INF v1-only signatures or unverified certificate blobs.
    Operates on a single open file descriptor (O_NOFOLLOW | O_NONBLOCK | O_BINARY)
    to prevent symlink TOCTOU, FIFO hangs, and hash/verdict splicing.
    """
    sample_sha256: str | None = None
    try:
        path = Path(apk_path)
        if path.is_symlink():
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
            if not stat.S_ISREG(st.st_mode):
                return ApkSignatureVerification(
                    False, (), None, False, None, None, "file_unreadable"
                )
            if st.st_size <= 0:
                return ApkSignatureVerification(
                    False, (), None, False, None, None, "invalid_zip_eocd"
                )
            if st.st_size > max_bytes:
                return ApkSignatureVerification(
                    False, (), None, False, None, None, "size_exceeded"
                )

            try:
                sig_block_offset, cd_offset, eocd_offset, patched_eocd, id_values = (
                    _locate_zip_sections(fh, st.st_size)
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
                    if v3.rotation_min_sdk_version is not None:
                        raise _BlockError("stripped_v31_detected")
                    if v3.max_sdk != 0x7FFFFFFF:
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

                hash_names = {item.digest_hash_name for item in parsed_schemes}
                actual_digests, sample_sha256 = _compute_merkle_digests_and_file_sha256(
                    fh,
                    st.st_size,
                    sig_block_offset,
                    cd_offset,
                    eocd_offset,
                    patched_eocd,
                    hash_names,
                )
                for item in parsed_schemes:
                    computed = actual_digests[item.digest_hash_name]
                    if not hmac.compare_digest(computed, item.expected_content_digest):
                        raise _BlockError("content_digest_mismatch")

                # Cross-scheme cryptographic signer / ProofOfRotation lineage continuity.
                if v2 is not None and v3 is not None:
                    if not (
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
                    for candidate_sha in (item.cert_sha256, *reversed(item.lineage_cert_sha256s)):
                        if candidate_sha not in all_signers_ordered:
                            all_signers_ordered.append(candidate_sha)
                all_verified_signers = tuple(all_signers_ordered)
                is_debug = any(item.is_debug_cert for item in parsed_schemes)
                schemes = tuple(item.scheme for item in parsed_schemes)

                signed_pkg, manifest_err = _extract_signed_package_name_from_stream(fh)
                if manifest_err is not None:
                    raise _BlockError(manifest_err)
            except _BlockError as err:
                if sample_sha256 is None:
                    computed_sha, hash_err = _hash_open_regular_stream(
                        fh, st.st_size, max_bytes
                    )
                    if hash_err is not None:
                        return ApkSignatureVerification(
                            False, (), None, False, None, None, hash_err
                        )
                    sample_sha256 = computed_sha
                return ApkSignatureVerification(
                    False, (), None, False, None, sample_sha256, err.reason_code
                )
    except OSError:
        return ApkSignatureVerification(
            False, (), None, False, None, sample_sha256, "file_unreadable"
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
    )
