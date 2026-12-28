"""被动 TLS 叶子证书的 RD11 结构模板家族编号（只含结构特征，不含 DN 原文）。"""

from __future__ import annotations

import logging
from typing import Any

from fxapk.core._rd11_cert_template import (
    TEMPLATE_FAMILY_ID_RE,
    CertTemplatePolicyError,
    compute_template_family_id,
    extract_cert_features,
)

logger = logging.getLogger(__name__)

MAX_CERT_DER_BYTES = 64 * 1024
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"


def _dn_text(name: Any) -> str:
    return ",".join(rdn.rfc4514_string() for rdn in name.rdns)


def _validity(cert: Any, which: str) -> str:
    value = getattr(cert, f"{which}_utc", None)
    if value is None:
        value = getattr(cert, which)
    return value.strftime(_TIME_FORMAT)


def _public_key_fields(cert: Any) -> tuple[str, int]:
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ec", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519", 256
    return "", 0


def _signature_algorithm(cert: Any) -> str:
    oid = cert.signature_algorithm_oid.dotted_string
    if oid == "1.3.101.112":
        return "ed25519"
    digest = getattr(cert.signature_hash_algorithm, "name", "")
    if not digest:
        return ""
    return f"ecdsa-with-{digest}" if oid.startswith("1.2.840.10045.4") else f"{digest}WithRSAEncryption"


def _cert_meta(cert: Any, x509: Any) -> dict[str, Any]:
    pub_algo, pub_bits = _public_key_fields(cert)
    extensions = list(cert.extensions)
    fields: dict[str, Any] = {
        "subject": _dn_text(cert.subject),
        "issuer": _dn_text(cert.issuer),
        "not_before": _validity(cert, "not_valid_before"),
        "not_after": _validity(cert, "not_valid_after"),
        "serial_int": cert.serial_number,
        "pub_algo": pub_algo,
        "pub_bits": pub_bits,
        "sig_algo": _signature_algorithm(cert),
        "extension_oids": [ext.oid.dotted_string for ext in extensions],
        "cert_version": 1 if cert.version == x509.Version.v1 else 3,
        "basic_constraints_ca": False,
        "san_count": 0,
    }
    for ext in extensions:
        if isinstance(ext.value, x509.BasicConstraints):
            fields["basic_constraints_ca"] = bool(ext.value.ca)
        elif isinstance(ext.value, x509.SubjectAlternativeName):
            fields["san_count"] = len(ext.value)
    return fields


def template_family_from_der(der_bytes: bytes) -> str | None:
    if not der_bytes or len(der_bytes) > MAX_CERT_DER_BYTES:
        return None
    try:
        from cryptography import x509
        from cryptography.exceptions import UnsupportedAlgorithm
    except ImportError:
        return None
    try:
        cert = x509.load_der_x509_certificate(bytes(der_bytes))
        structural = extract_cert_features(_cert_meta(cert, x509))["structural"]
        family = compute_template_family_id(structural)
    except (ValueError, TypeError, OverflowError, UnsupportedAlgorithm, CertTemplatePolicyError,
            x509.UnsupportedGeneralNameType, x509.InvalidVersion, x509.DuplicateExtension) as exc:
        logger.debug("[tls] 证书模板家族提取失败：%s", type(exc).__name__)
        return None
    return family if TEMPLATE_FAMILY_ID_RE.fullmatch(family) else None
