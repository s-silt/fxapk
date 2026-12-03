"""Defensive offline morphology classifier for algorithmically rotated subdomains (RD9).

Pure-stdlib, exact int64 fixed-point inference aligned with ``fxapk.config.algo_channel``
and ``fxapk.analyzers.endpoints``:
- Zero third-party dependencies, zero ``pickle``, zero ``float`` operations, zero network/DNS.
- Canonical NFC UTF-8 JSON verification with ``self_sha256`` integrity check and
  package-data-compatible loading from ``fxapk/rules/algo_domain_Markov.v1.json``.
- Exempts managed cloud suffixes, IPv4-dash-quad dynamic labels, punycode ``xn--`` labels,
  and RFC 8552 leading-underscore service labels.
- Emits strictly review-only bounded heuristic metadata; never generates, predicts,
  enumerates, tasks discovery, or alters closure / grading gates.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import re
import threading
import unicodedata
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "fxapk.rd9.algo_domain_markov.v1"
RULES_FILENAME = "algo_domain_Markov.v1.json"

ALPHABET_SIZE = 41
BOS_CODE = 39
EOS_CODE = 40
BIGRAM_TABLE_SIZE = ALPHABET_SIZE * ALPHABET_SIZE  # 1681
TRIGRAM_TABLE_SIZE = ALPHABET_SIZE * ALPHABET_SIZE * ALPHABET_SIZE  # 68921
LOG2_Q20_TABLE_SIZE = 65  # indices 0..64

INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1

MAX_LLR_ABS = 6_000_000  # micro-nats clamp: +/- 6.0 nats
MAX_LABEL_LEN = 63
MAX_HOST_LEN = 253
MAX_ENTROPY_Q20 = 6 << 20  # log2(64) * 2^20 = 6_291_456

HASH_EXACT_LENGTHS: frozenset[int] = frozenset({8, 10, 12, 16, 20, 24, 26, 32})

FEATURE_NAMES: tuple[str, ...] = (
    "mean_bigram_llr",
    "sum_bigram_llr",
    "mean_trigram_llr",
    "max_win8_trigram_llr",
    "entropy_q20",
    "digit_permille",
    "hex_permille",
    "base32_permille",
    "vowel_permille",
    "digit_consonant_alt_permille",
    "max_consonant_run",
    "max_hex_run",
    "hyphen_count",
    "label_len",
    "is_hash_exact_len",
    "is_hex_mod4",
    "is_b32_mod8",
    "sub_depth",
    "best_sub_trigram_llr",
    "best_sub_entropy_q20",
    "is_managed_cloud_suffix",
    "has_ipv4_dash_quad",
    "has_cloud_region_token",
    "is_punycode_xn",
    "is_service_underscore",
    "is_short_common_label",
)

VETO_FEATURE_NAMES: tuple[str, ...] = (
    "is_managed_cloud_suffix",
    "has_ipv4_dash_quad",
    "is_punycode_xn",
    "is_service_underscore",
)

FEATURE_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(FEATURE_NAMES)}

FEATURE_BOUNDS: dict[str, tuple[int, int]] = {
    "mean_bigram_llr": (-MAX_LLR_ABS, MAX_LLR_ABS),
    "sum_bigram_llr": (
        -MAX_LLR_ABS * (MAX_LABEL_LEN + 1),
        MAX_LLR_ABS * (MAX_LABEL_LEN + 1),
    ),
    "mean_trigram_llr": (-MAX_LLR_ABS, MAX_LLR_ABS),
    "max_win8_trigram_llr": (-MAX_LLR_ABS * 8, MAX_LLR_ABS * 8),
    "entropy_q20": (0, MAX_ENTROPY_Q20),
    "digit_permille": (0, 1000),
    "hex_permille": (0, 1000),
    "base32_permille": (0, 1000),
    "vowel_permille": (0, 1000),
    "digit_consonant_alt_permille": (0, 1000),
    "max_consonant_run": (0, MAX_LABEL_LEN),
    "max_hex_run": (0, MAX_LABEL_LEN),
    "hyphen_count": (0, MAX_LABEL_LEN),
    "label_len": (1, MAX_LABEL_LEN),
    "is_hash_exact_len": (0, 1),
    "is_hex_mod4": (0, 1),
    "is_b32_mod8": (0, 1),
    "sub_depth": (1, 5),
    "best_sub_trigram_llr": (-MAX_LLR_ABS, MAX_LLR_ABS),
    "best_sub_entropy_q20": (0, MAX_ENTROPY_Q20),
    "is_managed_cloud_suffix": (0, 1),
    "has_ipv4_dash_quad": (0, 1),
    "has_cloud_region_token": (0, 1),
    "is_punycode_xn": (0, 1),
    "is_service_underscore": (0, 1),
    "is_short_common_label": (0, 1),
}

AUTHORITY_NOTE = (
    "review_only_heuristic_morphology; no_generation_prediction_dns_or_enumeration; "
    "does_not_change_closure"
)

_VOWEL_STR = "aeiou"
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_SCHEME_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]*://")
_HOSTNAME_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_SERVICE_SUBLABEL_RE = re.compile(r"\A_[a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?\Z")
_TLD_RE = re.compile(r"\A(?:[a-z]{2,63}|xn--[a-z0-9][a-z0-9-]{0,57}[a-z0-9])\Z")
_BASE_SINGLE_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "com",
        "net",
        "org",
        "gov",
        "edu",
        "mil",
        "int",
        "dev",
        "app",
        "test",
        "example",
        "invalid",
    }
)
_IPV4_DASH_QUAD_RE = re.compile(
    r"(?:\A|[^0-9])(?=(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})(?:\Z|[^0-9]))"
)

_FLAG_DIGIT = 1
_FLAG_HEX = 2
_FLAG_B32 = 4
_FLAG_VOWEL = 8
_FLAG_CONSONANT = 16
_FLAG_ALPHA = 32


def _build_ascii_tables() -> tuple[tuple[int, ...], tuple[int, ...]]:
    codes = [-1] * 128
    flags = [0] * 128
    for d in range(10):
        ch_ord = ord("0") + d
        codes[ch_ord] = d
        f = _FLAG_DIGIT | _FLAG_HEX
        if 2 <= d <= 7:
            f |= _FLAG_B32
        flags[ch_ord] = f
    for idx in range(26):
        ch_ord = ord("a") + idx
        ch = chr(ch_ord)
        codes[ch_ord] = 10 + idx
        f = _FLAG_ALPHA | _FLAG_B32
        if idx < 6:
            f |= _FLAG_HEX
        if ch in _VOWEL_STR:
            f |= _FLAG_VOWEL
        else:
            f |= _FLAG_CONSONANT
        flags[ch_ord] = f
    codes[ord("-")] = 36
    codes[ord("_")] = 37
    codes[ord(".")] = 38
    return tuple(codes), tuple(flags)


_ASCII_CODE, _ASCII_FLAG = _build_ascii_tables()


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _check_int64(value: int, label: str = "value") -> int:
    if not _is_strict_int(value) or value < INT64_MIN or value > INT64_MAX:
        raise OverflowError(f"{label} out of signed int64 bounds: {value!r}")
    return value


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}")


def _reject_float(token: str) -> Any:
    raise ValueError(f"Floating-point literal rejected in int64 model JSON: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON key rejected: {key!r}")
        out[key] = value
    return out


def _assert_decoded_nfc(obj: Any, path: str = "$") -> None:
    if isinstance(obj, str):
        if not unicodedata.is_normalized("NFC", obj):
            raise ValueError(f"Decoded JSON string at {path} is not NFC-normalized")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str) or not unicodedata.is_normalized("NFC", k):
                raise ValueError(f"Decoded JSON key at {path} is not NFC-normalized")
            if type(v) is int:
                continue
            _assert_decoded_nfc(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if type(item) is int:
                continue
            _assert_decoded_nfc(item, f"{path}[{idx}]")


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize dict excluding ``self_sha256`` to canonical compact NFC UTF-8 bytes."""
    body = {k: v for k, v in payload.items() if k != "self_sha256"}
    text = json.dumps(
        body,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    if not unicodedata.is_normalized("NFC", text):
        text = unicodedata.normalize("NFC", text)
    return text.encode("utf-8")


def canonical_payload_sha256(payload: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of a model dict excluding ``self_sha256``."""
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def has_ipv4_dash_quad(sub_labels: tuple[str, ...]) -> bool:
    """Return True if any subdomain label contains 4 dash-separated decimal IPv4 octets."""
    for label in sub_labels:
        if label.count("-") < 3:
            continue
        for match in _IPV4_DASH_QUAD_RE.finditer(label):
            if all(0 <= int(octet) <= 255 for octet in match.groups()):
                return True
    return False


def _valid_port_str(port_str: str) -> bool:
    if not (1 <= len(port_str) <= 5) or not port_str.isascii() or not port_str.isdigit():
        return False
    port_num = int(port_str)
    return 1 <= port_num <= 65535


def _extract_raw_host(host_or_url: str) -> str | None:
    """Extract normalized lowercase ASCII hostname from URL or bare host string."""
    if not isinstance(host_or_url, str):
        return None
    if "\n" in host_or_url or "\r" in host_or_url:
        return None
    raw = host_or_url.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    if not raw.isascii():
        return None

    url_to_parse = raw if _SCHEME_RE.match(raw) else ("http://" + raw)
    try:
        parsed = urlsplit(url_to_parse)
    except ValueError:
        return None
    netloc = parsed.netloc
    if not netloc:
        return None
    authority = netloc.rsplit("@", 1)[-1]
    if not authority or len(authority) > MAX_HOST_LEN + 16:
        return None
    if "[" in authority or "]" in authority:
        return None
    if ":" in authority:
        parts = authority.split(":")
        if len(parts) != 2 or not _valid_port_str(parts[1]):
            return None
        host = parts[0]
    else:
        host = authority

    if not host:
        return None
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > MAX_HOST_LEN:
        return None
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return None

    is_ip_literal = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_ip_literal = False
    if is_ip_literal:
        return None

    return host


@dataclass(frozen=True)
class ParsedDomain:
    """Validated hostname split into registrable domain and subdomain labels."""

    host: str
    labels: tuple[str, ...]
    registrable_domain: str
    sub_labels: tuple[str, ...]
    subdomain_prefix: str
    is_bare_apex: bool
    is_public_suffix_only: bool = False


class AlgoDomainScorer:
    """Pure-stdlib exact int64 Markov + structural-guard subdomain morphology classifier."""

    def __init__(
        self,
        *,
        schema_version: str,
        model_sha256: str,
        bigram_llr: tuple[int, ...],
        trigram_llr: tuple[int, ...],
        log2_q20: tuple[int, ...],
        weights_int64: tuple[int, ...],
        bias_int64: int,
        threshold_int64: int,
        psl_suffix_labels: tuple[tuple[str, ...], ...],
        managed_cloud_suffix_labels: tuple[tuple[str, ...], ...],
        cloud_region_tokens: tuple[str, ...],
        metadata: dict[str, Any],
    ) -> None:
        self.schema_version = schema_version
        self.model_sha256 = model_sha256
        self.bigram_llr = bigram_llr
        self.trigram_llr = trigram_llr
        self.log2_q20 = log2_q20
        self.weights_int64 = weights_int64
        self.bias_int64 = bias_int64
        self.threshold_int64 = threshold_int64
        self.psl_suffix_set: frozenset[tuple[str, ...]] = frozenset(psl_suffix_labels)
        self.max_psl_len: int = max((len(s) for s in psl_suffix_labels), default=1)
        self.single_label_suffix_set: frozenset[str] = (
            _BASE_SINGLE_LABEL_SUFFIXES
            | frozenset(s[-1] for s in psl_suffix_labels)
            | frozenset(s[-1] for s in managed_cloud_suffix_labels)
        )
        self.managed_cloud_set: frozenset[tuple[str, ...]] = frozenset(
            managed_cloud_suffix_labels
        )
        self.max_cloud_len: int = max(
            (len(s) for s in managed_cloud_suffix_labels), default=2
        )
        self.cloud_region_tokens = cloud_region_tokens
        self._region_re: re.Pattern[str] | None = (
            re.compile("|".join(re.escape(tok) for tok in cloud_region_tokens))
            if cloud_region_tokens
            else None
        )
        self.metadata = metadata

    def parse_domain(self, host_or_url: str) -> ParsedDomain | None:
        """Normalize and split a URL or hostname using the model PSL table."""
        host = _extract_raw_host(host_or_url)
        if host is None:
            return None
        labels = tuple(host.split("."))
        n_labels = len(labels)
        if n_labels == 1:
            if labels[0] in self.single_label_suffix_set:
                return ParsedDomain(
                    host=host,
                    labels=labels,
                    registrable_domain="",
                    sub_labels=(),
                    subdomain_prefix="",
                    is_bare_apex=False,
                    is_public_suffix_only=True,
                )
            return None
        tld = labels[-1]
        if (
            "\n" in tld
            or "\r" in tld
            or len(tld) > MAX_LABEL_LEN
            or (tld.startswith("xn--") and len(tld) < 6)
            or not _TLD_RE.match(tld)
        ):
            return None
        for label in labels[:-1]:
            if "\n" in label or "\r" in label or not label or len(label) > MAX_LABEL_LEN:
                return None

        psl_len = 1
        max_check = min(self.max_psl_len, n_labels)
        for cand_len in range(max_check, 1, -1):
            if labels[-cand_len:] in self.psl_suffix_set:
                psl_len = cand_len
                break

        labels_without_psl = labels[:-psl_len]
        if len(labels_without_psl) == 0:
            for lbl in labels:
                if not _HOSTNAME_LABEL_RE.match(lbl):
                    return None
            return ParsedDomain(
                host=host,
                labels=labels,
                registrable_domain="",
                sub_labels=(),
                subdomain_prefix="",
                is_bare_apex=False,
                is_public_suffix_only=True,
            )

        reg_len = psl_len + 1
        registrable_labels = labels[-reg_len:]
        sub_labels = labels[:-reg_len]

        for lbl in registrable_labels:
            if not _HOSTNAME_LABEL_RE.match(lbl):
                return None
        for lbl in sub_labels:
            if not (_HOSTNAME_LABEL_RE.match(lbl) or _SERVICE_SUBLABEL_RE.match(lbl)):
                return None

        registrable_domain = ".".join(registrable_labels)
        subdomain_prefix = ".".join(sub_labels)
        return ParsedDomain(
            host=host,
            labels=labels,
            registrable_domain=registrable_domain,
            sub_labels=sub_labels,
            subdomain_prefix=subdomain_prefix,
            is_bare_apex=(len(sub_labels) == 0),
            is_public_suffix_only=False,
        )

    def _is_managed_cloud(self, labels: tuple[str, ...]) -> bool:
        n_labels = len(labels)
        max_k = min(self.max_cloud_len, n_labels)
        cloud_set = self.managed_cloud_set
        for k in range(2, max_k + 1):
            if labels[-k:] in cloud_set:
                return True
        return False

    def _label_trigram_and_entropy(self, label: str) -> tuple[int, int]:
        length = len(label)
        ascii_code = _ASCII_CODE
        trigram_llr = self.trigram_llr
        log2_q20 = self.log2_q20

        counts = [0] * 39
        p2 = BOS_CODE
        p1 = BOS_CODE
        tri_sum = 0
        for ch in label:
            c = ascii_code[ord(ch)]
            counts[c] += 1
            tri_sum += trigram_llr[(p2 * 41 + p1) * 41 + c]
            p2 = p1
            p1 = c
        tri_sum += trigram_llr[(p2 * 41 + p1) * 41 + EOS_CODE]
        mean_tri = tri_sum // (length + 1)

        ent_acc = 0
        for cnt in counts:
            if cnt:
                ent_acc += cnt * log2_q20[cnt]
        entropy_q20 = log2_q20[length] - (ent_acc // length)
        return mean_tri, entropy_q20

    def extract_feature_vector(self, parsed: ParsedDomain) -> list[int]:
        """Extract exact 26-element int64 feature vector for a non-apex ParsedDomain."""
        sub_labels = parsed.sub_labels
        first_label = sub_labels[0]
        length = len(first_label)

        ascii_code = _ASCII_CODE
        ascii_flag = _ASCII_FLAG
        bigram_llr = self.bigram_llr
        trigram_llr = self.trigram_llr
        log2_q20 = self.log2_q20

        counts = [0] * 39
        digit_cnt = 0
        hex_cnt = 0
        b32_cnt = 0
        vowel_cnt = 0
        alpha_cnt = 0
        hyphen_cnt = 0
        alt_cnt = 0
        cur_cons_run = 0
        max_cons_run = 0
        cur_hex_run = 0
        max_hex_run = 0
        prev_is_digit = False
        prev_is_cons = False

        bi_prev = BOS_CODE
        tri_p2 = BOS_CODE
        tri_p1 = BOS_CODE
        sum_bi = 0
        sum_tri = 0
        tri_seq: list[int] = []
        tri_append = tri_seq.append

        for idx, ch in enumerate(first_label):
            o = ord(ch)
            c = ascii_code[o]
            f = ascii_flag[o]
            counts[c] += 1

            sum_bi += bigram_llr[bi_prev * 41 + c]
            bi_prev = c

            t_val = trigram_llr[(tri_p2 * 41 + tri_p1) * 41 + c]
            sum_tri += t_val
            tri_append(t_val)
            tri_p2 = tri_p1
            tri_p1 = c

            is_digit = bool(f & _FLAG_DIGIT)
            is_cons = bool(f & _FLAG_CONSONANT)
            if is_digit:
                digit_cnt += 1
            if f & _FLAG_HEX:
                hex_cnt += 1
                cur_hex_run += 1
                if cur_hex_run > max_hex_run:
                    max_hex_run = cur_hex_run
            else:
                cur_hex_run = 0
            if f & _FLAG_B32:
                b32_cnt += 1
            if f & _FLAG_VOWEL:
                vowel_cnt += 1
            if f & _FLAG_ALPHA:
                alpha_cnt += 1
            if is_cons:
                cur_cons_run += 1
                if cur_cons_run > max_cons_run:
                    max_cons_run = cur_cons_run
            else:
                cur_cons_run = 0
            if c == 36:
                hyphen_cnt += 1

            if idx > 0 and ((prev_is_digit and is_cons) or (prev_is_cons and is_digit)):
                alt_cnt += 1
            prev_is_digit = is_digit
            prev_is_cons = is_cons

        sum_bi += bigram_llr[bi_prev * 41 + EOS_CODE]
        t_eos = trigram_llr[(tri_p2 * 41 + tri_p1) * 41 + EOS_CODE]
        sum_tri += t_eos
        tri_append(t_eos)

        n_trans = length + 1
        mean_bi = sum_bi // n_trans
        mean_tri = sum_tri // n_trans

        if n_trans <= 8:
            max_win8 = sum_tri
        else:
            win_sum = 0
            for j in range(8):
                win_sum += tri_seq[j]
            max_win8 = win_sum
            for j in range(8, n_trans):
                win_sum += tri_seq[j] - tri_seq[j - 8]
                if win_sum > max_win8:
                    max_win8 = win_sum

        ent_acc = 0
        for cnt in counts:
            if cnt:
                ent_acc += cnt * log2_q20[cnt]
        entropy_q20 = log2_q20[length] - (ent_acc // length)

        vowel_permille = (vowel_cnt * 1000) // length
        if length >= 4:
            digit_permille = (digit_cnt * 1000) // length
            hex_permille = (hex_cnt * 1000) // length
            base32_permille = (b32_cnt * 1000) // length
            alt_denom = length - 1
            digit_cons_alt_permille = (alt_cnt * 1000) // alt_denom
        else:
            digit_permille = 0
            hex_permille = 0
            base32_permille = 0
            digit_cons_alt_permille = 0

        is_hash_exact_len = 1 if length in HASH_EXACT_LENGTHS else 0
        all_hex = hex_cnt == length
        all_b32 = b32_cnt == length
        is_hex_mod4 = 1 if (length >= 8 and (length % 4 == 0) and all_hex) else 0
        is_b32_mod8 = 1 if (length >= 8 and (length % 8 == 0) and all_b32) else 0

        sub_depth = len(sub_labels) if len(sub_labels) < 5 else 5
        if len(sub_labels) == 1:
            best_sub_tri = mean_tri
            best_sub_ent = entropy_q20
        else:
            has_long = any(len(lbl) >= 6 for lbl in sub_labels)
            if not has_long or length >= 6:
                best_sub_tri = mean_tri
                best_sub_ent = entropy_q20
                best_init = True
            else:
                best_sub_tri = 0
                best_sub_ent = 0
                best_init = False
            for extra_label in sub_labels[1:]:
                if has_long and len(extra_label) < 6:
                    continue
                e_tri, e_ent = self._label_trigram_and_entropy(extra_label)
                if not best_init:
                    best_sub_tri = e_tri
                    best_sub_ent = e_ent
                    best_init = True
                else:
                    if e_tri > best_sub_tri:
                        best_sub_tri = e_tri
                    if e_ent > best_sub_ent:
                        best_sub_ent = e_ent

        is_managed = 1 if self._is_managed_cloud(parsed.labels) else 0
        has_ip_quad = 1 if has_ipv4_dash_quad(sub_labels) else 0
        has_region = (
            1
            if (self._region_re is not None and self._region_re.search(parsed.subdomain_prefix))
            else 0
        )
        is_punycode = 1 if any(lbl.startswith("xn--") for lbl in sub_labels) else 0
        is_service = 1 if any(lbl.startswith("_") for lbl in sub_labels) else 0
        is_short_common = (
            1 if (length <= 6 and alpha_cnt == length and not all_hex) else 0
        )

        return [
            mean_bi,
            sum_bi,
            mean_tri,
            max_win8,
            entropy_q20,
            digit_permille,
            hex_permille,
            base32_permille,
            vowel_permille,
            digit_cons_alt_permille,
            max_cons_run,
            max_hex_run,
            hyphen_cnt,
            length,
            is_hash_exact_len,
            is_hex_mod4,
            is_b32_mod8,
            sub_depth,
            best_sub_tri,
            best_sub_ent,
            is_managed,
            has_ip_quad,
            has_region,
            is_punycode,
            is_service,
            is_short_common,
        ]

    def score_feature_vector(self, features: list[int]) -> int:
        """Compute exact int64 linear score with checked intermediate bounds."""
        acc = _check_int64(self.bias_int64, "bias_int64")
        for w, x in zip(self.weights_int64, features):
            prod = _check_int64(w * x, "feature_product")
            acc = _check_int64(acc + prod, "score_accumulator")
        return acc

    def _infer_algo_hint(self, features: list[int], is_algo: bool) -> str:
        if not is_algo:
            return "none"
        mean_tri = features[2]
        digit_permille = features[5]
        hex_permille = features[6]
        base32_permille = features[7]
        vowel_permille = features[8]
        alt_permille = features[9]
        max_cons_run = features[10]
        max_hex_run = features[11]
        label_len = features[13]
        is_b32_mod8 = features[16]
        sub_depth = features[17]
        best_sub_tri = features[18]

        if sub_depth >= 2 and best_sub_tri > mean_tri and mean_tri <= 0:
            return "multi_level_rotated_candidate"
        if hex_permille == 1000 and label_len >= 8:
            return "hex_digest_candidate"
        if is_b32_mod8 == 1 or (
            base32_permille == 1000 and digit_permille > 0 and label_len >= 12
        ):
            return "base32_candidate"
        if max_hex_run >= 8 and hex_permille < 1000 and label_len >= 11:
            return "hybrid_prefix_hash_candidate"
        if sub_depth >= 2 and best_sub_tri > mean_tri and (best_sub_tri - mean_tri) >= 500_000:
            return "multi_level_rotated_candidate"
        if max_cons_run >= 4 or alt_permille >= 250 or vowel_permille <= 200:
            return "consonant_prng_candidate"
        if base32_permille >= 900 and digit_permille > 0:
            return "base32_candidate"
        return "consonant_prng_candidate"

    def _build_output(
        self,
        *,
        is_algo: bool,
        cloud_or_dynamic_exempt: bool,
        score_int64: int,
        registrable_domain: str,
        subdomain_prefix: str,
        reason: str,
        suspected_algo_hint: str,
    ) -> dict[str, Any]:
        return {
            "decision_kind": "heuristic_candidate",
            "review_only": True,
            "can_promote_closure": False,
            "network_requests_made": 0,
            "is_algo_subdomain": is_algo,
            "cloud_or_dynamic_exempt": cloud_or_dynamic_exempt,
            "score_int64": score_int64,
            "threshold_int64": self.threshold_int64,
            "registrable_domain": registrable_domain,
            "subdomain_prefix": subdomain_prefix,
            "reason": reason,
            "suspected_algo_hint": suspected_algo_hint,
            "authority_note": AUTHORITY_NOTE,
            "model_sha256": self.model_sha256,
        }

    def score_domain(self, host_or_url: str) -> dict[str, Any]:
        """Classify a provided domain/URL string offline and return review-only metadata."""
        safe_below = (
            self.threshold_int64 - 1
            if self.threshold_int64 > INT64_MIN
            else INT64_MIN
        )
        parsed = self.parse_domain(host_or_url)
        if parsed is None:
            return self._build_output(
                is_algo=False,
                cloud_or_dynamic_exempt=False,
                score_int64=safe_below,
                registrable_domain="",
                subdomain_prefix="",
                reason="ip_or_invalid",
                suspected_algo_hint="none",
            )
        if parsed.is_public_suffix_only:
            return self._build_output(
                is_algo=False,
                cloud_or_dynamic_exempt=False,
                score_int64=safe_below,
                registrable_domain="",
                subdomain_prefix="",
                reason="public_suffix_only",
                suspected_algo_hint="none",
            )
        if parsed.is_bare_apex:
            return self._build_output(
                is_algo=False,
                cloud_or_dynamic_exempt=False,
                score_int64=safe_below,
                registrable_domain=parsed.registrable_domain,
                subdomain_prefix="",
                reason="bare_registrable_domain",
                suspected_algo_hint="none",
            )

        features = self.extract_feature_vector(parsed)
        score = self.score_feature_vector(features)
        is_exempt = bool(
            features[20] == 1 or features[21] == 1 or features[23] == 1 or features[24] == 1
        )

        if features[20] == 1:
            reason = "managed_cloud_suffix_guard"
        elif features[21] == 1:
            reason = "ipv4_dash_quad_guard"
        elif features[23] == 1:
            reason = "punycode_guard"
        elif features[24] == 1:
            reason = "service_underscore_guard"
        elif score >= self.threshold_int64:
            reason = "algo_subdomain_candidate"
        else:
            reason = "below_threshold_benign"

        is_algo = (score >= self.threshold_int64) and not is_exempt
        hint = self._infer_algo_hint(features, is_algo)

        return self._build_output(
            is_algo=is_algo,
            cloud_or_dynamic_exempt=is_exempt,
            score_int64=score,
            registrable_domain=parsed.registrable_domain,
            subdomain_prefix=parsed.subdomain_prefix,
            reason=reason,
            suspected_algo_hint=hint,
        )


def _validate_int_list(
    raw: Any,
    *,
    name: str,
    expected_len: int,
    min_val: int,
    max_val: int,
) -> tuple[int, ...]:
    if not isinstance(raw, list) or len(raw) != expected_len:
        raise ValueError(f"{name} must be a list of length {expected_len}")
    out: list[int] = []
    for idx, val in enumerate(raw):
        if not isinstance(val, int) or not _is_strict_int(val):
            raise ValueError(f"{name}[{idx}] must be a strict int, got {type(val).__name__}")
        if val < min_val or val > max_val:
            raise ValueError(f"{name}[{idx}]={val} outside [{min_val}, {max_val}]")
        out.append(val)
    return tuple(out)


def _validate_strict_int64(raw: object, name: str) -> int:
    if (
        not isinstance(raw, int)
        or not _is_strict_int(raw)
        or raw < INT64_MIN
        or raw > INT64_MAX
    ):
        raise ValueError(f"Invalid {name}: {raw!r}")
    return raw


def _validate_label_arrays(
    raw: Any,
    *,
    name: str,
    min_parts: int,
) -> tuple[tuple[str, ...], ...]:
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{name} must be a non-empty list of label arrays")
    out: list[tuple[str, ...]] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, list) or len(entry) < min_parts:
            raise ValueError(f"{name}[{idx}] must have at least {min_parts} labels")
        parts: list[str] = []
        for lbl in entry:
            if (
                not isinstance(lbl, str)
                or not lbl
                or "\n" in lbl
                or "\r" in lbl
                or not lbl.isascii()
                or lbl != lbl.lower()
            ):
                raise ValueError(f"{name}[{idx}] contains invalid label {lbl!r}")
            if not _HOSTNAME_LABEL_RE.match(lbl):
                raise ValueError(f"{name}[{idx}] label violates DNS syntax: {lbl!r}")
            parts.append(lbl)
        tld = parts[-1]
        if (tld.startswith("xn--") and len(tld) < 6) or not _TLD_RE.match(tld):
            raise ValueError(f"{name}[{idx}] TLD violates DNS syntax: {tld!r}")
        out.append(tuple(parts))
    return tuple(out)


def _validate_int64_aggregate_bounds(
    weights_int64: tuple[int, ...],
    bias_int64: int,
) -> None:
    min_acc = bias_int64
    max_acc = bias_int64
    if min_acc < INT64_MIN or max_acc > INT64_MAX:
        raise ValueError("bias_int64 exceeds signed int64 bounds")
    for idx, fname in enumerate(FEATURE_NAMES):
        lo, hi = FEATURE_BOUNDS[fname]
        w = weights_int64[idx]
        p_lo = w * lo
        p_hi = w * hi
        if p_lo < INT64_MIN or p_lo > INT64_MAX or p_hi < INT64_MIN or p_hi > INT64_MAX:
            raise ValueError(
                f"Model weight for {fname!r} can overflow signed int64 product "
                f"(weight={w}, bounds=[{lo}, {hi}])"
            )
        min_acc += p_lo if p_lo < p_hi else p_hi
        max_acc += p_hi if p_hi > p_lo else p_lo
        if (
            min_acc < INT64_MIN
            or min_acc > INT64_MAX
            or max_acc < INT64_MIN
            or max_acc > INT64_MAX
        ):
            raise ValueError(
                f"Model cumulative int64 score can overflow after feature {fname!r} "
                f"(interval=[{min_acc}, {max_acc}])"
            )


def load_model_bytes(raw_bytes: bytes) -> AlgoDomainScorer:
    """Strictly parse and integrity-verify raw canonical NFC UTF-8 RD9 model bytes."""
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Model file is not valid UTF-8: {exc}") from exc

    if not unicodedata.is_normalized("NFC", text):
        raise ValueError("Model JSON must be strictly Unicode NFC-normalized")

    try:
        payload = json.loads(
            text,
            parse_constant=_reject_nonfinite,
            parse_float=_reject_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in model file: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError("Model JSON top-level object must be a dict")

    _assert_decoded_nfc(payload)

    schema_version = payload.get("schema_version")
    if not isinstance(schema_version, str) or schema_version != SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported schema_version: {schema_version!r} (expected {SCHEMA_VERSION!r})"
        )

    declared_sha = payload.get("self_sha256")
    if not isinstance(declared_sha, str) or not _SHA256_HEX_RE.match(declared_sha):
        raise ValueError("Missing or malformed self_sha256 (expected 64 lowercase hex)")

    computed_sha = canonical_payload_sha256(payload)
    if not hmac.compare_digest(declared_sha, computed_sha):
        raise ValueError(
            f"Model integrity check failed: self_sha256 mismatch "
            f"(declared={declared_sha}, computed={computed_sha})"
        )

    if payload.get("alphabet_size") != ALPHABET_SIZE:
        raise ValueError(f"Expected alphabet_size={ALPHABET_SIZE}")

    feature_names = payload.get("feature_names")
    if feature_names != list(FEATURE_NAMES):
        raise ValueError("Model feature_names mismatch")

    bigram_llr = _validate_int_list(
        payload.get("bigram_llr"),
        name="bigram_llr",
        expected_len=BIGRAM_TABLE_SIZE,
        min_val=-MAX_LLR_ABS,
        max_val=MAX_LLR_ABS,
    )
    trigram_llr = _validate_int_list(
        payload.get("trigram_llr"),
        name="trigram_llr",
        expected_len=TRIGRAM_TABLE_SIZE,
        min_val=-MAX_LLR_ABS,
        max_val=MAX_LLR_ABS,
    )
    log2_q20 = _validate_int_list(
        payload.get("log2_q20"),
        name="log2_q20",
        expected_len=LOG2_Q20_TABLE_SIZE,
        min_val=0,
        max_val=MAX_ENTROPY_Q20,
    )
    if log2_q20[0] != 0 or log2_q20[64] != MAX_ENTROPY_Q20:
        raise ValueError("Invalid log2_q20 endpoints")
    for idx in range(1, LOG2_Q20_TABLE_SIZE):
        if log2_q20[idx] < log2_q20[idx - 1]:
            raise ValueError("log2_q20 table must be monotonically non-decreasing")

    weights_int64 = _validate_int_list(
        payload.get("weights_int64"),
        name="weights_int64",
        expected_len=len(FEATURE_NAMES),
        min_val=INT64_MIN,
        max_val=INT64_MAX,
    )
    bias_int64 = _validate_strict_int64(payload.get("bias_int64"), "bias_int64")

    _validate_int64_aggregate_bounds(weights_int64, bias_int64)

    threshold_int64 = _validate_strict_int64(
        payload.get("threshold_int64"), "threshold_int64"
    )

    psl_suffix_labels = _validate_label_arrays(
        payload.get("psl_suffix_labels"), name="psl_suffix_labels", min_parts=2
    )
    managed_cloud_suffix_labels = _validate_label_arrays(
        payload.get("managed_cloud_suffix_labels"),
        name="managed_cloud_suffix_labels",
        min_parts=2,
    )

    raw_regions = payload.get("cloud_region_tokens")
    if not isinstance(raw_regions, list):
        raise ValueError("cloud_region_tokens must be a list of lowercase ASCII strings")
    cloud_region_tokens: list[str] = []
    for tok in raw_regions:
        if (
            not isinstance(tok, str)
            or not tok
            or "\n" in tok
            or "\r" in tok
            or any(ch.isspace() for ch in tok)
            or not tok.isascii()
            or tok != tok.lower()
        ):
            raise ValueError("cloud_region_tokens must be a list of lowercase ASCII strings")
        cloud_region_tokens.append(tok)

    raw_metadata = payload.get("metadata")
    metadata: dict[str, Any] = dict(raw_metadata) if isinstance(raw_metadata, dict) else {}

    return AlgoDomainScorer(
        schema_version=schema_version,
        model_sha256=declared_sha,
        bigram_llr=bigram_llr,
        trigram_llr=trigram_llr,
        log2_q20=log2_q20,
        weights_int64=weights_int64,
        bias_int64=bias_int64,
        threshold_int64=threshold_int64,
        psl_suffix_labels=psl_suffix_labels,
        managed_cloud_suffix_labels=managed_cloud_suffix_labels,
        cloud_region_tokens=tuple(cloud_region_tokens),
        metadata=metadata,
    )


def load_model(path: str | Path) -> AlgoDomainScorer:
    """Strictly load and integrity-verify an ``algo_domain_Markov.v1.json`` model."""
    return load_model_bytes(Path(path).read_bytes())


_MODEL_LOCK = threading.Lock()
_DEFAULT_SCORER: AlgoDomainScorer | None = None
_DEFAULT_LOAD_ATTEMPTED = False


def _read_packaged_rule_bytes() -> bytes:
    """Read bundled RD9 JSON bytes via importlib.resources with source-tree fallback."""
    try:
        pkg_rule = resources.files("fxapk").joinpath("rules", RULES_FILENAME)
        if pkg_rule.is_file():
            return pkg_rule.read_bytes()
    except (FileNotFoundError, ModuleNotFoundError, OSError):
        logger.debug("RD9 package resource lookup fell back to local rules path")
    fallback = Path(__file__).resolve().parent.parent.joinpath("rules", RULES_FILENAME)
    return fallback.read_bytes()


def load_default_model() -> AlgoDomainScorer | None:
    """Load and cache the bundled RD9 model; return None gracefully if absent/invalid."""
    global _DEFAULT_SCORER, _DEFAULT_LOAD_ATTEMPTED
    with _MODEL_LOCK:
        if not _DEFAULT_LOAD_ATTEMPTED:
            _DEFAULT_LOAD_ATTEMPTED = True
            try:
                _DEFAULT_SCORER = load_model_bytes(_read_packaged_rule_bytes())
            except (OSError, ValueError) as exc:
                logger.warning(
                    "RD9 形态分类规则不可用，跳过离线子域形态标注（%s）",
                    type(exc).__name__,
                )
                _DEFAULT_SCORER = None
        return _DEFAULT_SCORER


def reset_default_model_cache() -> None:
    """Reset the cached default RD9 model (intended for unit tests)."""
    global _DEFAULT_SCORER, _DEFAULT_LOAD_ATTEMPTED
    with _MODEL_LOCK:
        _DEFAULT_SCORER = None
        _DEFAULT_LOAD_ATTEMPTED = False


def score_domain(host_or_url: str, scorer: AlgoDomainScorer) -> dict[str, Any]:
    """Module-level convenience wrapper around ``scorer.score_domain``."""
    return scorer.score_domain(host_or_url)


def classify_domain_morphology(
    host_or_url: str,
    *,
    scorer: AlgoDomainScorer | None = None,
) -> dict[str, Any] | None:
    """Classify an already-observed domain string offline; returns None if rules absent."""
    active = scorer if scorer is not None else load_default_model()
    if active is None:
        return None
    return active.score_domain(host_or_url)


__all__ = [
    "ALPHABET_SIZE",
    "AUTHORITY_NOTE",
    "AlgoDomainScorer",
    "BIGRAM_TABLE_SIZE",
    "BOS_CODE",
    "EOS_CODE",
    "FEATURE_BOUNDS",
    "FEATURE_INDEX",
    "FEATURE_NAMES",
    "HASH_EXACT_LENGTHS",
    "INT64_MAX",
    "INT64_MIN",
    "LOG2_Q20_TABLE_SIZE",
    "MAX_ENTROPY_Q20",
    "MAX_HOST_LEN",
    "MAX_LABEL_LEN",
    "MAX_LLR_ABS",
    "ParsedDomain",
    "RULES_FILENAME",
    "SCHEMA_VERSION",
    "TRIGRAM_TABLE_SIZE",
    "VETO_FEATURE_NAMES",
    "canonical_json_bytes",
    "canonical_payload_sha256",
    "classify_domain_morphology",
    "has_ipv4_dash_quad",
    "load_default_model",
    "load_model",
    "load_model_bytes",
    "reset_default_model_cache",
    "score_domain",
]
