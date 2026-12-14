"""fxapk.core.appcrypto — 应用层加密信封解密器（C5b）。

用 C5a 静态逆出的「加密配方」（算法/模式/填充、硬编码 key、iv 推导、信封字段、
载荷编码）把抓到的密文信封 ``{"data": <密文>, "timestamp": <ts>}`` 解成明文。

设计铁律：
- crypto 依赖 **lazy import cryptography**（mitmproxy 传递依赖；capture 链路通常已装，
  但本模块不能假设它在）。缺库 → 不解密、不假成功、不崩，只 ``logging.warning`` 提示
  「装 cryptography 可自动解密」并返回 None。
- ``cryptography`` 的 ``modes.CFB`` 在 48→49 间从 ``primitives`` 移到 ``decrepit``：
  导入前向兼容（先试 decrepit，回退 primitives），否则未来升级即崩。
- 解密失败（base64 解析失败 / padding 错 / 配方不全）→ 返回 None + ``logging.warning``，
  由调用方保留原密文条目，绝不静默吞错、绝不抛给调用方。
- 全程 type hints。

配方形态（供实现对照，**不含具体值**）：AES-256-CFB128 + Pkcs7，key 为 32 字节 UTF-8
字符串，iv = MD5(key + str(ts)).hexdigest()[:16] 的 UTF-8 字节（16B），载荷为裸 base64
（无 OpenSSL Salted__ 前缀）。具体 key 属检材数据，测试用合成值；需要跑真样本对照的，
设环境变量 ``FXAPK_GROUNDTRUTH_KEY`` 由本地注入。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re
import warnings
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from importlib import import_module
from typing import Any

logger = logging.getLogger(__name__)

# 顶层探测 cryptography 是否可用（lazy：真正的 hazmat 子模块在函数内才导入）。
try:
    import cryptography  # noqa: F401

    _HAS_CRYPTO = True
except ImportError:
    _HAS_CRYPTO = False


# ---------------------------------------------------------------------------
# 配方数据结构
# ---------------------------------------------------------------------------

_MAX_RECIPES = 8
_MAX_RAW_RECIPES = 64
_MAX_CIPHERTEXT_BYTES = 5 * 1024 * 1024
_MAX_PAYLOAD_CHARS = 2 * _MAX_CIPHERTEXT_BYTES
_MAX_KEY_STR_LEN = 512
_MAX_IV_STR_LEN = 512
_MAX_AAD_STR_LEN = 65536
_MAX_META_STR_LEN = 256
_MAX_SOURCE_STR_LEN = 1024
_VALID_GCM_TAG_BITS: frozenset[int] = frozenset({96, 104, 112, 120, 128})
_STRICT_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")


def _secret_digest(domain: bytes, data: bytes) -> bytes:
    """Domain-separated SHA-256 digest so dedup keys never hold raw secret bytes."""
    return hashlib.sha256(domain + b"\x00" + data).digest()


def _strict_hex_bytes(raw: str, *, max_len: int | None = None) -> bytes | None:
    """Decode strict hex (even length, ASCII hex digits only, no whitespace)."""
    if not raw or (max_len is not None and len(raw) > max_len):
        return None
    if len(raw) % 2 != 0 or _STRICT_HEX_RE.fullmatch(raw) is None:
        return None
    try:
        return bytes.fromhex(raw)
    except ValueError:
        return None


def _strict_b64_bytes(raw: str, *, max_len: int | None = None) -> bytes | None:
    """Decode canonical strict Base64 (no whitespace, canonical padding bits)."""
    if not raw or (max_len is not None and len(raw) > max_len):
        return None
    if len(raw) % 4 != 0:
        return None
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(decoded).decode("ascii") != raw:
        return None
    return decoded


def _safe_int_field(raw: Any, default: int) -> int:
    if raw is None or raw == "":
        return default
    if type(raw) is int and raw.bit_length() <= 16:
        return raw
    if isinstance(raw, str) and len(raw) <= 6 and re.fullmatch(r"-?[0-9]+", raw):
        result = int(raw)
        if result.bit_length() <= 16:
            return result
    raise ValueError("invalid bounded int recipe field")


def _safe_str_field(raw: Any, default: str, *, max_len: int) -> str:
    if raw is None or raw == "":
        return default
    if not isinstance(raw, str):
        raise TypeError("recipe string field must be str")
    if len(raw) > max_len:
        raise ValueError("recipe string field exceeds hard ceiling")
    return raw


def _safe_opt_str_field(raw: Any, *, max_len: int) -> str | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        raise TypeError("optional recipe string field must be str")
    if len(raw) > max_len:
        raise ValueError("optional recipe string field exceeds hard ceiling")
    return raw


def _normalize_algo(algo: str | None) -> str:
    up = (algo or "").strip().upper()
    if up in ("3DES", "TRIPLEDES", "DES3"):
        return "3DES"
    return up


def _normalize_encoding(encoding: str | None, *, default: str = "utf8") -> str:
    low = (encoding or default).strip().lower()
    if low in ("utf8", "utf-8", "utf_8"):
        return "utf8"
    return low


def _normalize_iv_derive(iv_derive: str | None) -> str:
    low = (iv_derive or "").strip().lower()
    if low in ("md5(key+ts)[:16]", "md5(key+ts)", "md5"):
        return "md5(key+ts)[:16]"
    if low in ("none", ""):
        return "none"
    return low


def _normalize_mode_and_segment(recipe: "CryptoRecipe") -> tuple[str, int]:
    mode_up = (recipe.mode or "").strip().upper()
    if mode_up.startswith("CFB"):
        seg = _cfb_segment_bits(recipe)
        return ("CFB", 128 if seg == 0 else seg)
    return (mode_up, 0)


def _normalize_padding(padding: str) -> str:
    low = (padding or "").strip().lower()
    if low in ("pkcs7", "pkcs5", "pkcs7padding", "pkcs5padding"):
        return "pkcs7"
    if low in ("nopadding", "none", ""):
        return "nopadding"
    return low


@dataclass
class CryptoRecipe:
    """应用层加密配方（C5a 静态逆出，C5b 据此解密）。

    字段语义见 §2.2 spec：algo/mode/padding/segment_size + key/key_encoding +
    iv_derive/iv_value + payload_encoding。默认值即真样本形态（AES-CFB/Pkcs7/utf8）。
    """

    algo: str = "AES"  # AES|DES|3DES
    mode: str = "CFB"  # CFB|CFB8|CBC|ECB|GCM
    padding: str = "Pkcs7"  # Pkcs7|NoPadding|None
    segment_size: int = 128  # CFB 段大小（CryptoJS 默认 128）
    key: str = ""  # 原始 key 串（utf8 文本或 hex/base64 串）
    key_encoding: str = "utf8"  # utf8|hex|base64
    iv_derive: str = "md5(key+ts)[:16]"  # md5(key+ts)[:16]|fixed|same_as_key|none|unknown
    iv_value: str | None = None  # iv_derive=fixed 时的 iv 串
    payload_encoding: str = "base64"  # base64|hex|auto|raw
    iv_encoding: str | None = None  # None → 回退 key_encoding（兼容旧配方）
    gcm_tag_bits: int = 128  # AES-GCM 认证标签位长（96/104/112/120/128）
    aad: str | None = None  # 可选 GCM 附加认证数据（UTF-8）
    origin: str = ""  # cryptojs|javax.crypto.Cipher|""
    source: str = ""  # 来源文件路径

    source_attribution_incomplete: bool = False
    recipes_truncated: bool = False
    decode_eligible: bool = True

    @classmethod
    def from_meta(cls, d: Any) -> "CryptoRecipe | None":
        """从 ``report.meta["crypto_recipe"]``（Mapping）构造配方；非 Mapping / 空 → None。

        缺字段走 dataclass 默认值。绝不抛：字段类型或长度异常时记 warning 并返回 None。
        """
        if not isinstance(d, Mapping) or not d:
            return None
        try:
            mode = _safe_str_field(d.get("mode", "CFB"), "CFB", max_len=_MAX_META_STR_LEN)
            mode_up = mode.strip().upper()
            default_padding = "NoPadding" if mode_up == "GCM" else "Pkcs7"
            default_iv_derive = "none" if mode_up == "ECB" else "md5(key+ts)[:16]"
            raw_aad = d.get("aad")
            if raw_aad is not None and raw_aad != "":
                if not isinstance(raw_aad, str) or len(raw_aad) > _MAX_AAD_STR_LEN:
                    raise ValueError("invalid aad field")
                aad_val: str | None = raw_aad
            else:
                aad_val = None
            origin = _safe_str_field(d.get("origin", ""), "", max_len=_MAX_META_STR_LEN)
            source = _safe_str_field(d.get("source", ""), "", max_len=_MAX_SOURCE_STR_LEN)
            eligible = _metadata_decode_allowed(d)
            recipe = cls(
                algo=_safe_str_field(d.get("algo", "AES"), "AES", max_len=_MAX_META_STR_LEN),
                mode=mode,
                padding=_safe_str_field(
                    d.get("padding", default_padding),
                    default_padding,
                    max_len=_MAX_META_STR_LEN,
                ),
                segment_size=_safe_int_field(d.get("segment_size", 128), 128),
                key=_safe_str_field(d.get("key", ""), "", max_len=_MAX_KEY_STR_LEN),
                key_encoding=_safe_str_field(
                    d.get("key_encoding", "utf8"), "utf8", max_len=_MAX_META_STR_LEN
                ),
                iv_derive=_safe_str_field(
                    d.get("iv_derive", default_iv_derive),
                    default_iv_derive,
                    max_len=_MAX_META_STR_LEN,
                ),
                iv_value=_safe_opt_str_field(d.get("iv_value"), max_len=_MAX_IV_STR_LEN),
                payload_encoding=_safe_str_field(
                    d.get("payload_encoding", "base64"),
                    "base64",
                    max_len=_MAX_META_STR_LEN,
                ),
                iv_encoding=_safe_opt_str_field(
                    d.get("iv_encoding"), max_len=_MAX_META_STR_LEN
                ),
                gcm_tag_bits=_safe_int_field(d.get("gcm_tag_bits", 128), 128),
                aad=aad_val,
                source_attribution_incomplete=d.get("source_attribution_incomplete") is True,
                recipes_truncated=d.get("recipes_truncated") is True,
                decode_eligible=eligible,
                origin=origin,
                source=source,
            )
            return recipe if _recipe_fields_within_bounds(recipe, require_key=False) else None
        except (TypeError, ValueError):
            logger.warning("[appcrypto] recipe_metadata_invalid")
            return None

    @classmethod
    def from_meta_list(
        cls, data: Any, *, max_recipes: int = _MAX_RECIPES
    ) -> list["CryptoRecipe"]:
        """从 ``crypto_recipe`` dict（含 ``recipes`` 列表）或配方列表构造有界去重配方集。"""
        return recipes_from_meta(data, max_recipes=max_recipes)


def _recipe_dedup_key(recipe: CryptoRecipe) -> tuple[Any, ...]:
    """Deterministic dedup key distinguishing varying derivation inputs without exposing secrets."""
    algo_norm = _normalize_algo(recipe.algo)
    mode_norm, seg_norm = _normalize_mode_and_segment(recipe)
    pad_norm = _normalize_padding(recipe.padding)
    key_bytes = _build_key_quiet(recipe)
    key_enc = _normalize_encoding(recipe.key_encoding)
    if key_bytes:
        key_digest = _secret_digest(b"key", key_bytes)
    else:
        raw_key_bounded = (recipe.key or "")[:_MAX_KEY_STR_LEN]
        key_digest = _secret_digest(b"key-invalid", f"{key_enc}:{raw_key_bounded}".encode("utf-8"))

    derive_norm = _normalize_iv_derive(recipe.iv_derive)
    if derive_norm == "md5(key+ts)[:16]":
        # _derive_iv hashes the raw recipe.key string with timestamp; preserve distinct raw inputs.
        raw_key_bounded = (recipe.key or "")[:_MAX_KEY_STR_LEN]
        iv_input_digest = _secret_digest(b"iv-md5-key", raw_key_bounded.encode("utf-8"))
    elif derive_norm in ("fixed", "same_as_key"):
        static_iv = _derive_iv_static(recipe)
        if static_iv:
            iv_input_digest = _secret_digest(b"iv-static", static_iv)
        else:
            iv_enc = _normalize_encoding(recipe.iv_encoding or recipe.key_encoding)
            raw_iv_bounded = (recipe.iv_value or "")[:_MAX_IV_STR_LEN]
            iv_input_digest = _secret_digest(
                b"iv-invalid", f"{iv_enc}:{raw_iv_bounded}".encode("utf-8")
            )
    elif derive_norm == "none":
        iv_input_digest = b""
    else:
        iv_enc = _normalize_encoding(recipe.iv_encoding or recipe.key_encoding)
        raw_iv_bounded = (recipe.iv_value or "")[:_MAX_IV_STR_LEN]
        raw_key_bounded = (recipe.key or "")[:_MAX_KEY_STR_LEN]
        iv_input_digest = _secret_digest(
            b"iv-other", f"{iv_enc}:{raw_iv_bounded}:{raw_key_bounded}".encode("utf-8")
        )

    aad_digest = (
        _secret_digest(b"aad", recipe.aad[:_MAX_AAD_STR_LEN].encode("utf-8"))
        if (mode_norm == "GCM" and recipe.aad is not None)
        else b""
    )
    return (
        algo_norm,
        mode_norm,
        pad_norm,
        seg_norm,
        key_digest,
        derive_norm,
        iv_input_digest,
        recipe.gcm_tag_bits if mode_norm == "GCM" else 0,
        aad_digest,
        (recipe.payload_encoding or "base64").strip().lower(),
    )


def _derive_iv_static(recipe: CryptoRecipe) -> bytes:
    """Fixed/same_as_key/none IV bytes for deterministic deduplication (no warnings)."""
    derive = _normalize_iv_derive(recipe.iv_derive)
    if derive == "fixed":
        iv_val = recipe.iv_value or ""
        if not iv_val or len(iv_val) > _MAX_IV_STR_LEN:
            return b""
        iv_enc = _normalize_encoding(recipe.iv_encoding or recipe.key_encoding)
        if iv_enc == "hex":
            return _strict_hex_bytes(iv_val, max_len=_MAX_IV_STR_LEN) or b""
        if iv_enc == "base64":
            return _strict_b64_bytes(iv_val, max_len=_MAX_IV_STR_LEN) or b""
        if iv_enc == "utf8":
            return iv_val.encode("utf-8")
        return b""
    if derive == "same_as_key":
        key = _build_key_quiet(recipe)
        block = 8 if _normalize_algo(recipe.algo) in ("DES", "3DES") else 16
        return key[:block]
    return b""


def _typed_recipe_decode_allowed(recipe: CryptoRecipe) -> bool:
    return recipe.decode_eligible is True


def _metadata_decode_allowed(data: Mapping[str, Any]) -> bool:
    # Honor explicit decode_eligible=False / malformed values while allowing
    # verified javax.crypto.Cipher and secondary recipes with decode_eligible=True.
    return "decode_eligible" not in data or data.get("decode_eligible") is True


def _iter_raw_recipe_entries(
    data: Any, *, single_ref: str = "meta.crypto_recipe"
) -> Iterator[tuple[str, Any]]:
    """Yield (original_ref, raw_item) lazily without copying unbounded sequences."""
    if data is None:
        return
    if isinstance(data, CryptoRecipe):
        yield (single_ref, data)
        return
    if isinstance(data, Mapping):
        if not _metadata_decode_allowed(data):
            return
        nested = data.get("recipes")
        if (
            isinstance(nested, Sequence)
            and not isinstance(nested, (str, bytes, bytearray))
            and len(nested) > 0
        ):
            for idx, item in enumerate(nested):
                yield (f"meta.crypto_recipe.recipes[{idx}]", item)
            return
        yield (single_ref, data)
        return
    if isinstance(data, Sequence) and not isinstance(data, (str, bytes, bytearray)):
        for idx, item in enumerate(data):
            ref = f"input.recipes[{idx}]" if isinstance(item, CryptoRecipe) else f"meta.crypto_recipe.recipes[{idx}]"
            yield (ref, item)


_BOUNDED_RECIPE_TEXT_FIELDS = (
    ("key", _MAX_KEY_STR_LEN), ("iv_value", _MAX_IV_STR_LEN), ("aad", _MAX_AAD_STR_LEN),
    ("source", _MAX_SOURCE_STR_LEN), ("origin", _MAX_META_STR_LEN), ("algo", _MAX_META_STR_LEN),
    ("mode", _MAX_META_STR_LEN), ("padding", _MAX_META_STR_LEN), ("key_encoding", _MAX_META_STR_LEN),
    ("iv_derive", _MAX_META_STR_LEN), ("payload_encoding", _MAX_META_STR_LEN), ("iv_encoding", _MAX_META_STR_LEN),
)


def _eligible_recipe_exceeds_limits(raw: object) -> bool:
    """A resource-skipped candidate is untested, not an authentication failure."""
    if isinstance(raw, Mapping):
        if not _metadata_decode_allowed(raw):
            return False
    elif not isinstance(raw, CryptoRecipe) or not _typed_recipe_decode_allowed(raw):
        return False

    def get(name: str) -> Any:
        return raw.get(name) if isinstance(raw, Mapping) else getattr(raw, name)

    key = get("key")
    if not isinstance(key, str) or not key:
        return False
    for name, cap in _BOUNDED_RECIPE_TEXT_FIELDS:
        value = get(name)
        if isinstance(value, str) and len(value) > cap:
            return True
    for name in ("segment_size", "gcm_tag_bits"):
        value = get(name)
        if type(value) is int and value.bit_length() > 16:
            return True
    return False


def _recipe_validation_work(raw: object) -> int | None:
    """Bound all normalization inputs by length before UTF-8 or repeated hashing."""
    if not isinstance(raw, (CryptoRecipe, Mapping)):
        return None
    size = len(_BOUNDED_RECIPE_TEXT_FIELDS)
    for name, cap in _BOUNDED_RECIPE_TEXT_FIELDS:
        value = raw.get(name) if isinstance(raw, Mapping) else getattr(raw, name)
        if value is None:
            continue
        if not isinstance(value, str) or len(value) > cap:
            return None
        size += 16 * len(value)
    return size


def _recipe_fields_within_bounds(rec: CryptoRecipe, *, require_key: bool = True) -> bool:
    if not isinstance(rec.key, str) or (require_key and not rec.key):
        return False
    if _recipe_validation_work(rec) is None:
        return False
    if any(
        type(value) is not int or value.bit_length() > 16
        for value in (rec.segment_size, rec.gcm_tag_bits)
    ):
        return False
    for name, _ in _BOUNDED_RECIPE_TEXT_FIELDS:
        value = getattr(rec, name)
        if value is None:
            continue
        try:
            str.encode(value, "utf-8")
        except UnicodeEncodeError:
            return False
    return True


def _collect_recipes_with_refs(
    data: Any,
    *,
    max_recipes: int = _MAX_RECIPES,
    max_raw: int = _MAX_RAW_RECIPES,
    single_ref: str = "meta.crypto_recipe",
) -> tuple[list[tuple[str, CryptoRecipe]], bool]:
    """Bounded raw recipe inspection preserving original refs through deduplication."""
    if isinstance(max_recipes, bool):
        return ([], False)
    cap = max(0, min(int(max_recipes), _MAX_RECIPES))
    raw_cap = max(0, min(int(max_raw), _MAX_RAW_RECIPES))
    if data is None:
        return ([], False)

    out: list[tuple[str, CryptoRecipe]] = []
    seen: dict[tuple[Any, ...], int] = {}
    inspected = 0
    truncated = isinstance(data, Mapping) and data.get("recipes_truncated") is True
    for ref, item in _iter_raw_recipe_entries(data, single_ref=single_ref):
        if inspected >= raw_cap:
            truncated = True
            break
        inspected += 1
        if _eligible_recipe_exceeds_limits(item):
            truncated = True
            continue
        rec = item if isinstance(item, CryptoRecipe) else CryptoRecipe.from_meta(item)
        if rec is None or not _typed_recipe_decode_allowed(rec) or not _recipe_fields_within_bounds(rec):
            continue
        ident = _recipe_dedup_key(rec)
        if ident in seen:
            pos = seen[ident]
            old_ref, retained = out[pos]
            out[pos] = (old_ref, replace(retained, source_attribution_incomplete=True,
                                         recipes_truncated=retained.recipes_truncated or rec.recipes_truncated))
            continue
        if len(out) >= cap:
            truncated = True
            break
        seen[ident] = len(out)
        out.append((ref, rec))
    return (out, truncated)


class ParsedRecipeList(list[CryptoRecipe]):
    """List-compatible parsed recipes whose inspection can be incomplete even when empty."""

    def __init__(self, recipes: list[CryptoRecipe], *, truncated: bool) -> None:
        super().__init__(recipes)
        self.truncated = truncated


def recipes_from_meta(data: Any, *, max_recipes: int = _MAX_RECIPES) -> list[CryptoRecipe]:
    """从单个配方 dict（含可选 ``recipes`` 列表）或配方序列解析出有界、去重、保序的配方列表。"""
    if isinstance(max_recipes, bool):
        return []
    cap = max(0, min(int(max_recipes), _MAX_RECIPES))
    if data is None:
        return []
    pairs, truncated = _collect_recipes_with_refs(data, max_recipes=cap, max_raw=_MAX_RAW_RECIPES)
    retained = [replace(rec, recipes_truncated=True) if truncated else rec for _, rec in pairs]
    return ParsedRecipeList(retained, truncated=truncated)


# ---------------------------------------------------------------------------
# 公开 API
# ---------------------------------------------------------------------------


_AUTHENTICATION_REJECTED: ContextVar[bool | None] = ContextVar("authentication_rejected", default=None)


@contextmanager
def _track_authentication_rejection() -> Iterator[Callable[[], bool]]:
    token = _AUTHENTICATION_REJECTED.set(False)
    try:
        yield lambda: _AUTHENTICATION_REJECTED.get() is True
    finally:
        _AUTHENTICATION_REJECTED.reset(token)


def decrypt_bytes(
    ciphertext: bytes,
    recipe: CryptoRecipe,
    timestamp: int | str = 0,
) -> bytes | None:
    """用显式配方把原始密文字节解密为明文字节（支持 AES-CFB/CBC/ECB/GCM 与 DES/3DES）。

    对 AES-GCM 严格校验认证标签，拒绝任何未认证或标签截断的密文；绝不抛、绝不记录原始密钥/IV/明文。
    """
    if not _HAS_CRYPTO:
        logger.warning(
            "[appcrypto] 未安装 cryptography，已抓到密文+配方但无法自动解密；"
            "pip install cryptography 后可解"
        )
        return None

    if not isinstance(ciphertext, (bytes, bytearray)) or not ciphertext:
        logger.warning("[appcrypto] 密文字节为空或非 bytes，跳过解密")
        return None

    if not _typed_recipe_decode_allowed(recipe) or len(ciphertext) > _MAX_CIPHERTEXT_BYTES or not _recipe_fields_within_bounds(recipe):
        return None
    try:
        ct = bytes(ciphertext)
        key = _build_key(recipe)
        if not key:
            logger.warning("[appcrypto] 配方无 key 或 key 解析失败，跳过解密")
            return None

        mode_upper = (recipe.mode or "").strip().upper()
        norm_padding = _normalize_padding(recipe.padding)
        iv = _derive_iv(recipe, timestamp)

        if mode_upper == "GCM":
            if norm_padding != "nopadding":
                logger.warning("[appcrypto] AES-GCM 仅允许 NoPadding，拒绝非法填充配置")
                return None
            return _decrypt_gcm_bytes(ct, key, iv, recipe)

        if norm_padding not in ("pkcs7", "nopadding"):
            logger.warning("[appcrypto] unsupported_padding")
            return None

        plain = _decrypt_bytes(ct, key, iv, recipe)
        if plain is None:
            return None

        if norm_padding == "pkcs7":
            block = 8 if _normalize_algo(recipe.algo) in ("DES", "3DES") else 16
            unpadded = _unpad_pkcs7(plain, block_size=block)
            if unpadded is None:
                if _AUTHENTICATION_REJECTED.get() is not None:
                    _AUTHENTICATION_REJECTED.set(True)
                logger.warning("[appcrypto] PKCS7 去填充失败（padding 错/配方不全），保留原密文")
                return None
            plain = unpadded

        return plain
    except Exception as exc:  # noqa: BLE001 - 解密任一环节异常都不得抛给调用方
        logger.warning("[appcrypto] 解密密文字节异常（%s），保留原密文", type(exc).__name__)
        return None


def decrypt_envelope(
    payload: str,
    recipe: CryptoRecipe,
    timestamp: int | str,
) -> str | None:
    """把信封里的密文载荷解密为明文 str。

    Args:
        payload: 信封 ``data`` 字段（base64 或 hex 串）。
        recipe: 解密配方。
        timestamp: 信封 ``timestamp`` 字段（用于派生 iv）。

    Returns:
        成功 → 明文 str；缺 cryptography → None + warning（不假成功）；
        解密失败（base64/hex 解析失败、padding 错、GCM 认证失败、配方不全、key/iv 长度非法）→
        None + warning（调用方保留原密文）。绝不抛。
    """
    if not _HAS_CRYPTO:
        logger.warning(
            "[appcrypto] 未安装 cryptography，已抓到密文+配方但无法自动解密；"
            "pip install cryptography 后可解"
        )
        return None

    if not isinstance(payload, str) or not payload:
        logger.warning("[appcrypto] 密文载荷为空或非 str，跳过解密")
        return None

    if not _typed_recipe_decode_allowed(recipe) or len(payload) > _MAX_PAYLOAD_CHARS or not _recipe_fields_within_bounds(recipe):
        return None
    try:
        ct = _decode_payload(payload, recipe.payload_encoding)
        if ct is None:
            logger.warning("[appcrypto] payload_decode_failed")
            return None

        plain = decrypt_bytes(ct, recipe, timestamp)
        if plain is None:
            return None

        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError:
            # 解出来不是合法 UTF-8 → 多半 key/iv/mode 不对，按解密失败处理（不假成功）。
            logger.warning("[appcrypto] 解密结果非合法 UTF-8（key/iv/mode 可能不匹配），保留原密文")
            return None
    except Exception as exc:  # noqa: BLE001 - 解密任一环节异常都不得抛给调用方
        logger.warning("[appcrypto] 解密信封异常（%s），保留原密文", type(exc).__name__)
        return None


# ---------------------------------------------------------------------------
# 内部：cryptography 前向兼容 import
# ---------------------------------------------------------------------------


def _import_cfb() -> Any:
    """前向兼容地拿到 CFB mode 类（48→49 从 primitives 移到 decrepit）。"""
    try:
        CFB = import_module("cryptography.hazmat.decrepit.ciphers.modes").CFB  # 可选的新位置

        return CFB
    except (ImportError, AttributeError):
        from cryptography.hazmat.primitives.ciphers.modes import CFB  # 旧位置（≤48）

        return CFB


def _import_cfb8() -> Any:
    """前向兼容地拿到 CFB8 mode 类（同 CFB，48→49 从 primitives 移到 decrepit）。"""
    try:
        CFB8 = import_module("cryptography.hazmat.decrepit.ciphers.modes").CFB8  # 新位置

        return CFB8
    except (ImportError, AttributeError):
        from cryptography.hazmat.primitives.ciphers.modes import CFB8  # 旧位置（≤48）

        return CFB8


def _import_triple_des() -> Any:
    """前向兼容地拿到 TripleDES 算法类（43→48 从 primitives 移到 decrepit）。"""
    try:
        TripleDES = import_module("cryptography.hazmat.decrepit.ciphers.algorithms").TripleDES

        return TripleDES
    except (ImportError, AttributeError):
        from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

        return TripleDES


# ---------------------------------------------------------------------------
# 内部：key / iv / payload 解析
# ---------------------------------------------------------------------------


def _build_key_quiet(recipe: CryptoRecipe) -> bytes:
    """Decode key bytes without logging warnings (for deterministic deduplication)."""
    raw = recipe.key or ""
    if not raw or len(raw) > _MAX_KEY_STR_LEN:
        return b""
    enc = _normalize_encoding(recipe.key_encoding)
    if enc == "hex":
        return _strict_hex_bytes(raw, max_len=_MAX_KEY_STR_LEN) or b""
    if enc == "base64":
        return _strict_b64_bytes(raw, max_len=_MAX_KEY_STR_LEN) or b""
    if enc == "utf8":
        return raw.encode("utf-8")
    return b""


def _build_key(recipe: CryptoRecipe) -> bytes:
    """按 key_encoding 把 key 串解析为字节。失败 → 空 bytes（调用方判空跳过）。"""
    raw = recipe.key or ""
    if not raw:
        return b""
    if len(raw) > _MAX_KEY_STR_LEN:
        logger.warning("[appcrypto] key 长度超上限，保留原密文")
        return b""
    enc = _normalize_encoding(recipe.key_encoding)
    if enc == "hex":
        decoded = _strict_hex_bytes(raw, max_len=_MAX_KEY_STR_LEN)
        if decoded is None:
            logger.warning("[appcrypto] key_encoding=hex 但 key 非合法 hex，保留原密文")
            return b""
        return decoded
    if enc == "base64":
        decoded = _strict_b64_bytes(raw, max_len=_MAX_KEY_STR_LEN)
        if decoded is None:
            logger.warning("[appcrypto] key_encoding=base64 但 key 非合法 base64，保留原密文")
            return b""
        return decoded
    if enc == "utf8":
        # 默认 utf8（CryptoJS enc.Utf8.parse 口径：原始字符按 UTF-8 字节当 key）。
        return raw.encode("utf-8")
    logger.warning("[appcrypto] unsupported_key_encoding")
    return b""


def _bounded_timestamp_text(timestamp: int | str) -> str | None:
    if type(timestamp) is int:
        return str(timestamp) if timestamp.bit_length() <= 256 else None
    if type(timestamp) is str and len(timestamp) <= 128:
        return timestamp
    return None


def _derive_iv(recipe: CryptoRecipe, timestamp: int | str) -> bytes:
    """按 iv_derive 派生 iv 字节。

    - ``md5(key+ts)[:16]``：``MD5(key + str(ts)).hexdigest()[:16]`` 的 UTF-8 字节（16B）。
      关键：取 hexdigest 的**前 16 个字符**再当 UTF-8 字节（即 16 字节），对齐 CryptoJS
      ``MD5(e).toString().substring(0,16)``。
    - ``fixed``：按 ``iv_encoding``（缺省回退 ``key_encoding``）解析 ``iv_value``。
    - ``same_as_key``：取 key 前 16（AES）/ 8（DES）字节。
    - ``none``：空 iv（ECB 用）。
    """
    derive = _normalize_iv_derive(recipe.iv_derive)
    if derive == "md5(key+ts)[:16]":
        if len(recipe.key or "") > _MAX_KEY_STR_LEN:
            logger.warning("[appcrypto] key 长度超上限，无法派生 iv")
            return b""
        ts = _bounded_timestamp_text(timestamp)
        if ts is None:
            logger.warning("[appcrypto] timestamp_out_of_bounds")
            return b""
        digest = hashlib.md5((recipe.key + ts).encode("utf-8")).hexdigest()
        return digest[:16].encode("utf-8")
    if derive == "fixed":
        iv_val = recipe.iv_value or ""
        if not iv_val:
            logger.warning("[appcrypto] iv_derive=fixed 但无 iv_value，使用空 iv")
            return b""
        if len(iv_val) > _MAX_IV_STR_LEN:
            logger.warning("[appcrypto] fixed iv_value 长度超上限，保留原密文")
            return b""
        iv_enc = _normalize_encoding(recipe.iv_encoding or recipe.key_encoding)
        if iv_enc == "hex":
            decoded = _strict_hex_bytes(iv_val, max_len=_MAX_IV_STR_LEN)
            if decoded is None:
                logger.warning("[appcrypto] fixed iv_value 非合法 hex，保留原密文")
                return b""
            return decoded
        if iv_enc == "base64":
            decoded = _strict_b64_bytes(iv_val, max_len=_MAX_IV_STR_LEN)
            if decoded is None:
                logger.warning("[appcrypto] fixed iv_value 非合法 base64，保留原密文")
                return b""
            return decoded
        if iv_enc == "utf8":
            return iv_val.encode("utf-8")
        logger.warning("[appcrypto] unsupported_iv_encoding")
        return b""
    if derive == "same_as_key":
        key = _build_key(recipe)
        block = 8 if _normalize_algo(recipe.algo) in ("DES", "3DES") else 16
        return key[:block]
    if derive == "none":
        # ECB 等无 iv 模式：空 iv 合法。
        return b""
    # unknown / 其它未识别推导式：静态侧没逆出 iv 来源，无法派生 → 空 iv。
    # 对 CFB/CBC/GCM 这会让后续校验拒绝 → decrypt 安全降级，不假成功。
    logger.warning("[appcrypto] unsupported_iv_derivation")
    return b""


def _decode_payload(payload: str, encoding: str) -> bytes | None:
    """把载荷串按 encoding 解为密文字节。``auto`` 先试 base64 再 strict hex。失败 → None。"""
    if len(payload) > _MAX_PAYLOAD_CHARS or len(encoding) > _MAX_META_STR_LEN:
        return None
    enc = (encoding or "base64").strip().lower()
    if enc == "hex":
        return _try_hex(payload)
    if enc == "auto":
        b = _try_base64(payload)
        if b is not None:
            return b
        return _try_hex(payload)
    # 默认 base64。
    return _try_base64(payload) if enc == "base64" else None


def _try_base64(s: str) -> bytes | None:
    cleaned = s.strip().replace("\r", "").replace("\n", "")
    padding = len(cleaned) - len(cleaned.rstrip("="))
    if len(cleaned) // 4 * 3 - min(padding, 2) > _MAX_CIPHERTEXT_BYTES:
        return None
    return _strict_b64_bytes(cleaned)


def _try_hex(s: str) -> bytes | None:
    if len(s) > _MAX_PAYLOAD_CHARS:
        return None
    try:
        decoded = bytes.fromhex(s)
    except ValueError:
        return None
    return decoded if 0 < len(decoded) <= _MAX_CIPHERTEXT_BYTES else None


# ---------------------------------------------------------------------------
# 内部：解密 / 去填充
# ---------------------------------------------------------------------------


def _build_algorithm(algo: str, key: bytes) -> Any:
    """按 algo 名构造 cryptography 的对称算法对象。不支持 → None。"""
    from cryptography.hazmat.primitives.ciphers import algorithms

    name = _normalize_algo(algo)
    if name == "AES":
        return algorithms.AES(key)
    if name in ("3DES", "TRIPLEDES", "DES3", "DES"):
        # cryptography 47+ 弃用 8/16 字节短键；显式按标准 3DES 语义扩展到 24 字节
        # （8B 单 DES -> K1|K1|K1，16B 双键 3DES -> K1|K2|K1），避免弃用告警并兼容 51+。
        triple_des = _import_triple_des()
        if len(key) == 8:
            key = key * 3
        elif len(key) == 16:
            key = key + key[:8]
        return triple_des(key)
    logger.warning("[appcrypto] unsupported_algorithm")
    return None


def _cfb_segment_bits(recipe: CryptoRecipe) -> int:
    """CFB 段大小（bit）：优先 mode 名尾随数字（``CFB8``/``CFB128``），否则用 recipe.segment_size。

    Java/BouncyCastle 的 ``AES/CFB8/...`` 与默认 ``CFB``（整块反馈=128）产出的密文**不同**，
    段大小错配会整段解密成乱码。cryptography 只提供 CFB(128) 与 CFB8 两档。
    """
    m = re.search(r"CFB(\d+)$", recipe.mode.upper())
    if m:
        return int(m.group(1))
    return recipe.segment_size


def _build_mode(recipe: CryptoRecipe, iv: bytes) -> Any:
    """按 mode 名构造 cryptography 的模式对象。不支持 → None。"""
    from cryptography.hazmat.primitives.ciphers import modes

    name = recipe.mode.upper()
    if name.startswith("CFB"):
        seg = _cfb_segment_bits(recipe)
        if seg == 8:
            return _import_cfb8()(iv)
        if seg not in (0, 128):
            # cryptography 只有 CFB(128)/CFB8 两档；其余段位无法精确表达 → 拒而非静默按 128 解出乱码。
            logger.warning("[appcrypto] unsupported_cfb_segment_size")
            return None
        return _import_cfb()(iv)  # CFB128（整块反馈）
    if name == "CBC":
        return modes.CBC(iv)
    if name == "ECB":
        return modes.ECB()
    logger.warning("[appcrypto] unsupported_mode")
    return None


def _decrypt_gcm_bytes(
    ct: bytes, key: bytes, iv: bytes, recipe: CryptoRecipe
) -> bytes | None:
    """AES-GCM 认证解密：严格校验认证标签与参数，拒绝未认证/截断密文。"""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if _normalize_algo(recipe.algo) != "AES":
        logger.warning("[appcrypto] unsupported_algorithm")
        return None
    if recipe.aad is not None and len(recipe.aad) > _MAX_AAD_STR_LEN:
        logger.warning("[appcrypto] AES-GCM AAD 长度超上限，拒绝解密")
        return None
    if recipe.gcm_tag_bits not in _VALID_GCM_TAG_BITS:
        logger.warning("[appcrypto] invalid_gcm_tag_length")
        return None
    tag_len = recipe.gcm_tag_bits // 8
    if len(key) not in (16, 24, 32) or not (8 <= len(iv) <= 128) or len(ct) < tag_len:
        logger.warning(
            "[appcrypto] AES-GCM 参数或密文长度非法：key_len=%d iv_len=%d ct_len=%d tag_len=%d",
            len(key),
            len(iv),
            len(ct),
            tag_len,
        )
        return None

    ciphertext, tag = ct[:-tag_len], ct[-tag_len:]
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            cipher = Cipher(
                algorithms.AES(key),
                modes.GCM(iv, tag, min_tag_length=tag_len),
            )
            decryptor = cipher.decryptor()
            if recipe.aad:
                decryptor.authenticate_additional_data(recipe.aad.encode("utf-8"))
            # 仅在 finalize() 认证标签通过后才返回明文；失败走 InvalidTag 丢弃全部字节。
            return decryptor.update(ciphertext) + decryptor.finalize()
    except InvalidTag:
        if _AUTHENTICATION_REJECTED.get() is not None:
            _AUTHENTICATION_REJECTED.set(True)
        logger.warning("[appcrypto] AES-GCM 认证标签校验失败（未通过认证），拒绝输出明文")
        return None
    except ValueError:
        logger.warning(
            "[appcrypto] AES-GCM 解密参数异常：key_len=%d iv_len=%d tag_len=%d",
            len(key),
            len(iv),
            tag_len,
        )
        return None


def _decrypt_bytes(
    ct: bytes, key: bytes, iv: bytes, recipe: CryptoRecipe
) -> bytes | None:
    """用 cryptography 解密密文字节。算法/模式不支持、key/iv 长度非法 → None + warning。"""
    from cryptography.hazmat.primitives.ciphers import Cipher

    try:
        algorithm = _build_algorithm(recipe.algo, key)
    except ValueError:
        logger.warning("[appcrypto] unsupported_mode")
        return None
    if algorithm is None:
        return None
    try:
        mode = _build_mode(recipe, iv)
    except ValueError:
        logger.warning("[appcrypto] unsupported_mode")
        return None
    if mode is None:
        return None

    mode_upper = (recipe.mode or "").strip().upper()
    block_size = 8 if _normalize_algo(recipe.algo) in ("DES", "3DES") else 16
    if mode_upper in ("CBC", "ECB") and len(ct) % block_size != 0:
        if _AUTHENTICATION_REJECTED.get() is not None:
            _AUTHENTICATION_REJECTED.set(True)
        logger.warning(
            "[appcrypto] %s 密文长度 %d 非块大小 %d 整数倍，跳过解密",
            mode_upper,
            len(ct),
            block_size,
        )
        return None

    try:
        # CryptoJS CFB 默认整块反馈（segment_size=128 == 一个 AES 块）；cryptography 的
        # modes.CFB 默认也是 128，二者匹配。warning 静默以免污染测试输出。
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            cipher = Cipher(algorithm, mode)
            decryptor = cipher.decryptor()
            return decryptor.update(ct) + decryptor.finalize()
    except ValueError:
        # key/iv 长度非法、密文长度非块整数倍（CBC/ECB）等。
        logger.warning("[appcrypto] unsupported_mode")
        return None


def _unpad_pkcs7(data: bytes, *, block_size: int = 16) -> bytes | None:
    """手写校验 PKCS7 去填充（更可控）。非法填充 → None。

    CFB 是流模式，cryptography 不强制块对齐，但 CryptoJS 仍按 Pkcs7 在明文末尾补/剥
    填充。这里校验末字节填充长度合法（1..block_size）且尾部全为该值，再剥离。
    """
    if not data or block_size <= 0 or len(data) % block_size:
        return None
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or pad_len > len(data):
        return None
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        return None
    return data[:-pad_len]


__all__ = [
    "CryptoRecipe",
    "decrypt_bytes",
    "decrypt_envelope",
    "recipes_from_meta",
]
