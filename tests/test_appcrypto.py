"""fxapk.core.appcrypto（C5b 解密器）单测。

覆盖：
- 合成密文解密成功（AES-CFB/Pkcs7 + base64 + iv=md5(key+ts).hex[:16]）→ 解回原明文。
- iv 派生正确性：ts=1700000000000 → e83b22226e37f79f。
- 缺 crypto 库降级：monkeypatch _HAS_CRYPTO=False → None + warning，不抛。
- 解密失败保留密文：坏 base64 / 错 padding → None + warning，不抛。
- hex payload + hex key 变体解密成功（覆盖多解析分支）。
- CryptoRecipe.from_meta：从 dict 构造 / None 输入。
全程 type hints。
"""

from __future__ import annotations

import base64
import hashlib
import logging

import pytest

from fxapk.core import appcrypto
from fxapk.core.appcrypto import (
    CryptoRecipe,
    _import_cfb,
    _import_cfb8,
    decrypt_envelope,
)

_KEY = "0123456789abcdef0123456789abcdef"
_TS = 1700000000000
_PLAINTEXT = (
    '{"webName":"示例证券","register":"/api/register",'
    '"login":"/api/login","inviteCode":"ABC123"}'
)


# ---------------------------------------------------------------------------
# 合成密文构造（测试内用 cryptography 加密，复刻真样本配方）
# ---------------------------------------------------------------------------


def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    pad = block - (len(data) % block)
    return data + bytes([pad]) * pad


def _encrypt_envelope_b64(
    plaintext: str,
    *,
    key: str = _KEY,
    ts: int = _TS,
    payload_encoding: str = "base64",
) -> str:
    """用真样本配方加密明文，返回信封 data 字段（base64 或 hex）。"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    kb = key.encode("utf-8")
    iv = hashlib.md5(kb + str(ts).encode()).hexdigest()[:16].encode("utf-8")
    enc = Cipher(algorithms.AES(kb), _import_cfb()(iv)).encryptor()
    ct = enc.update(_pkcs7_pad(plaintext.encode("utf-8"))) + enc.finalize()
    if payload_encoding == "hex":
        return ct.hex()
    return base64.b64encode(ct).decode("ascii")


# ---------------------------------------------------------------------------
# 解密成功
# ---------------------------------------------------------------------------


def test_decrypt_envelope_roundtrip_success() -> None:
    payload = _encrypt_envelope_b64(_PLAINTEXT)
    recipe = CryptoRecipe(key=_KEY)
    out = decrypt_envelope(payload, recipe, _TS)
    assert out == _PLAINTEXT


def test_decrypt_cfb8_segment_size_honored() -> None:
    """★CFB8：段大小必须被尊重。``AES/CFB8`` 密文用默认 CFB(128) 解会得到乱码；
    修前 _build_mode 忽略 segment_size 恒用 CFB128 → 本用例失败。"""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    kb = _KEY.encode("utf-8")
    ts = _TS
    iv = hashlib.md5(kb + str(ts).encode()).hexdigest()[:16].encode("utf-8")
    enc = Cipher(algorithms.AES(kb), _import_cfb8()(iv)).encryptor()  # 8-bit 段
    ct = enc.update(_pkcs7_pad(_PLAINTEXT.encode("utf-8"))) + enc.finalize()
    payload = base64.b64encode(ct).decode("ascii")

    # 段位经 mode 名 CFB8 携带。
    recipe = CryptoRecipe(key=_KEY, mode="CFB8")
    assert decrypt_envelope(payload, recipe, ts) == _PLAINTEXT
    # 段位经 segment_size 字段携带（mode 仍写 CFB）也须生效。
    recipe2 = CryptoRecipe(key=_KEY, mode="CFB", segment_size=8)
    assert decrypt_envelope(payload, recipe2, ts) == _PLAINTEXT
    # 反证：默认 CFB(128) 解 CFB8 密文 → 绝不还原出原文。
    recipe_wrong = CryptoRecipe(key=_KEY, mode="CFB")  # segment_size 默认 128
    assert decrypt_envelope(payload, recipe_wrong, ts) != _PLAINTEXT


def test_decrypt_envelope_timestamp_as_str() -> None:
    """timestamp 以 str 传入也能正确派生 iv。"""
    payload = _encrypt_envelope_b64(_PLAINTEXT)
    recipe = CryptoRecipe(key=_KEY)
    assert decrypt_envelope(payload, recipe, str(_TS)) == _PLAINTEXT


def test_derive_iv_known_value() -> None:
    """iv 派生正确性：给定 key 与 ts，落在下面这个已知值上。

    期望值按 ``md5(key + str(ts)).hexdigest()[:16]`` **独立复算**得出，
    不是取被测函数的输出——否则这条断言恒真，改坏派生逻辑也测不出来。
    """
    recipe = CryptoRecipe(key=_KEY)
    iv = appcrypto._derive_iv(recipe, _TS)
    assert iv == b"e83b22226e37f79f"


def test_decrypt_hex_payload_and_hex_key() -> None:
    """hex 载荷 + hex key 变体解密成功（覆盖多解析分支）。"""
    hex_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    kb = bytes.fromhex(hex_key)
    iv = hashlib.md5(hex_key.encode() + str(_TS).encode()).hexdigest()[:16].encode("utf-8")
    enc = Cipher(algorithms.AES(kb), _import_cfb()(iv)).encryptor()
    ct = enc.update(_pkcs7_pad(_PLAINTEXT.encode("utf-8"))) + enc.finalize()
    hex_payload = ct.hex()

    recipe = CryptoRecipe(key=hex_key, key_encoding="hex", payload_encoding="hex")
    assert decrypt_envelope(hex_payload, recipe, _TS) == _PLAINTEXT


def test_decrypt_auto_payload_encoding() -> None:
    """payload_encoding=auto 先试 base64。"""
    payload = _encrypt_envelope_b64(_PLAINTEXT)
    recipe = CryptoRecipe(key=_KEY, payload_encoding="auto")
    assert decrypt_envelope(payload, recipe, _TS) == _PLAINTEXT


# ---------------------------------------------------------------------------
# 缺库降级
# ---------------------------------------------------------------------------


def test_missing_crypto_degrades(monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    monkeypatch.setattr(appcrypto, "_HAS_CRYPTO", False)
    payload = "anything"
    recipe = CryptoRecipe(key=_KEY)
    with caplog.at_level(logging.WARNING):
        out = decrypt_envelope(payload, recipe, _TS)
    assert out is None
    assert any("cryptography" in r.message for r in caplog.records)


# ---------------------------------------------------------------------------
# 解密失败保留密文（None + warning，不抛）
# ---------------------------------------------------------------------------


def test_bad_base64_returns_none(caplog) -> None:
    recipe = CryptoRecipe(key=_KEY)
    with caplog.at_level(logging.WARNING):
        out = decrypt_envelope("!!!not base64!!!", recipe, _TS)
    assert out is None
    assert caplog.records


def test_wrong_key_returns_none() -> None:
    """key 不对 → 解出非合法 UTF-8 或 padding 错 → None（不假成功）。"""
    payload = _encrypt_envelope_b64(_PLAINTEXT)
    recipe = CryptoRecipe(key="ffffffffffffffffffffffffffffffff")
    assert decrypt_envelope(payload, recipe, _TS) is None


def test_empty_payload_returns_none() -> None:
    assert decrypt_envelope("", CryptoRecipe(key=_KEY), _TS) is None


def test_empty_key_returns_none() -> None:
    payload = _encrypt_envelope_b64(_PLAINTEXT)
    assert decrypt_envelope(payload, CryptoRecipe(key=""), _TS) is None


def test_corrupt_padding_returns_none() -> None:
    """密文被改动 → padding 校验失败 → None。"""
    payload = _encrypt_envelope_b64(_PLAINTEXT)
    raw = bytearray(base64.b64decode(payload))
    raw[-1] ^= 0xFF  # 破坏最后一块 → padding 错
    corrupt = base64.b64encode(bytes(raw)).decode()
    assert decrypt_envelope(corrupt, CryptoRecipe(key=_KEY), _TS) is None


# ---------------------------------------------------------------------------
# CryptoRecipe.from_meta
# ---------------------------------------------------------------------------


def test_from_meta_builds_recipe() -> None:
    meta = {
        "algo": "AES",
        "mode": "CFB",
        "padding": "Pkcs7",
        "key": _KEY,
        "key_encoding": "utf8",
        "iv_derive": "md5(key+ts)[:16]",
        "payload_encoding": "base64",
    }
    recipe = CryptoRecipe.from_meta(meta)
    assert recipe is not None
    assert recipe.key == _KEY
    payload = _encrypt_envelope_b64(_PLAINTEXT)
    assert decrypt_envelope(payload, recipe, _TS) == _PLAINTEXT


def test_from_meta_none_when_empty() -> None:
    assert CryptoRecipe.from_meta(None) is None
    assert CryptoRecipe.from_meta({}) is None
    assert CryptoRecipe.from_meta("not a dict") is None


def test_invalid_hex_key_is_not_logged(caplog) -> None:
    secret = "private-key-fixture"
    with caplog.at_level(logging.WARNING):
        assert appcrypto._build_key(CryptoRecipe(key=secret, key_encoding="hex")) == b""
    assert secret[:16] not in caplog.text
    assert "key_encoding=hex" in caplog.text


def test_invalid_hex_iv_is_not_logged(caplog) -> None:
    value = "private-iv-fixture"
    with caplog.at_level(logging.WARNING):
        assert appcrypto._derive_iv(CryptoRecipe(key_encoding="hex", iv_derive="fixed", iv_value=value), 0) == b""
    assert value[:16] not in caplog.text
    assert "iv_value" in caplog.text


@pytest.mark.parametrize("symbol", ["CFB", "CFB8"])
def test_mode_symbol_missing_keeps_legacy_fallback(monkeypatch, symbol) -> None:
    import sys
    from types import SimpleNamespace

    legacy_modes = SimpleNamespace(CFB=object(), CFB8=object())
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.modes", legacy_modes)
    monkeypatch.setattr(appcrypto, "import_module", lambda name: SimpleNamespace())
    helper = appcrypto._import_cfb if symbol == "CFB" else appcrypto._import_cfb8
    assert helper() is getattr(legacy_modes, symbol)


def test_triple_des_symbol_missing_keeps_legacy_fallback(monkeypatch) -> None:
    import sys
    from types import SimpleNamespace

    legacy_algorithms = SimpleNamespace(TripleDES=object())
    monkeypatch.setitem(
        sys.modules,
        "cryptography.hazmat.primitives.ciphers.algorithms",
        legacy_algorithms,
    )
    monkeypatch.setattr(appcrypto, "import_module", lambda name: SimpleNamespace())
    assert appcrypto._import_triple_des() is legacy_algorithms.TripleDES


@pytest.mark.parametrize(
    ("algo", "key_str", "payload"),
    [
        (
            "3DES",
            "0123456789abcdefABCDEF01",
            "jvk2ydoKA3o5ewM6B67FAcLoadOZfMh5erETXe0xZiK2BAloopt8rvvlcUlbzYFV"
            "855mxRhUYHNemOwk8gWXHQKLHUIuPFSUr/RFDHPTb7iKvmxLGzNuE7AP4Us/PJUH"
            "oAWzF62A3E8=",
        ),
        (
            "3DES",
            "0123456789abcdef",
            "pZwXaAmrBXQ8Yd+2ju7huEn6U7h9mTZB6xJAPw4Mp/LmOrhu72Yj/InlPZoATxKG"
            "l7+QVnnAMKIoSb/msKYBaKlbNxNpdylnxx70EHmS510EYlcYSdcvYSWGVTUN/Sgn"
            "UC16UYxr+14=",
        ),
        (
            "DES",
            "01234567",
            "LZys18L4cp/0/aONKLuFpj2gRCRyiIZ5Ue2vRBTq/qKKw59TM4RjDaNXRbl9qXbA"
            "kcULMlVIyFTXv8VfbuZb/mZlIuSaZkaEJwDSw7jGNwMkeYjSJjebD3hghLx5AI6B"
            "0MMG2qjT5nA=",
        ),
    ],
)
def test_decrypt_triple_des_and_des_no_deprecation_warnings(
    algo: str,
    key_str: str,
    payload: str,
) -> None:
    # Precomputed CBC/PKCS7 synthetic vectors (IV="12345678") exercise decryption of legacy
    # 24B/16B 3DES and 8B DES sample recipes without calling a weak-cipher encryptor in tests.
    recipe = CryptoRecipe(
        algo=algo,
        mode="CBC",
        padding="Pkcs7",
        key=key_str,
        iv_derive="fixed",
        iv_value="12345678",
    )
    assert decrypt_envelope(payload, recipe, _TS) == _PLAINTEXT
