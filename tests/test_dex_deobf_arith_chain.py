"""C2：``dex_string_deobf`` 内联解密循环 ≤3 步算术链（元素 ± 常量、与密钥 xor、结果 ± / ^ 常量）。"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from fxapk.core.dex_string_deobf import DeobfBudget, deobfuscate_dex_bytes
from tests.test_codex_dex_elf_fixes import (
    _append_fill_payload,
    _op_add_lit8,
    _op_aget_byte,
    _op_aput_byte,
    _op_if_lt,
    _op_xor_lit8,
)
from tests.test_dex_string_deobf import (
    _ClassSpec,
    _MethodSpec,
    _MiniDexBuilder,
    _op_const16,
    _op_fill_array_data,
    _op_new_array,
)

SECRET = "https://chain.example.test/api"
KEY = 0x5A


def _rsub_lit8(dst: int, src: int, lit: int) -> list[int]:
    return [0xD9 | ((dst & 0xFF) << 8), (src & 0xFF) | ((lit & 0xFF) << 8)]


def _const4(dst: int, val: int) -> int:
    return 0x12 | ((dst & 0xF) << 8) | ((val & 0xF) << 12)


def _int_to_byte(dst: int, src: int) -> int:
    return 0x8D | ((dst & 0xF) << 8) | ((src & 0xF) << 12)


# 每步：(编码前后同一字节的变换, 生成指令)。v3 是正在变换的元素寄存器。
Step = tuple[Callable[[int], int], list[int]]
PRE_SUB5: Step = (lambda x: x - 5, _op_add_lit8(3, 3, -5))
XOR_KEY: Step = (lambda x: x ^ KEY, _op_xor_lit8(3, 3, KEY))
POST_ADD7: Step = (lambda x: x + 7, _op_add_lit8(3, 3, 7))
POST_RSUB: Step = (lambda x: 100 - x, _rsub_lit8(3, 3, 100))
POST_XOR3: Step = (lambda x: x ^ 0x33, _op_xor_lit8(3, 3, 0x33))
# const4 v5, 7；sub-int v3, v5, v3（常量在左：7 - x）。
POST_CONST_MINUS: Step = (lambda x: 7 - x, [_const4(5, 7), 0x91 | (3 << 8), 5 | (3 << 8)])


def _encode(chain: list[Step]) -> bytes:
    """枚举求逆：找每个明文字节在链下的原像（链对 mod 256 是双射）。"""
    table = {}
    for e in range(256):
        x = e
        for fn, _ in chain:
            x = fn(x) & 0xFF
        table[x] = e
    return bytes(table[p] for p in SECRET.encode())


def _run(chain: list[Step]) -> set[str]:
    enc = _encode(chain)
    b = _MiniDexBuilder()
    cls = "Lcom/example/obf/Chain;"
    b.add_type("[B")
    spec = _ClassSpec(desc=cls, methods=[_MethodSpec(cls, "m", (), "V", 0x0009, 8, 0, 0)])
    b.add_class(spec)
    _s, t_idx, _p, _f, _m = b.finalize_indices()
    w = [*_op_const16(1, len(enc)), *_op_new_array(0, 1, t_idx["[B"])]
    fp = len(w)
    w.extend(_op_fill_array_data(0, 0))
    w.append(_const4(2, 0))
    lpc = len(w)
    w.extend(_op_aget_byte(3, 0, 2))
    for _fn, ins in chain:
        w.extend(ins)
    w.extend([_int_to_byte(3, 3), *_op_aput_byte(3, 0, 2), *_op_add_lit8(2, 2, 1)])
    w.extend(_op_if_lt(2, 1, lpc - len(w)))
    w.append(0x000E)
    _append_fill_payload(w, fp, 0, enc)
    spec.methods[0].words = w
    recs, _stats = deobfuscate_dex_bytes(b.build(), budget=DeobfBudget(max_code_units=2048))
    return {r.value for r in recs}


@pytest.mark.parametrize("chain", [
    [PRE_SUB5, XOR_KEY],
    [XOR_KEY, POST_ADD7],
    [XOR_KEY, POST_RSUB],
    [PRE_SUB5, XOR_KEY, POST_ADD7],
    [XOR_KEY, POST_ADD7, POST_XOR3],
    [XOR_KEY, POST_CONST_MINUS],
], ids=["pre", "post_add", "post_rsub", "pre_post", "post_two", "post_const_minus_reg"])
def test_chains_up_to_three_steps_decode(chain: list[Step]) -> None:
    assert _run(chain) == {SECRET}


def test_plain_xor_still_decodes() -> None:
    assert _run([XOR_KEY]) == {SECRET}


def test_four_step_chain_is_not_claimed() -> None:
    assert _run([PRE_SUB5, XOR_KEY, POST_ADD7, POST_XOR3]) == set()


def test_arithmetic_without_key_xor_is_not_claimed() -> None:
    assert _run([PRE_SUB5, POST_ADD7]) == set()
