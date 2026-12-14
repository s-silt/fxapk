"""NativeObfuscationAnalyzer 单测：合成高熵/低串（疑加密）与正常 .so 验证启发式。

覆盖：
- 基本属性 name/requires。
- 无 .so → 空 meta、无 Finding。
- 高熵 + 低可读串（种子 PRNG 造"加密样"字节）→ NATIVE-OBFUSCATION-SUSPECTED(MEDIUM) + meta 记录。
- 正常 .so（大量可读符号串）→ 不误报。
- 白名单库（libc++_shared.so）即便内容高熵也不报。
- 太小（<64KB）的 .so 跳过。
- 鲁棒性：read_file 抛异常单库跳过不炸整体。
"""

from __future__ import annotations

import random
import struct

from fxapk.analyzers.native_obfuscation import NativeObfuscationAnalyzer
from fxapk.core.models import AnalyzerResult, Severity

from tests.conftest import FakeContext


def _encrypted_like(n: int = 96 * 1024) -> bytes:
    """确定性"加密样"字节：熵≈8.0、可读串密度低（种子固定，避免 flake）。"""
    return random.Random(1234).randbytes(n)


def _stringy_so(n: int = 96 * 1024) -> bytes:
    """正常 .so 样：大量可读符号串 → 高可读串密度、低熵，不应被判混淆。"""
    body = b"\x7fELF\x02\x01\x01\x00Java_com_test_app_NativeBridge_doWork\x00format=%s len=%d\x00"
    return (body * (n // len(body) + 1))[:n]


def _analyze(files: dict[str, bytes] | None = None) -> AnalyzerResult:
    return NativeObfuscationAnalyzer().analyze(FakeContext(files=files))


def test_analyzer_name_and_requires():
    a = NativeObfuscationAnalyzer()
    assert a.name == "native_obfuscation"
    assert a.requires == ["apk"]


def test_no_so_yields_empty():
    result = _analyze(files={"assets/config.json": b"{}"})
    assert result.error is None
    assert result.findings == []
    assert result.meta["native_obfuscation"] == []


def test_high_entropy_low_string_flagged():
    result = _analyze(files={"lib/arm64-v8a/libcore.so": _encrypted_like()})
    assert result.error is None
    assert len(result.meta["native_obfuscation"]) == 1
    info = result.meta["native_obfuscation"][0]
    assert info["lib"] == "lib/arm64-v8a/libcore.so"
    assert info["entropy"] >= 7.5
    assert info["string_density"] < 0.08

    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.id == "NATIVE-OBFUSCATION-SUSPECTED"
    assert f.severity == Severity.MEDIUM
    assert f.category == "anti_analysis"


def test_normal_stringy_so_not_flagged():
    result = _analyze(files={"lib/arm64-v8a/libbiz.so": _stringy_so()})
    assert result.error is None
    assert result.meta["native_obfuscation"] == []
    assert result.findings == []


def test_benign_allowlisted_lib_not_flagged():
    # libc++_shared.so 在白名单：即便内容高熵也不报（降 FP）。
    result = _analyze(files={"lib/arm64-v8a/libc++_shared.so": _encrypted_like()})
    assert result.meta["native_obfuscation"] == []


def test_small_so_skipped():
    # 小于 64KB 的 .so 统计噪声大 → 跳过。
    result = _analyze(files={"lib/arm64-v8a/libstub.so": _encrypted_like(10 * 1024)})
    assert result.meta["native_obfuscation"] == []


def test_oversized_so_skipped(monkeypatch) -> None:
    """★codex C3：超单文件上限的 .so 被跳过、不参与统计（防超大/zip-bomb .so 撑爆内存）。"""
    import fxapk.analyzers.native_obfuscation as nobf
    monkeypatch.setattr(nobf, "_MAX_LIB_BYTES", 100 * 1024)  # 上限 100KB
    # 200KB 加密样（>_MIN_SIZE 64KB 且 >上限）→ 无上限时会被判混淆，有上限时应跳过
    result = _analyze(files={"lib/arm64-v8a/libbig.so": _encrypted_like(200 * 1024)})
    assert result.meta["native_obfuscation"] == [], "超单文件上限的 .so 未被跳过"


def test_cumulative_budget_stops_scanning(monkeypatch) -> None:
    """★累计预算达上限即停止扫描剩余 .so（对齐 backend_credential 累计预算范式）。"""
    import fxapk.analyzers.native_obfuscation as nobf
    monkeypatch.setattr(nobf, "_MAX_TOTAL_LIB_BYTES", 50 * 1024)  # 预算 50KB
    result = _analyze(files={
        "lib/arm64-v8a/lib1.so": _encrypted_like(96 * 1024),
        "lib/arm64-v8a/lib2.so": _encrypted_like(96 * 1024),
    })
    # lib1 读入即达/超预算 → lib2 前 break；至多 1 个被评估
    assert len(result.meta["native_obfuscation"]) <= 1


def test_read_file_failure_does_not_crash():
    class _Ctx(FakeContext):
        def read_file(self, path: str) -> bytes | None:  # type: ignore[override]
            raise RuntimeError("boom read_file")

    ctx = _Ctx(files={"lib/arm64-v8a/libcore.so": _encrypted_like()})
    result = NativeObfuscationAnalyzer().analyze(ctx)
    # 单库读失败被吞并记录，整体不炸、无误报
    assert result.error is None
    assert result.meta["native_obfuscation"] == []


# --- ELF PT_NOTE 结构签名（VMPacker 类劫持 note 段承载 stub） -----------------


def _elf64_with_ptnote(*, p_flags: int, p_filesz: int) -> bytes:
    """最小 ELF64，含一个可设 flags/filesz 的 PT_NOTE 段；零填充凑够 _MIN_SIZE（零→熵/串密度均低，
    隔离出仅 PT_NOTE 信号，不夹带熵信号）。"""
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELF64
    hdr[5] = 1  # little-endian
    struct.pack_into("<Q", hdr, 32, 64)  # e_phoff
    struct.pack_into("<H", hdr, 54, 56)  # e_phentsize
    struct.pack_into("<H", hdr, 56, 1)   # e_phnum
    ph = bytearray(56)
    struct.pack_into("<I", ph, 0, 4)          # p_type = PT_NOTE
    struct.pack_into("<I", ph, 4, p_flags)    # p_flags
    struct.pack_into("<Q", ph, 32, p_filesz)  # p_filesz
    return bytes(hdr) + bytes(ph) + b"\x00" * (96 * 1024)


def test_pt_note_executable_flagged():
    # PT_NOTE 段带 PF_X（可执行）→ 疑劫持。
    result = _analyze(files={"lib/arm64-v8a/libvmp.so": _elf64_with_ptnote(p_flags=0x5, p_filesz=200)})
    assert result.error is None
    sus = result.meta["native_obfuscation"]
    assert sus and any("PT_NOTE" in s for s in sus[0]["signals"])
    assert result.findings[0].id == "NATIVE-OBFUSCATION-SUSPECTED"


def test_pt_note_oversized_flagged():
    # PT_NOTE 段异常大（>4KB）→ 疑承载解释器 stub。
    result = _analyze(files={"lib/arm64-v8a/libvmp.so": _elf64_with_ptnote(p_flags=0x4, p_filesz=100_000)})
    sus = result.meta["native_obfuscation"]
    assert sus and any("PT_NOTE" in s for s in sus[0]["signals"])


def test_pt_note_normal_not_flagged():
    # ★FP 防回归：正规小 note 段（只读、几百字节）不该触发 PT_NOTE 信号（零填充也无熵信号）→ 空。
    result = _analyze(files={"lib/arm64-v8a/libok.so": _elf64_with_ptnote(p_flags=0x4, p_filesz=300)})
    assert result.meta["native_obfuscation"] == []


# --- 选择性虚拟化：内嵌局部高熵块（整库串密度仍正常，整库门漏判、局部门补上） ---


def test_local_high_entropy_block_flagged():
    pad = b"readable padding string here " * 2000  # ~58KB 可读（高密度、低熵）
    block = random.Random(99).randbytes(600 * 1024)  # 确定性高熵块（≥1 整窗）
    result = _analyze(files={"lib/arm64-v8a/libsel.so": pad + block + pad})
    assert result.error is None
    sus = result.meta["native_obfuscation"]
    assert sus and any("局部高熵块" in s for s in sus[0]["signals"])
    # 全局串密度仍高（整库门未触发，靠局部门）
    assert sus[0]["string_density"] >= 0.08


def _elf32_with_ptnote(*, p_flags: int, p_filesz: int) -> bytes:
    """最小 ELF32（armeabi-v7a），含一个 PT_NOTE 段——覆盖 ELF32 的 filesz@16/flags@24 偏移路径。"""
    hdr = bytearray(52)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 1  # ELF32
    hdr[5] = 1  # little-endian
    struct.pack_into("<I", hdr, 28, 52)  # e_phoff（紧接 52B 头）
    struct.pack_into("<H", hdr, 42, 32)  # e_phentsize
    struct.pack_into("<H", hdr, 44, 1)   # e_phnum
    ph = bytearray(32)
    struct.pack_into("<I", ph, 0, 4)          # p_type = PT_NOTE
    struct.pack_into("<I", ph, 16, p_filesz)  # p_filesz@16（ELF32）
    struct.pack_into("<I", ph, 24, p_flags)   # p_flags@24（ELF32）
    return bytes(hdr) + bytes(ph) + b"\x00" * (96 * 1024)


def test_pt_note_executable_flagged_elf32():
    # ELF32 偏移路径（p_filesz@16 / p_flags@24 与 ELF64 不同）防回归。
    result = _analyze(files={"lib/armeabi-v7a/libvmp.so": _elf32_with_ptnote(p_flags=0x5, p_filesz=200)})
    sus = result.meta["native_obfuscation"]
    assert sus and any("PT_NOTE" in s for s in sus[0]["signals"])


def test_pt_note_oversized_flagged_elf32():
    result = _analyze(files={"lib/armeabi-v7a/libvmp.so": _elf32_with_ptnote(p_flags=0x4, p_filesz=50_000)})
    sus = result.meta["native_obfuscation"]
    assert sus and any("PT_NOTE" in s for s in sus[0]["signals"])


def test_entropy_matches_counter_reference_formula():
    """C-level bytes.count(b) entropy matches reference Counter formula across byte distributions."""
    import math
    from collections import Counter

    def _ref_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())

    samples = [
        b"",
        b"\x00" * 4096,
        b"AB" * 2048,
        bytes(range(256)) * 16,
        b"\x00" * 3000 + b"\xff" * 100 + bytes(range(64)),
        _encrypted_like(64 * 1024),
    ]
    for blob in samples:
        got = NativeObfuscationAnalyzer._entropy(blob)
        ref = _ref_entropy(blob)
        assert abs(got - ref) < 1e-12, f"entropy mismatch: got={got} ref={ref}"
