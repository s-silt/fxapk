from io import BytesIO

import pytest

from fxapk.core.bounded_io import read_limited


@pytest.mark.parametrize("size,limit", [(0, 0), (1, 0), (3, 3), (4, 3), (100000, 100000), (100001, 100000)])
def test_incremental_read_has_exact_old_limit_semantics(size, limit):
    raw = b"x" * size
    assert read_limited(BytesIO(raw), limit) == raw[:limit + 1]


def test_small_file_never_requests_the_whole_large_budget():
    reads = []
    class Stream(BytesIO):
        def read(self, size=-1):
            reads.append(size)
            return super().read(size)
    assert read_limited(Stream(b'{"synthetic":true}'), 128 * 1024 * 1024) == b'{"synthetic":true}'
    assert max(reads) <= 65536


def test_scan_text_resources_prechecks_declared_size_and_uses_read_file_bounded() -> None:
    """A38：scan_text_resources 须前置 declared_size 拒绝超限资源（零解压），并通过 read_file_bounded 拦截伪造小声明膨胀条目。"""
    from fxapk.analyzers._common import scan_text_resources

    read_file_calls: list[str] = []
    bounded_calls: list[tuple[str, int]] = []

    class _BoundedCtx:
        platform = "android"

        def list_files(self) -> list[str]:
            return ["assets/declared_huge.json", "assets/forged_bomb.json", "assets/ok.json"]

        def declared_size(self, path: str) -> int | None:
            return {
                "assets/declared_huge.json": 1024,
                "assets/forged_bomb.json": 32,
                "assets/ok.json": 18,
            }.get(path)

        def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
            bounded_calls.append((path, max_bytes))
            if path == "assets/forged_bomb.json":
                return None, "actual_over_cap"
            if path == "assets/ok.json":
                return b'{"status":"ready"}', None
            raise AssertionError(f"unexpected bounded read: {path}")

        def read_file(self, path: str) -> bytes | None:
            read_file_calls.append(path)
            raise AssertionError("read_file must not be called when read_file_bounded is available")

    seen: list[tuple[str, str]] = []
    gaps = scan_text_resources(
        _BoundedCtx(),  # type: ignore[arg-type]
        "probe",
        lambda text, path: seen.append((path, text)),
        max_bytes=128,
        max_total_bytes=512,
    )
    assert read_file_calls == []
    assert ("assets/declared_huge.json", 128) not in bounded_calls
    assert seen == [("assets/ok.json", '{"status":"ready"}')]
    assert gaps == {"oversize_skipped": 2}


def test_collect_app_so_string_blobs_enforces_streaming_total_budget(tmp_path) -> None:
    """A38：collect_app_so_string_blobs 流式三窗读取须严格扣减累计解压总预算并记录 stats。"""
    import zipfile

    from fxapk.analyzers._common import collect_app_so_string_blobs

    apk_file = tmp_path / "sample.apk"
    payload_a = b"ALPHA_MARKER_ONE\x00" + (b"A" * 4096)
    payload_b = b"BETA_MARKER_TWO\x00" + (b"B" * 4096)
    payload_c = b"GAMMA_OVERSIZE_THREE\x00" + (b"C" * 16384)
    with zipfile.ZipFile(apk_file, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lib/arm64-v8a/libcustom_c.so", payload_c)
        zf.writestr("lib/arm64-v8a/libcustom_a.so", payload_a)
        zf.writestr("lib/arm64-v8a/libcustom_b.so", payload_b)

    class _SoCtx:
        apk_path = str(apk_file)

        def native_libs(self) -> list[str]:
            return [
                "lib/arm64-v8a/libcustom_c.so",
                "lib/arm64-v8a/libcustom_a.so",
                "lib/arm64-v8a/libcustom_b.so",
            ]

        def list_files(self) -> list[str]:
            return self.native_libs()

        def read_file(self, path: str) -> bytes | None:
            raise AssertionError(f"streaming oversize/budget must not fall back to read_file({path})")

    stats: dict[str, int] = {}
    blobs = collect_app_so_string_blobs(
        _SoCtx(),  # type: ignore[arg-type]
        "so_probe",
        window=1024,
        max_lib_bytes=8192,
        max_total_bytes=5000,
        stats=stats,
    )
    assert [p for p, _ in blobs] == ["lib/arm64-v8a/libcustom_a.so"]
    assert "alpha_marker_one" in blobs[0][1]
    assert stats == {"oversize_skipped": 1, "budget_exhausted": 1}


def test_read_member_bounded_zero_cost_on_exception_and_missing_optional_path() -> None:
    """A38 对抗回归：read_file_bounded 抛异常不得虚扣全额 cap 致盲后续库；不存在的可选路径 missing_declaration 不得误报 read_failed。"""
    from fxapk.analyzers._common import iter_bounded_so_bytes, read_member_bounded

    class _ExcCtx:
        def list_files(self) -> list[str]:
            return ["lib/arm64-v8a/lib00_bad.so", "lib/arm64-v8a/lib01_good.so"]

        def declared_size(self, path: str) -> int | None:
            return {"lib/arm64-v8a/lib00_bad.so": 16, "lib/arm64-v8a/lib01_good.so": 32}.get(path)

        def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
            if path == "assets/optional_absent.json":
                return None, "missing_declaration"
            if path == "lib/arm64-v8a/lib00_bad.so":
                raise OSError("corrupt member")
            return b"GOOD_PAYLOAD_BYTES", None

        def read_file(self, path: str) -> bytes | None:
            return None

    ctx = _ExcCtx()
    assert read_member_bounded(ctx, "probe", "assets/optional_absent.json", max_bytes=1024) == (None, None, 0)  # type: ignore[arg-type]

    so_stats: dict[str, int] = {}
    yielded = list(
        iter_bounded_so_bytes(
            ctx,  # type: ignore[arg-type]
            "probe",
            ctx.list_files(),
            max_bytes=64 * 1024 * 1024,
            max_total_bytes=32 * 1024 * 1024,
            stats=so_stats,
        )
    )
    assert yielded == [("lib/arm64-v8a/lib01_good.so", b"GOOD_PAYLOAD_BYTES")]
    assert so_stats == {"read_failed": 1}
    assert "budget_exhausted" not in so_stats

def test_read_member_bounded_reads_known_member_when_declaration_is_unknown() -> None:
    """声明大小查不到的已知成员按“无法判断”放行：读到则返回原字节，超限与读不到分别如实归类，不直接记读取失败。"""
    from fxapk.analyzers._common import read_member_bounded, scan_text_resources

    sep = chr(92)
    small, big, gone = f"assets/cfg{sep}a.json", f"assets/big{sep}b.json", f"assets/gone{sep}c.json"
    payload = b'{"k":"UNKNOWN-DECL-MARKER"}'

    class _UnknownDeclCtx:
        platform = "android"
        data = {small: payload, big: b"x" * 2048}

        def list_files(self) -> list[str]:
            return [small, big, gone]

        def declared_size(self, path: str) -> int | None:
            return None

        def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
            return None, "missing_declaration"

        def read_file(self, path: str) -> bytes | None:
            return self.data.get(path)

    ctx = _UnknownDeclCtx()
    assert read_member_bounded(ctx, "probe", small, max_bytes=1024) == (payload, None, len(payload))  # type: ignore[arg-type]
    assert read_member_bounded(ctx, "probe", big, max_bytes=1024) == (None, "oversize_skipped", 0)  # type: ignore[arg-type]
    assert read_member_bounded(  # type: ignore[arg-type]
        ctx, "probe", big, max_bytes=4096, remaining_budget=1000
    ) == (None, "budget_exhausted", 0)
    assert read_member_bounded(ctx, "probe", gone, max_bytes=1024) == (None, "read_failed", 0)  # type: ignore[arg-type]
    assert read_member_bounded(ctx, "probe", "assets/absent.json", max_bytes=1024) == (None, None, 0)  # type: ignore[arg-type]

    seen: list[tuple[str, str]] = []
    coverage = scan_text_resources(
        ctx,  # type: ignore[arg-type]
        "probe",
        lambda text, path: seen.append((path, text)),
        max_bytes=1024,
        max_total_bytes=1 << 20,
    )
    assert seen == [(small, payload.decode("utf-8"))]
    assert coverage == {"read_failed": 1, "oversize_skipped": 1}


@pytest.mark.parametrize("prefetched", [True, False], ids=["prefetched", "read_file"])
def test_over_limit_member_with_unknown_declaration_does_not_starve_later_member(prefetched: bool) -> None:
    """声明大小查不到的超限成员排在前面时不占累计预算：预读字节出口与整件读取出口的判定、计费和后续成员的扫描结果相同。"""
    from fxapk.analyzers._common import read_member_bounded, scan_text_resources

    sep = chr(92)
    big, small = f"assets/big{sep}b.json", f"assets/cfg{sep}a.json"
    payload = b'{"k":"UNKNOWN-DECL-MARKER"}'
    data = {big: b"x" * 2048, small: payload}

    class _Ctx:
        platform = "android"

        def list_files(self) -> list[str]:
            return [big, small]

        def declared_size(self, path: str) -> int | None:
            return None

        def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
            return None, "missing_declaration"

        def read_file(self, path: str) -> bytes | None:
            if prefetched:
                raise AssertionError("prefetched bytes must be used")
            return data.get(path)

    ctx = _Ctx()
    if prefetched:
        ctx._files = dict(data)  # type: ignore[attr-defined]
    assert read_member_bounded(ctx, "probe", big, max_bytes=1024) == (None, "oversize_skipped", 0)  # type: ignore[arg-type]
    assert read_member_bounded(  # type: ignore[arg-type]
        ctx, "probe", big, max_bytes=4096, remaining_budget=1000
    ) == (None, "budget_exhausted", 0)
    assert read_member_bounded(ctx, "probe", small, max_bytes=1024) == (payload, None, len(payload))  # type: ignore[arg-type]

    seen: list[str] = []
    coverage = scan_text_resources(
        ctx,  # type: ignore[arg-type]
        "probe",
        lambda text, path: seen.append(path),
        max_bytes=1024,
        max_total_bytes=1000,
    )
    assert seen == [small]
    assert coverage == {"oversize_skipped": 1}


def test_scan_text_resources_reads_backslash_named_member_of_real_apk(tmp_path) -> None:
    """成员名含反斜杠的真实归档：主进程上下文里照常读到并扫描；超过单成员上限的解压被截停，不缓存、不记台账失败。"""
    import zipfile

    from fxapk.analyzers._common import read_member_bounded, scan_text_resources
    from fxapk.core import apk as apk_module
    from fxapk.core.models import AnalysisConfig

    sep = chr(92)
    small, big = f"assets/cfg{sep}a.json", f"assets/big{sep}b.json"
    big_body = b'{"pad":"' + b"y" * 300_000 + b'"}'
    apk_path = tmp_path / "backslash.apk"
    with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", b'<?xml version="1.0"?><manifest package="com.test.synthetic"/>')
        for name, body in ((small, b'{"k":"BACKSLASH-MEMBER-MARKER"}'), (big, big_body)):
            info = zipfile.ZipInfo("placeholder")
            info.filename = name
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, body)
        archive.writestr("assets/plain.json", b'{"k":"PLAIN-MEMBER-MARKER"}')
    with zipfile.ZipFile(apk_path) as archive:
        assert {small, big} <= {item.orig_filename for item in archive.infolist()}

    ctx = apk_module.load_apk(str(apk_path), AnalysisConfig(online=False))
    assert {small, big} <= set(ctx.list_files())
    assert read_member_bounded(ctx, "probe", big, max_bytes=4096) == (None, "oversize_skipped", 0)  # type: ignore[arg-type]
    assert big not in ctx._read_cache
    assert ctx.file_read_ledger.failure_for(big) is None

    seen: dict[str, str] = {}

    def _on_text(text: str, path: str) -> None:
        seen[path] = text

    coverage = scan_text_resources(
        ctx,  # type: ignore[arg-type]
        "probe",
        _on_text,
        max_bytes=4096,
        max_total_bytes=1 << 20,
    )
    assert seen.get(small) == '{"k":"BACKSLASH-MEMBER-MARKER"}'
    assert seen.get("assets/plain.json") == '{"k":"PLAIN-MEMBER-MARKER"}'
    assert big not in seen
    assert coverage == {"oversize_skipped": 1}
    assert ctx.read_file(big) == big_body


def _prefix_bulk(head: bytes, size: int) -> bytes:
    pad = b"\n// padding line for synthetic bulk content 0123456789\n"
    return (head + pad * ((size - len(head)) // len(pad) + 1))[:size]


def test_collect_text_resource_corpus_keeps_prefix_of_oversize_member() -> None:
    """A38：超 max_bytes 但未超硬顶的成员只扫前缀（不整件跳过），并记 content_truncated；经 read_file_bounded 且 cap 取 max(max_bytes, 硬顶)。"""
    from fxapk.analyzers._common import PREFIX_READ_HARD_CAP_BYTES, collect_text_resource_corpus
    from tests.conftest import FakeContext

    marker = b"PREFIX-MARKER-ALPHA\n"
    blob = _prefix_bulk(marker, 600 * 1024)
    ctx = FakeContext(files={"assets/config.json": blob})
    stats: dict[str, int] = {}
    corpus = collect_text_resource_corpus(
        ctx,  # type: ignore[arg-type]
        "probe",
        ctx.list_files(),
        max_files=10,
        max_bytes=512 * 1024,
        is_text=lambda p: p.endswith(".json"),
        stats=stats,
    )
    assert len(corpus) == 1
    _kind, path, text = corpus[0]
    assert path == "assets/config.json"
    assert text.startswith("PREFIX-MARKER-ALPHA")
    assert len(text) == 512 * 1024
    assert stats == {"content_truncated": 1}

    bounded_calls: list[tuple[str, int]] = []

    class _BoundedCtx(FakeContext):
        def read_file_bounded(self, path: str, max_bytes: int):  # type: ignore[no-untyped-def]
            bounded_calls.append((path, max_bytes))
            data = super().read_file(path)
            if data is not None and len(data) > max_bytes:
                return None, "actual_over_cap"
            return data, None

        def read_file(self, path: str):  # type: ignore[override]
            raise AssertionError("read_file must not be used when read_file_bounded exists")

    bctx = _BoundedCtx(files={"assets/config.json": blob})
    corpus = collect_text_resource_corpus(
        bctx,  # type: ignore[arg-type]
        "probe",
        ["assets/config.json"],
        max_files=10,
        max_bytes=512 * 1024,
        is_text=lambda p: True,
    )
    assert len(corpus) == 1
    assert bounded_calls == [("assets/config.json", max(512 * 1024, PREFIX_READ_HARD_CAP_BYTES))]


def test_collect_text_resource_corpus_skips_member_over_hard_cap(monkeypatch) -> None:
    """A38：声明大小超过解压硬顶的成员整件跳过并记 oversize_skipped。"""
    from fxapk.analyzers import _common
    from tests.conftest import FakeContext

    monkeypatch.setattr(_common, "PREFIX_READ_HARD_CAP_BYTES", 1024)
    ctx = FakeContext(files={"assets/big.json": b"a" * 2048})
    stats: dict[str, int] = {}
    corpus = _common.collect_text_resource_corpus(
        ctx,  # type: ignore[arg-type]
        "probe",
        ctx.list_files(),
        max_files=10,
        max_bytes=256,
        is_text=lambda p: True,
        stats=stats,
    )
    assert corpus == []
    assert stats == {"oversize_skipped": 1}


def test_collect_text_resource_corpus_truncated_utf16_prefix_still_decodes() -> None:
    """A38：UTF-16LE BOM 文本超 max_bytes 时前缀截断后仍能解码并以原文开头。"""
    from fxapk.analyzers._common import collect_text_resource_corpus
    from tests.conftest import FakeContext

    original = "HEAD-MARKER-BETA " + "x" * 400
    raw = b"\xff\xfe" + original.encode("utf-16-le")
    ctx = FakeContext(files={"assets/u16.txt": raw})
    stats: dict[str, int] = {}
    corpus = collect_text_resource_corpus(
        ctx,  # type: ignore[arg-type]
        "probe",
        ctx.list_files(),
        max_files=10,
        max_bytes=128,
        is_text=lambda p: True,
        stats=stats,
    )
    assert len(corpus) == 1
    assert corpus[0][2].startswith("HEAD-MARKER-BETA")
    assert stats == {"content_truncated": 1}


def test_contacts_and_payment_see_prefix_of_large_text_resource() -> None:
    """A38：600 KiB（超 512 KiB 前缀上限）文本资源开头的联系方式/支付标记仍须命中。"""
    from fxapk.analyzers.contacts import ContactsAnalyzer
    from fxapk.analyzers.payment import PaymentAnalyzer
    from tests.conftest import FakeContext

    head = (
        b'{"support":"https://t.me/synthetic_support_channel","tg":"@synthetic_support_channel",'  # leak-scan: allow Telegram 链接提取夹具，频道名为合成值
        b'"qq":"QQ:123456789","wallet":"TXYZsyntheticPlaceholder","pay":"alipay.trade.app.pay usdt trc20"}\n'  # leak-scan: allow QQ 提取夹具，号码为合成值
    )
    ctx = FakeContext(files={"assets/config.json": _prefix_bulk(head, 600 * 1024)})
    assert ContactsAnalyzer().analyze(ctx).meta["contacts"] == {"qq": 1, "telegram": 1}
    assert PaymentAnalyzer().analyze(ctx).meta["payment_keywords"] == ["USDT / 虚拟货币 (crypto)"]

class _OverCapFirstContext:
    """第一个成员声明很小、实际解压超限（read_file_bounded 返回 actual_over_cap），其余正常。"""

    platform = "android"

    def __init__(self, over_cap_path: str, files: dict[str, bytes]) -> None:
        self._over_cap_path = over_cap_path
        self._files = {over_cap_path: b"x", **files}

    def list_files(self) -> list[str]:
        return list(self._files)

    def declared_size(self, path: str) -> int | None:
        return len(self._files[path]) if path in self._files else None

    def read_file_bounded(self, path: str, max_bytes: int) -> tuple[bytes | None, str | None]:
        if path == self._over_cap_path:
            return None, "actual_over_cap"
        return self._files[path], None


@pytest.mark.parametrize("max_total_bytes", [64 * 1024 * 1024, 2 * 512 * 1024])
def test_collect_text_resource_corpus_over_cap_member_does_not_starve_later_members(
    max_total_bytes: int,
) -> None:
    """A38：伪造小声明的超限成员只扣 max_bytes（而非读取硬顶），不得耗尽累计预算饿死后续成员。"""
    from fxapk.analyzers._common import collect_text_resource_corpus

    ctx = _OverCapFirstContext("assets/bomb.json", {"assets/ok.json": b'{"status":"ready"}'})
    stats: dict[str, int] = {}
    corpus = collect_text_resource_corpus(
        ctx,  # type: ignore[arg-type]
        "probe",
        ctx.list_files(),
        max_files=10,
        max_bytes=512 * 1024,
        is_text=lambda p: True,
        max_total_bytes=max_total_bytes,
        stats=stats,
    )
    assert [(path, text) for _kind, path, text in corpus] == [("assets/ok.json", '{"status":"ready"}')]
    assert stats == {"oversize_skipped": 1}


@pytest.mark.parametrize("max_bytes", [0, -1])
def test_collect_text_resource_corpus_non_positive_max_bytes_reads_nothing(max_bytes: int) -> None:
    """A38：max_bytes<=0 不抬到硬顶，沿用既有规则整件记 oversize_skipped 且不以正数上限读取。"""
    from fxapk.analyzers._common import collect_text_resource_corpus
    from tests.conftest import FakeContext

    bounded_calls: list[tuple[str, int]] = []

    class _Ctx(FakeContext):
        def read_file_bounded(self, path: str, cap: int):  # type: ignore[no-untyped-def]
            bounded_calls.append((path, cap))
            return self._files[path], None

    ctx = _Ctx(files={"assets/a.json": b'{"k":1}'})
    stats: dict[str, int] = {}
    corpus = collect_text_resource_corpus(
        ctx,  # type: ignore[arg-type]
        "probe",
        ctx.list_files(),
        max_files=10,
        max_bytes=max_bytes,
        is_text=lambda p: True,
        stats=stats,
    )
    assert corpus == []
    assert stats == {"oversize_skipped": 1}
    assert all(cap <= 0 for _path, cap in bounded_calls)

def _budget_prefix_files(b_size: int) -> dict[str, bytes]:
    head, tail = b"MARK-HEAD", b"MARK-TAIL"
    body = bytearray(b"-" * b_size)
    body[: len(head)] = head
    if b_size > 160:
        body[150 : 150 + len(tail)] = tail
    return {"assets/a.txt": b"a" * 500, "assets/b.txt": bytes(body), "assets/c.txt": b"MARK-C"}


def test_collect_text_resource_corpus_prefix_respects_remaining_total_budget() -> None:
    """A38：剩余累计预算不足 max_bytes 时，本成员只解码剩余预算以内的前缀并记 budget_exhausted。"""
    from fxapk.analyzers._common import collect_text_resource_corpus
    from tests.conftest import FakeContext

    read_paths: list[str] = []

    class _RecordingCtx(FakeContext):
        def read_file_bounded(self, path: str, cap: int):  # type: ignore[no-untyped-def]
            read_paths.append(path)
            return self._files[path], None

    for b_size in (2000, 400):
        read_paths.clear()
        ctx = _RecordingCtx(files=_budget_prefix_files(b_size))
        stats: dict[str, int] = {}
        corpus = collect_text_resource_corpus(
            ctx,  # type: ignore[arg-type]
            "probe",
            ctx.list_files(),
            max_files=10,
            max_bytes=512,
            is_text=lambda p: True,
            max_total_bytes=600,
            stats=stats,
        )
        assert [path for _kind, path, _text in corpus] == ["assets/a.txt", "assets/b.txt"]
        b_text = corpus[1][2]
        assert len(b_text) == 100
        assert "MARK-HEAD" in b_text and "MARK-TAIL" not in b_text
        assert stats == {"content_truncated": 1, "budget_exhausted": 1}
        assert "assets/c.txt" not in read_paths

    ctx = FakeContext(files=_budget_prefix_files(2000))
    stats = {}
    corpus = collect_text_resource_corpus(
        ctx,  # type: ignore[arg-type]
        "probe",
        ctx.list_files(),
        max_files=10,
        max_bytes=512,
        is_text=lambda p: True,
        max_total_bytes=64 * 1024 * 1024,
        stats=stats,
    )
    assert [path for _kind, path, _text in corpus] == ["assets/a.txt", "assets/b.txt", "assets/c.txt"]
    assert len(corpus[1][2]) == 512 and "MARK-TAIL" in corpus[1][2]
    assert stats == {"content_truncated": 1}


def test_so_window_stream_counts_bytes_read_before_a_mid_stream_failure(tmp_path) -> None:
    """A38：三窗流式读取在首窗之后、中窗之前的丢弃阶段解压报错（压缩数据 40% 处起 70 KiB 被清零）时，已读穿的字节仍计入 consumed。"""
    import random
    import struct
    import zipfile

    from fxapk.analyzers import _common

    entry = "lib/arm64-v8a/libbroken.so"
    apk = tmp_path / "broken.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(entry, random.Random(0).randbytes(1024 * 1024))
    with zipfile.ZipFile(apk) as zf:
        info = zf.getinfo(entry)
    blob = bytearray(apk.read_bytes())
    name_len, extra_len = struct.unpack_from("<HH", blob, info.header_offset + 26)
    data_start = info.header_offset + 30 + name_len + extra_len
    corrupt_start = data_start + info.compress_size * 40 // 100
    corrupt_len = 70 * 1024
    assert corrupt_start + corrupt_len <= data_start + info.compress_size
    blob[corrupt_start : corrupt_start + corrupt_len] = bytes(corrupt_len)
    apk.write_bytes(bytes(blob))

    sample, gap, consumed = _common._read_so_windows_bounded(
        str(apk),
        entry,
        4096,
        max_lib_bytes=8 * 1024 * 1024,
        remaining_budget=8 * 1024 * 1024,
    )
    assert (sample, gap) == (None, "fallback")
    assert consumed >= 256 * 1024
