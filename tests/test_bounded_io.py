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
