"""Multi-platform loader dispatch.

Android samples go straight to the existing ``apk._load_apk_inprocess`` path unchanged.
iOS / Windows kinds resolve a backend lazily (``fxapk.core.ios_loader`` /
``fxapk.core.windows_loader``); while a backend is absent the load fails closed with
``SampleBackendUnavailableError`` (an ``ApkParseError``) instead of handing a PE or IPA to
the Android parser.
"""

from __future__ import annotations

import hashlib
import importlib
import logging
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Final, Iterable, cast

from fxapk.core.apk import ApkParseError
from fxapk.core.models import AnalysisConfig
from fxapk.core.sample_intake import (
    ANDROID_KINDS,
    IOS_KINDS,
    WINDOWS_KINDS,
    detect_sample_kind,
    is_android_kind,
    platform_for_kind,
)

if TYPE_CHECKING:
    from fxapk.core.snapshot import SnapshotContext

logger = logging.getLogger(__name__)

LoaderFn = Callable[[Path, AnalysisConfig, str], "SnapshotContext"]

KNOWN_SAMPLE_KINDS: Final = ANDROID_KINDS | IOS_KINDS | WINDOWS_KINDS

#: platform -> (module, attribute) of the backend entry point; resolved lazily.
_PLATFORM_LOADER_TARGETS: dict[str, tuple[str, str]] = {
    "ios": ("fxapk.core.ios_loader", "load_ios_sample"),
    "windows": ("fxapk.core.windows_loader", "load_windows_sample"),
}

#: In-process test-only per-kind overrides (populate via ``monkeypatch.setitem``). There is
#: deliberately no public registration API: production dispatch must never be redirected.
_TEST_LOADERS: dict[str, LoaderFn] = {}

_DIR_BUNDLE_HEADER = b"fxapk-dir-bundle-v1\n"


class SampleBackendUnavailableError(ApkParseError):
    """The sample kind was recognised but its parsing backend is not enabled."""

    def __init__(
        self,
        sample_kind: str,
        *args: object,
        parser_receipt: dict[str, Any] | None = None,
    ) -> None:
        if sample_kind not in KNOWN_SAMPLE_KINDS:
            raise ValueError(f"unknown_sample_kind:{sample_kind}")
        super().__init__(str(args[0]) if args else "", parser_receipt=parser_receipt)
        self.sample_kind: str = sample_kind


def has_test_loader_overrides() -> bool:
    """True when a test has injected a loader override into this process."""
    return bool(_TEST_LOADERS)


def _unavailable(kind: str) -> SampleBackendUnavailableError:
    return SampleBackendUnavailableError(kind, f"当前版本尚未启用 {kind} 解析后端。")


def get_platform_loader(kind: str) -> LoaderFn:
    """Resolve the backend for a non-Android ``kind``; ``ApkParseError`` when unavailable."""
    override = _TEST_LOADERS.get(kind)
    if override is not None:
        return override
    target = _PLATFORM_LOADER_TARGETS.get(platform_for_kind(kind))
    if target is None:
        raise _unavailable(kind)
    module_name, attr = target
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        missing = exc.name if isinstance(exc, ModuleNotFoundError) else None
        logger.debug(
            "Loader backend %s import failed (%s, missing=%s)",
            module_name, type(exc).__name__, missing,
        )
        if missing == module_name:
            raise _unavailable(kind) from exc
        raise ApkParseError(f"{kind} 解析后端依赖加载失败（{type(exc).__name__}）。") from exc
    loader = getattr(module, attr, None)
    if not callable(loader):
        logger.debug("Loader backend %s lacks callable %s", module_name, attr)
        raise _unavailable(kind)
    return cast(LoaderFn, loader)


def _ensure_declared_sizes(ctx: Any) -> None:
    declared = getattr(ctx, "declared_sizes", None)
    if not isinstance(declared, dict):
        cached = ctx.__dict__.get("_declared_sizes") if hasattr(ctx, "__dict__") else None
        declared = dict(cached) if isinstance(cached, dict) else {}
        setattr(ctx, "declared_sizes", declared)
    setattr(ctx, "_declared_sizes", dict(declared))


def load_sample_inprocess(
    path: str,
    config: AnalysisConfig,
    *,
    extra_dex: list[str] | None = None,
    jadx_cache_root: str | None = None,
    jadx_baseline_index: str | None = None,
) -> Any:
    """Detect the sample kind and dispatch to the matching in-process loader."""
    from fxapk.core.apk import _load_apk_inprocess

    try:
        kind = detect_sample_kind(Path(path))
    except (OSError, ValueError) as exc:
        logger.debug("Sample intake rejected %s (%s)", path, exc)
        raise ApkParseError(f"样本无法识别或被拒绝：{path}（{exc}）") from exc
    if is_android_kind(kind):
        return _load_apk_inprocess(
            path, config, extra_dex, jadx_cache_root=jadx_cache_root,
            jadx_baseline_index=jadx_baseline_index,
        )
    if extra_dex or jadx_cache_root or jadx_baseline_index:
        raise ApkParseError("非 Android 样本不支持 --extra-dex 或 JADX 选项。")
    loader = get_platform_loader(kind)
    try:
        ctx = loader(Path(path), config, kind)
    except ApkParseError:
        raise
    except Exception as exc:  # noqa: BLE001 - normalize untrusted-input backend failures
        logger.debug("%s backend failed (%s)", kind, type(exc).__name__, exc_info=True)
        raise ApkParseError(f"{kind} 样本解析失败（{type(exc).__name__}）。") from exc
    if ctx is None:
        raise ApkParseError(f"{kind} 解析后端未返回分析上下文。")
    _ensure_declared_sizes(ctx)
    return ctx


def compute_directory_bundle_digest(entries: Iterable[tuple[str, bytes]]) -> str:
    """Deterministic, order-independent SHA-256 over a closed directory snapshot.

    Names are NFC-normalised so the same bundle hashes identically on NFD filesystems.
    """
    framed: dict[bytes, bytes] = {}
    for raw_name, data in entries:
        if not raw_name or "\x00" in raw_name:
            raise ValueError("invalid_bundle_entry_name")
        name = unicodedata.normalize("NFC", raw_name)
        encoded = name.encode("utf-8")
        if encoded in framed:
            raise ValueError(f"duplicate_bundle_entry:{name}")
        framed[encoded] = (
            f"{len(encoded)}:".encode("ascii") + encoded
            + f":{len(data)}:{hashlib.sha256(data).hexdigest()}\n".encode("ascii")
        )
    if not framed:
        raise ValueError("empty_directory_bundle")
    digest = hashlib.sha256(_DIR_BUNDLE_HEADER)
    for key in sorted(framed):
        digest.update(framed[key])
    return digest.hexdigest()
