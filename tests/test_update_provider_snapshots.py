"""Offline tests for tools/update_provider_snapshots.py (synthetic repo, fake git, no network)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from tools import update_provider_snapshots as snap

PSL_COMMIT = "1" * 40
CDN_COMMIT = "2" * 40
PSL_BYTES = (
    b"// synthetic PSL\r\n"
    b"example\r\n"
    b"// ===BEGIN PRIVATE DOMAINS===\r\n"
    b"tenant.example.com\r\n"
    b"// ===END PRIVATE DOMAINS===\r\n"
)
MPL_BYTES = b"Synthetic MPL text\r\nno trailing newline"
CDN_YAML = b"common:\n  fqdn:\n    synthetic:\n      - edge.example.net\n      - '*.cdn.example.org'\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeGit:
    def __init__(self, index: dict[str, bytes], attrs: dict[tuple[str, bool], str]) -> None:
        self.index = index
        self.attrs = attrs
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, args: Sequence[str], repo_root: Path) -> bytes:
        self.calls.append(tuple(args))
        if args[0] == "check-attr":
            rel = args[-1]
            value = self.attrs[(rel, "--cached" in args)]
            return f"{rel}\0text\0{value}\0".encode()
        if args[:2] == ["cat-file", "blob"]:
            rel = args[2].removeprefix(":")
            if rel not in self.index:
                raise snap.SnapshotConfigError(f"git cat-file failed: {rel} not in index")
            return self.index[rel]
        raise AssertionError(f"unexpected git call {args}")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    rules = tmp_path / "fxapk" / "rules"
    rules.mkdir(parents=True)
    (rules / "public_suffix_list.dat").write_bytes(PSL_BYTES)
    (rules / "MPL-2.0.txt").write_bytes(MPL_BYTES)
    (rules / "cdncheck-MIT.txt").write_bytes(b"Synthetic MIT\n")
    (rules / "THIRD_PARTY_NOTICES.md").write_text(
        f"https://github.com/publicsuffix/list/blob/{PSL_COMMIT}/public_suffix_list.dat\n"
        f"- SHA-256: `{_sha(PSL_BYTES)}`\n"
        f"https://github.com/projectdiscovery/cdncheck/blob/{CDN_COMMIT}"
        "/cmd/generate-index/provider.yaml\n",
        encoding="utf-8",
    )
    (rules / "cdn_provider_snapshot.yaml").write_text(
        "upstream_sources:\n"
        "  - repo: projectdiscovery/cdncheck\n"
        "    version: v0.0.0\n"
        f'    commit: "{CDN_COMMIT}"\n'
        "    path: cmd/generate-index/provider.yaml\n"
        "    section: common.fqdn\n"
        '    corroborates: ["providers.yaml#cdn.synthetic"]\n'
        "    entries_copied: false\n"
        "    generated_ip_feeds_included: false\n",
        encoding="utf-8",
    )
    (rules / "providers.yaml").write_text(
        "edge_providers:\n"
        "  - id: cdn.synthetic\n"
        "    signals:\n"
        "      dns:\n"
        "        cname_suffix:\n"
        "          - {value: edge.example.net}\n"
        "          - {value: local-only.example.com}\n",
        encoding="utf-8",
    )
    return tmp_path


PINS = {snap.PSL_LOCAL_REL: _sha(PSL_BYTES), snap.MPL_LOCAL_REL: _sha(MPL_BYTES)}


def _git(**overrides: str) -> FakeGit:
    attrs = {(rel, cached): "unset" for rel in snap.PINNED_RAW_FILES for cached in (False, True)}
    for key, value in overrides.items():
        rel = snap.PSL_LOCAL_REL if key.startswith("psl") else snap.MPL_LOCAL_REL
        attrs[(rel, key.endswith("cached"))] = value
    return FakeGit({snap.PSL_LOCAL_REL: PSL_BYTES, snap.MPL_LOCAL_REL: MPL_BYTES}, attrs)


def _no_network(url: str, limit: int, timeout: float) -> bytes:
    raise AssertionError("network must not be used")


def test_offline_default_passes_without_network(repo: Path) -> None:
    summary = snap.run_check(repo_root=repo, leakscan_pins=PINS, git=_git(), fetcher=_no_network)
    assert summary.ok, summary.local.issues
    assert summary.local.index_digests == PINS
    assert summary.local.checkout_digests == PINS


@pytest.mark.parametrize(
    ("override", "value"),
    [("psl_worktree", "set"), ("mpl_cached", "unspecified"), ("psl_cached", "auto")],
)
def test_effective_text_attribute_must_be_unset(repo: Path, override: str, value: str) -> None:
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=_git(**{override: value}))
    assert not report.ok
    assert any("expected unset (-text)" in issue for issue in report.issues)


def test_index_bytes_mismatch_blocks_even_when_checkout_matches(repo: Path) -> None:
    git = _git()
    git.index[snap.MPL_LOCAL_REL] = MPL_BYTES.replace(b"\r\n", b"\n")
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=git)
    assert any(i.startswith("index raw-byte SHA-256 mismatch") for i in report.issues)
    assert report.sync_blocking_issues


def test_checkout_crlf_normalization_is_detected(repo: Path) -> None:
    psl = repo / snap.PSL_LOCAL_REL
    psl.write_bytes(PSL_BYTES.replace(b"\r\n", b"\n"))
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=_git())
    assert any(i.startswith("checkout raw-byte SHA-256 mismatch") for i in report.issues)
    assert not report.sync_blocking_issues


def test_fetch_drift_is_surfaced_and_never_written(repo: Path) -> None:
    drifted = PSL_BYTES.replace(b"tenant.example.com", b"other.example.org")

    def fetch(url: str, limit: int, timeout: float) -> bytes:
        return drifted if "publicsuffix" in url else CDN_YAML

    summary = snap.run_check(
        repo_root=repo, fetch=True, sync=True, leakscan_pins=PINS, git=_git(), fetcher=fetch
    )
    assert not summary.ok and summary.drift_detected
    assert summary.psl is not None
    assert summary.psl.action == "drift_review_required"
    assert summary.psl.private_rules_added == ("other.example.org",)
    assert summary.psl.private_rules_removed == ("tenant.example.com",)
    assert (repo / snap.PSL_LOCAL_REL).read_bytes() == PSL_BYTES
    assert "[manual_review_required]" in snap.format_summary_text(summary)


def test_sync_restores_exact_pinned_bytes(repo: Path) -> None:
    psl = repo / snap.PSL_LOCAL_REL
    psl.write_bytes(PSL_BYTES.replace(b"\r\n", b"\n"))

    def fetch(url: str, limit: int, timeout: float) -> bytes:
        return PSL_BYTES

    summary = snap.run_check(
        repo_root=repo,
        source="psl",
        fetch=True,
        sync=True,
        leakscan_pins=PINS,
        git=_git(),
        fetcher=fetch,
    )
    assert summary.psl is not None and summary.psl.action == "synced"
    assert summary.ok
    assert psl.read_bytes() == PSL_BYTES


def test_sync_blocked_when_attribute_wrong(repo: Path) -> None:
    psl = repo / snap.PSL_LOCAL_REL
    psl.write_bytes(b"corrupt")

    summary = snap.run_check(
        repo_root=repo,
        source="psl",
        fetch=True,
        sync=True,
        leakscan_pins=PINS,
        git=_git(psl_worktree="set"),
        fetcher=lambda url, limit, timeout: PSL_BYTES,
    )
    assert summary.psl is not None and summary.psl.action == "blocked_invariant_failure"
    assert psl.read_bytes() == b"corrupt"


def test_cdncheck_corroboration_is_readonly_and_deterministic(repo: Path) -> None:
    summary = snap.run_check(
        repo_root=repo,
        source="cdncheck",
        fetch=True,
        leakscan_pins=PINS,
        git=_git(),
        fetcher=lambda url, limit, timeout: CDN_YAML,
    )
    assert summary.ok
    assert summary.cdncheck is not None
    (item,) = summary.cdncheck.corroborations
    assert item.corroborated == ("edge.example.net",)
    assert item.local_only == ("local-only.example.com",)
    first = json.dumps(snap.summary_to_dict(summary), sort_keys=True)
    assert first == json.dumps(snap.summary_to_dict(summary), sort_keys=True)


def test_cdncheck_commit_override_is_drift(repo: Path) -> None:
    summary = snap.run_check(
        repo_root=repo,
        source="cdncheck",
        fetch=True,
        cdncheck_ref="3" * 40,
        leakscan_pins=PINS,
        git=_git(),
        fetcher=lambda url, limit, timeout: CDN_YAML,
    )
    assert summary.drift_detected and not summary.ok


@pytest.mark.parametrize(
    "url",
    [
        f"http://raw.githubusercontent.com/publicsuffix/list/{PSL_COMMIT}/public_suffix_list.dat",
        f"https://example.com/publicsuffix/list/{PSL_COMMIT}/public_suffix_list.dat",
        "https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat",
        f"https://raw.githubusercontent.com/publicsuffix/list/{PSL_COMMIT}/public_suffix_list.dat?x=1",
    ],
)
def test_unofficial_urls_rejected(url: str) -> None:
    with pytest.raises(ValueError):
        snap.validate_official_url(url)


class _FakeResponse:
    status = 200

    def __init__(self, body: bytes) -> None:
        self.headers: dict[str, str] = {}
        self._body = body

    def read(self, n: int) -> bytes:
        chunk, self._body = self._body[:n], self._body[n:]
        return chunk

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def open(self, request: object, timeout: float) -> _FakeResponse:
        return _FakeResponse(self.body)


def test_fetch_bounded_bytes_enforces_limit() -> None:
    url = snap.build_official_url("psl", PSL_COMMIT)
    opener = _FakeOpener(b"x" * 11)
    with pytest.raises(snap.BoundedDownloadError):
        snap.fetch_bounded_bytes(url, max_bytes=10, opener=opener)  # pyright: ignore[reportArgumentType]
    opener.body = b"x" * 10
    assert snap.fetch_bounded_bytes(url, max_bytes=10, opener=opener) == b"x" * 10  # pyright: ignore[reportArgumentType]


def test_cli_sync_requires_fetch(repo: Path) -> None:
    assert snap.main(["--repo-root", str(repo), "--sync"], fetcher=_no_network, git=_git()) == 2
