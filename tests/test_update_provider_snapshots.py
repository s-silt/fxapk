"""Offline tests for tools/update_provider_snapshots.py (synthetic repo, fake git, no network)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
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
CDN_YAML = (
    "common:\n  fqdn:\n    '阿里云 CDN':\n      - edge.example.net\n      - '*.cdn.example.org'\n"
    "    '腾讯云 CDN':\n      - local-only.example.com\n"
    "    aliyun:\n      - local-only.example.com\n"
).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FakeGit:
    def __init__(self, index: dict[str, bytes], attrs: dict[tuple[str, bool], str]) -> None:
        self.index = index
        self.attrs = attrs
        self.smudge: dict[str, bytes] = {}
        self.filters: dict[tuple[str, bool], str] = {}
        self.config_names: list[str] = []
        self.sizes: dict[str, int] = {}
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, args: Sequence[str], repo_root: Path) -> bytes:
        self.calls.append(tuple(args))
        args = list(args)
        while args[0] in ("-c", "-C") or args[0].startswith(("--work-tree=", "--git-dir=")):
            args = args[2:] if args[0] in ("-c", "-C") else args[1:]
        if args[:2] == ["rev-parse", "--absolute-git-dir"]:
            return f"{repo_root / '.git'}\n".encode()
        if args[0] == "config":
            assert args == ["config", "-z", "--name-only", "--list"]
            return b"".join(name.encode() + b"\0" for name in self.config_names)
        if args[0] == "check-attr":
            rel = args[-1]
            if "filter" in args:
                staged = any(a.startswith("--work-tree=") for a in self.calls[-1])
                return f"{rel}\0filter\0{self.filters.get((rel, staged), 'unspecified')}\0".encode()
            value = self.attrs[(rel, "--cached" in args)]
            return f"{rel}\0text\0{value}\0".encode()
        if args[:4] == ["ls-files", "-s", "-z", "--"]:
            rel = args[4]
            if rel not in self.index:
                return b""
            return f"100644 {snap.git_blob_sha1(self.index[rel])} 0\t{rel}\0".encode()
        if args[:2] in (["cat-file", "-s"], ["cat-file", "blob"]):
            rel = self._rel_for_oid(args[2])
            if args[1] == "-s":
                return f"{self.sizes.get(rel, len(self.index[rel]))}\n".encode()
            return self.index[rel]
        if args[:2] == ["cat-file", "--filters"]:
            rel = args[2].removeprefix(":")
            return self.smudge.get(rel, self.index[rel])
        if args[0] == "hash-object":
            return snap.git_blob_sha1((repo_root / args[-1]).read_bytes()).encode() + b"\n"
        raise AssertionError(f"unexpected git call {args}")

    def _rel_for_oid(self, oid: str) -> str:
        for rel, data in self.index.items():
            if snap.git_blob_sha1(data) == oid:
                return rel
        raise AssertionError(f"unknown oid {oid}")


@pytest.fixture(autouse=True)
def _synthetic_cdncheck_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snap, "CDNCHECK_PINNED_COMMIT", CDN_COMMIT)
    monkeypatch.setattr(snap, "CDNCHECK_PINNED_BLOB", snap.git_blob_sha1(CDN_YAML))
    monkeypatch.setattr(snap, "CDNCHECK_PINNED_SHA256", _sha(CDN_YAML))
    monkeypatch.setattr(snap, "CDNCHECK_PINNED_SIZE", len(CDN_YAML))
    monkeypatch.setattr(snap, "PSL_PINNED_COMMIT", PSL_COMMIT)
    monkeypatch.setattr(snap, "PSL_PINNED_BLOB", snap.git_blob_sha1(PSL_BYTES))
    monkeypatch.setattr(snap, "PSL_PINNED_SHA256", _sha(PSL_BYTES))
    monkeypatch.setattr(snap, "PSL_PINNED_SIZE", len(PSL_BYTES))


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
        '    corroborates: ["providers.yaml#cdn.aliyun", "providers.yaml#cdn.tencent"]\n'
        "    entries_copied: false\n"
        "    generated_ip_feeds_included: false\n"
        "entries:\n"
        "  - {provider_id: cdn.tencent, source_id: 'providers.yaml#cdn.tencent'}\n"
        "  - {provider_id: cdn.aliyun, source_id: 'providers.yaml#cdn.aliyun'}\n"
        "  - {provider_id: cdn.huawei, source_id: 'providers.yaml#cdn.huawei'}\n",
        encoding="utf-8",
    )
    (rules / "providers.yaml").write_text(
        "edge_providers:\n"
        "  - id: cdn.aliyun\n"
        "    signals:\n"
        "      dns:\n"
        "        cname_suffix:\n"
        "          - {value: edge.example.net}\n"
        "          - {value: local-only.example.com}\n"
        "  - id: cdn.tencent\n"
        "    signals:\n"
        "      dns:\n"
        "        cname_suffix:\n"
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


def test_read_regular_bytes_lstat_permission_error_is_local_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "denied.dat"
    target.write_bytes(b"x")

    def deny(self: Path) -> os.stat_result:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "lstat", deny)
    with pytest.raises(snap.LocalIOError, match="Permission denied"):
        snap._read_regular_bytes(target, max_bytes=16)


def test_offline_default_passes_without_network(repo: Path) -> None:
    summary = snap.run_check(repo_root=repo, leakscan_pins=PINS, git=_git(), fetcher=_no_network)
    assert summary.ok, summary.local.issues
    assert summary.local.index_digests == PINS
    assert summary.local.checkout_digests == PINS


def _rewrite(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_offline_rejects_agreed_commit_drift_and_omitted_reference(repo: Path) -> None:
    drifted = "3" * 40
    _rewrite(repo / snap.NOTICES_REL, CDN_COMMIT, drifted)
    _rewrite(repo / snap.CDN_SNAPSHOT_REL, CDN_COMMIT, drifted)
    _rewrite(repo / snap.CDN_SNAPSHOT_REL, ', "providers.yaml#cdn.tencent"', "")
    summary = snap.run_check(repo_root=repo, leakscan_pins=PINS, git=_git(), fetcher=_no_network)
    assert not summary.ok
    issues = summary.local.issues
    for label in (snap.NOTICES_REL, snap.CDN_SNAPSHOT_REL):
        assert any(f"in {label} ({drifted}) differs from tool pin" in i for i in issues)
    assert not any("commit mismatch between" in i for i in issues)
    assert any("providers.yaml#cdn.tencent" in i and "must equal" in i for i in issues)


def test_offline_rejects_empty_corroborates(repo: Path) -> None:
    _rewrite(
        repo / snap.CDN_SNAPSHOT_REL,
        '["providers.yaml#cdn.aliyun", "providers.yaml#cdn.tencent"]',
        "[]",
    )
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=_git())
    assert not report.ok
    assert any("corroborates list is empty" in i for i in report.issues)


def test_run_git_pins_relative_index_file_to_repo_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, str] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        env = kwargs["env"]
        assert isinstance(env, dict)
        seen.update(env)  # pyright: ignore[reportUnknownArgumentType]
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setenv("GIT_INDEX_FILE", "alt.index")
    monkeypatch.setattr(snap.subprocess, "run", fake_run)
    snap.run_git(["-C", str(tmp_path / "elsewhere"), "ls-files"], tmp_path)
    assert seen["GIT_INDEX_FILE"] == os.path.abspath(tmp_path / "alt.index")
    assert os.environ["GIT_INDEX_FILE"] == "alt.index"


@pytest.mark.parametrize(
    ("override", "value"),
    [("psl_worktree", "set"), ("mpl_cached", "unspecified"), ("psl_cached", "auto")],
)
def test_effective_text_attribute_must_be_unset(repo: Path, override: str, value: str) -> None:
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=_git(**{override: value}))
    assert not report.ok
    assert any("expected unset (-text)" in issue for issue in report.issues)


@pytest.mark.parametrize("staged", [False, True])
def test_custom_filter_driver_refused_before_any_conversion(repo: Path, staged: bool) -> None:
    git = _git()
    git.filters[(snap.PSL_LOCAL_REL, staged)] = "lfs"
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=git)
    assert any("filter=lfs" in i and "refused" in i for i in report.issues)
    psl_conversions = [
        c
        for c in git.calls
        if any(a in (f"--path={snap.PSL_LOCAL_REL}", f":{snap.PSL_LOCAL_REL}") for a in c)
        and ("--filters" in c or "hash-object" in c)
        and (any(a.startswith("--work-tree=") for a in c) == staged)
    ]
    assert psl_conversions == []


def test_conversion_commands_neutralize_ambiguous_filter_names(repo: Path) -> None:
    git = _git()
    snap.verify_local_state(repo, leakscan_pins=PINS, git=git)
    conversions = [
        c for c in git.calls if "--filters" in c or any(a.startswith("--path=") for a in c)
    ]
    assert conversions
    for call in conversions:
        for name in ("unspecified", "unset"):
            for key in ("clean", "smudge", "process"):
                assert f"filter.{name}.{key}=" in call
            assert f"filter.{name}.required=false" in call


@pytest.mark.parametrize("name", ["unset", "unspecified"])
def test_configured_ambiguous_filter_driver_fails_verification(repo: Path, name: str) -> None:
    git = _git()
    git.config_names = ["core.autocrlf", f"filter.{name}.smudge", "filter.lfs.clean"]
    for rel in snap.PINNED_RAW_FILES:
        for staged in (False, True):
            git.filters[(rel, staged)] = name
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=git)
    assert not report.ok and report.sync_blocking_issues
    for rel in snap.PINNED_RAW_FILES:
        for view in ("worktree", "staged"):
            assert any(
                i.startswith(rel) and f"with {view} attributes" in i
                and f"filter.{name}.* driver is configured" in i
                for i in report.issues
            )
    assert not [c for c in git.calls if "--filters" in c or "hash-object" in c]


def test_unrelated_or_case_different_filter_config_is_not_ambiguous(repo: Path) -> None:
    git = _git()
    git.config_names = ["filter.lfs.clean", "filter.Unset.smudge"]
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=git)
    assert report.ok, report.issues


def test_offline_rejects_psl_notice_commit_only_drift(repo: Path) -> None:
    _rewrite(repo / snap.NOTICES_REL, f"/blob/{PSL_COMMIT}/", f"/blob/{'4' * 40}/")
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=_git())
    assert not report.ok
    assert any("PSL_PINNED_COMMIT" in i for i in report.issues)


def test_offline_rejects_removed_snapshot_entry_and_ref(repo: Path) -> None:
    snapshot = repo / snap.CDN_SNAPSHOT_REL
    _rewrite(snapshot, ', "providers.yaml#cdn.tencent"', "")
    _rewrite(snapshot, "  - {provider_id: cdn.tencent, source_id: 'providers.yaml#cdn.tencent'}\n", "")
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=_git())
    assert not report.ok
    assert any("entries missing required providers ['cdn.tencent']" in i for i in report.issues)
    assert any("must equal required source refs" in i for i in report.issues)


def test_index_bytes_mismatch_blocks_even_when_checkout_matches(repo: Path) -> None:
    git = _git()
    git.index[snap.MPL_LOCAL_REL] = MPL_BYTES.replace(b"\r\n", b"\n")
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=git)
    assert any(i.startswith("index raw-byte SHA-256 mismatch") for i in report.issues)
    assert report.sync_blocking_issues


def test_oversize_index_blob_rejected_before_content_read(repo: Path) -> None:
    git = _git()
    git.sizes[snap.PSL_LOCAL_REL] = snap.MAX_PSL_BYTES + 1
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=git)
    assert any("exceeds" in i and snap.PSL_LOCAL_REL in i for i in report.issues)
    assert report.sync_blocking_issues
    psl_oid = snap.git_blob_sha1(PSL_BYTES)
    content_calls = [
        c
        for c in git.calls
        if (psl_oid in c and "blob" in c)
        or ("--filters" in c and f":{snap.PSL_LOCAL_REL}" in c)
    ]
    assert content_calls == []


def test_offline_rejects_wrong_provider_source_id(repo: Path) -> None:
    _rewrite(
        repo / snap.CDN_SNAPSHOT_REL,
        "provider_id: cdn.aliyun, source_id: 'providers.yaml#cdn.aliyun'",
        "provider_id: cdn.aliyun, source_id: 'providers.yaml#cdn.tencent'",
    )
    summary = snap.run_check(repo_root=repo, leakscan_pins=PINS, git=_git(), fetcher=_no_network)
    assert not summary.ok
    assert any(
        "entry cdn.aliyun source_id" in i and "providers.yaml#cdn.aliyun" in i
        for i in summary.local.issues
    )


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
    assert summary.psl.local_sha256 == _sha(PSL_BYTES)
    assert summary.psl.local_size == len(PSL_BYTES)
    assert summary.psl.bytes_identical


def test_line_multiset_counts_are_order_insensitive_and_bounded() -> None:
    local = b"a\nb\nb\nc\n"
    fetched = b"c\nb\na\nd\nd\n"
    assert snap._count_line_multiset(local, fetched) == (2, 1)  # pyright: ignore[reportPrivateUsage]
    assert snap._count_line_multiset(None, fetched) == (5, 0)  # pyright: ignore[reportPrivateUsage]
    many = b"x\n" * 100_000
    assert snap._count_line_multiset(many, many + b"x\n") == (1, 0)  # pyright: ignore[reportPrivateUsage]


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
    items = {i.provider_id: i for i in summary.cdncheck.corroborations}
    assert items["cdn.aliyun"].corroborated == ("edge.example.net",)
    assert items["cdn.aliyun"].local_only == ("local-only.example.com",)
    assert items["cdn.tencent"].corroborated == ("local-only.example.com",)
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


def test_cdncheck_same_suffix_under_wrong_provider_is_not_corroborated(repo: Path) -> None:
    summary = snap.run_check(
        repo_root=repo,
        source="cdncheck",
        fetch=True,
        leakscan_pins=PINS,
        git=_git(),
        fetcher=lambda url, limit, timeout: CDN_YAML,
    )
    assert summary.cdncheck is not None
    item = next(i for i in summary.cdncheck.corroborations if i.provider_id == "cdn.aliyun")
    # local-only.example.com exists upstream, but only under the wrong vendor ("腾讯云 CDN")
    # and an ASCII "aliyun" decoy key that is not the official cdncheck key form.
    assert snap.UPSTREAM_PROVIDER_KEYS == {"cdn.aliyun": "阿里云 CDN", "cdn.tencent": "腾讯云 CDN"}
    assert item.upstream_key == "阿里云 CDN"
    assert item.corroborated == ("edge.example.net",)
    assert item.local_only == ("local-only.example.com",)


def test_cdncheck_unmapped_provider_is_uncorroborated(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(snap, "UPSTREAM_PROVIDER_KEYS", {})
    summary = snap.run_check(
        repo_root=repo,
        source="cdncheck",
        fetch=True,
        leakscan_pins=PINS,
        git=_git(),
        fetcher=lambda url, limit, timeout: CDN_YAML,
    )
    assert not summary.ok and summary.cdncheck is not None
    item = next(i for i in summary.cdncheck.corroborations if i.provider_id == "cdn.aliyun")
    assert item.upstream_key is None and item.corroborated == ()


def test_cdncheck_unpinned_bytes_never_succeed(repo: Path) -> None:
    tampered = CDN_YAML + b"# extra\n"
    summary = snap.run_check(
        repo_root=repo,
        source="cdncheck",
        fetch=True,
        cdncheck_sha256=_sha(tampered),
        leakscan_pins=PINS,
        git=_git(),
        fetcher=lambda url, limit, timeout: tampered,
    )
    assert not summary.ok and summary.drift_detected
    assert summary.cdncheck is not None
    assert any("tool pin" in issue for issue in summary.cdncheck.issues)


def test_psl_repair_not_written_when_cdncheck_drifts(repo: Path) -> None:
    psl = repo / snap.PSL_LOCAL_REL
    broken = PSL_BYTES.replace(b"\r\n", b"\n")
    psl.write_bytes(broken)

    def fetch(url: str, limit: int, timeout: float) -> bytes:
        return PSL_BYTES if "publicsuffix" in url else CDN_YAML + b"# drift\n"

    summary = snap.run_check(
        repo_root=repo, fetch=True, sync=True, leakscan_pins=PINS, git=_git(), fetcher=fetch
    )
    assert not summary.ok
    assert summary.psl is not None and summary.psl.action == "blocked_invariant_failure"
    assert psl.read_bytes() == broken


def test_smudge_filter_change_is_detected(repo: Path) -> None:
    git = _git()
    git.smudge[snap.MPL_LOCAL_REL] = MPL_BYTES.replace(b"\n", b"\r\n")
    report = snap.verify_local_state(repo, leakscan_pins=PINS, git=git)
    assert any(i.startswith("checkout filter under core.autocrlf=true") for i in report.issues)
    assert report.sync_blocking_issues


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission semantics")
@pytest.mark.parametrize(("initial", "expected"), [(0o664, 0o664), (None, 0o644)])
def test_sync_preserves_public_psl_mode(repo: Path, initial: int | None, expected: int) -> None:
    psl = repo / snap.PSL_LOCAL_REL
    if initial is None:
        psl.unlink()
    else:
        psl.write_bytes(b"corrupt")
        psl.chmod(initial)
    summary = snap.run_check(
        repo_root=repo,
        source="psl",
        fetch=True,
        sync=True,
        leakscan_pins=PINS,
        git=_git(),
        fetcher=lambda url, limit, timeout: PSL_BYTES,
    )
    assert summary.psl is not None and summary.psl.action == "synced"
    assert stat.S_IMODE(psl.stat().st_mode) == expected


def _real_git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, timeout=30)


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
@pytest.mark.parametrize(("attribute", "ok"), [("-text", True), ("text=unset", False)])
def test_real_git_text_unset_value_is_not_byte_preserving(
    repo: Path, monkeypatch: pytest.MonkeyPatch, attribute: str, ok: bool
) -> None:
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setattr(snap, "PSL_PINNED_SHA256", _sha(PSL_BYTES.replace(b"\r\n", b"\n")))
    lf_psl = PSL_BYTES.replace(b"\r\n", b"\n")
    lf_mpl = MPL_BYTES.replace(b"\r\n", b"\n")
    (repo / snap.PSL_LOCAL_REL).write_bytes(lf_psl)
    (repo / snap.MPL_LOCAL_REL).write_bytes(lf_mpl)
    notices = repo / snap.NOTICES_REL
    notices.write_text(
        notices.read_text(encoding="utf-8").replace(_sha(PSL_BYTES), _sha(lf_psl)),
        encoding="utf-8",
    )
    (repo / ".gitattributes").write_bytes(
        f"fxapk/rules/public_suffix_list.dat {attribute}\n"
        f"fxapk/rules/MPL-2.0.txt {attribute}\n".encode()
    )
    _real_git(repo, "init", "-q")
    _real_git(repo, "-c", "core.autocrlf=false", "add", "--", ".gitattributes", "fxapk/rules")

    pins = {snap.PSL_LOCAL_REL: _sha(lf_psl), snap.MPL_LOCAL_REL: _sha(lf_mpl)}
    report = snap.verify_local_state(repo, leakscan_pins=pins)
    assert all(v == "unset" for attrs in report.text_attributes.values() for v in attrs.values())
    assert report.ok is ok, report.issues
    if not ok:
        assert any(i.startswith("checkout filter under core.autocrlf=true") for i in report.issues)
    assert (repo / snap.PSL_LOCAL_REL).read_bytes() == lf_psl


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
@pytest.mark.parametrize(
    ("staged", "worktree", "bad_view"),
    [("text=unset", "-text", "staged"), ("-text", "text=unset", "worktree")],
)
def test_real_git_staged_and_worktree_attributes_checked_independently(
    repo: Path, monkeypatch: pytest.MonkeyPatch, staged: str, worktree: str, bad_view: str
) -> None:
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setattr(snap, "PSL_PINNED_SHA256", _sha(PSL_BYTES.replace(b"\r\n", b"\n")))
    lf_psl = PSL_BYTES.replace(b"\r\n", b"\n")
    lf_mpl = MPL_BYTES.replace(b"\r\n", b"\n")
    (repo / snap.PSL_LOCAL_REL).write_bytes(lf_psl)
    (repo / snap.MPL_LOCAL_REL).write_bytes(lf_mpl)
    notices = repo / snap.NOTICES_REL
    notices.write_text(
        notices.read_text(encoding="utf-8").replace(_sha(PSL_BYTES), _sha(lf_psl)),
        encoding="utf-8",
    )
    attributes = repo / ".gitattributes"

    def _attrs(value: str) -> bytes:
        return (
            f"fxapk/rules/public_suffix_list.dat {value}\n"
            f"fxapk/rules/MPL-2.0.txt {value}\n"
        ).encode()

    attributes.write_bytes(_attrs(staged))
    _real_git(repo, "init", "-q")
    _real_git(repo, "-c", "core.autocrlf=false", "add", "--", ".gitattributes", "fxapk/rules")
    attributes.write_bytes(_attrs(worktree))  # unstaged worktree override

    pins = {snap.PSL_LOCAL_REL: _sha(lf_psl), snap.MPL_LOCAL_REL: _sha(lf_mpl)}
    report = snap.verify_local_state(repo, leakscan_pins=pins)
    assert not report.ok
    checkout_issues = [
        i for i in report.issues if i.startswith("checkout filter under core.autocrlf=true")
    ]
    assert checkout_issues and all(f"with {bad_view} attributes" in i for i in checkout_issues)
    assert (repo / snap.PSL_LOCAL_REL).read_bytes() == lf_psl
    assert attributes.read_bytes() == _attrs(worktree)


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

    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.headers: dict[str, str] = dict(headers or {})
        self._body = body

    def read(self, n: int) -> bytes:
        chunk, self._body = self._body[:n], self._body[n:]
        return chunk

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.body = body
        self.headers = headers

    def open(self, request: object, timeout: float) -> _FakeResponse:
        return _FakeResponse(self.body, self.headers)


def test_fetch_bounded_bytes_enforces_limit() -> None:
    url = snap.build_official_url("psl", PSL_COMMIT)
    opener = _FakeOpener(b"x" * 11)
    with pytest.raises(snap.BoundedDownloadError):
        snap.fetch_bounded_bytes(url, max_bytes=10, opener=opener)  # pyright: ignore[reportArgumentType]
    opener.body = b"x" * 10
    assert snap.fetch_bounded_bytes(url, max_bytes=10, opener=opener) == b"x" * 10  # pyright: ignore[reportArgumentType]


def test_fetch_short_body_against_content_length_is_fetch_error(repo: Path) -> None:
    url = snap.build_official_url("cdncheck", CDN_COMMIT)
    opener = _FakeOpener(CDN_YAML[:-5], {"Content-Length": str(len(CDN_YAML))})
    with pytest.raises(snap.BoundedDownloadError, match="incomplete download"):
        snap.fetch_bounded_bytes(url, max_bytes=snap.MAX_CDNCHECK_BYTES, opener=opener)  # pyright: ignore[reportArgumentType]
    opener.body = CDN_YAML
    assert snap.fetch_bounded_bytes(url, max_bytes=snap.MAX_CDNCHECK_BYTES, opener=opener) == CDN_YAML  # pyright: ignore[reportArgumentType]


def test_cli_sync_requires_fetch(repo: Path) -> None:
    assert snap.main(["--repo-root", str(repo), "--sync"], fetcher=_no_network, git=_git()) == 2


def _patch_leakscan_pins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(snap, "_PINNED_DOMAIN_FILES", PINS)


def test_cli_local_read_permission_error_is_structured_failure(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_leakscan_pins(monkeypatch)
    target = repo / snap.PSL_LOCAL_REL
    real_open = Path.open

    def deny(self: Path, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        if self == target:
            raise PermissionError(13, "synthetic denied", str(self))
        return real_open(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", deny)
    code = snap.main(["--repo-root", str(repo), "--json"], fetcher=_no_network, git=_git())
    receipt = json.loads(capsys.readouterr().out)
    assert code == 3
    assert receipt["ok"] is False and receipt["error_kind"] == "local_io_error"
    assert "synthetic denied" in receipt["error"]


def test_cli_atomic_write_permission_error_is_structured_failure(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_leakscan_pins(monkeypatch)
    psl = repo / snap.PSL_LOCAL_REL
    broken = PSL_BYTES.replace(b"\r\n", b"\n")
    psl.write_bytes(broken)

    def deny(path: Path, data: bytes, mode: int) -> None:
        raise PermissionError(13, "synthetic write denied", str(path))

    monkeypatch.setattr(snap, "_atomic_replace_public", deny)
    code = snap.main(
        ["--repo-root", str(repo), "--source", "psl", "--fetch", "--sync", "--json"],
        fetcher=lambda url, limit, timeout: PSL_BYTES,
        git=_git(),
    )
    receipt = json.loads(capsys.readouterr().out)
    assert code == 3
    assert receipt == {
        "ok": False,
        "error_kind": "local_io_error",
        "error": receipt["error"],
    } and "synthetic write denied" in receipt["error"]
    assert psl.read_bytes() == broken
