"""wallet_secret 分析器测试：BIP-39 助记词 / WIF / 上下文门控 EVM 私钥 → WALLET_SECRET 线索。

校验和 / 上下文门控让误报近零：随机 12 词、损坏 WIF、无上下文的 64hex 均不产线索。
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict
from functools import partial
from string import ascii_lowercase
from typing import cast

import pytest

from fxapk.analyzers import wallet_secret
from fxapk.analyzers.wallet_secret import WalletSecretAnalyzer
from fxapk.core import _public_wallet_vectors, registry, walletsecret
from fxapk.core._public_wallet_vectors import PUBLIC_TEST_VECTOR_FINGERPRINTS, is_public_test_vector
from fxapk.core.context import AnalysisContext
from fxapk.core.models import Confidence, LeadCategory

# 标准 BIP-39 测试向量（合法 12 词，9 个互异词 → 过 2/3 互异度护栏）。
# 不用全零熵向量（abandon×11+about，仅 2 互异词）——它会被互异度护栏当 FP 滤掉（真钱包从不用）。
_M12 = "legal winner thank year wave sausage worth useful legal winner thank yellow"
# 校验和不合法的 12 词。
_BAD12 = "zone zoo zero year wrong write world work word wood wolf wish"
# 知名合法 WIF 私钥测试向量。
_WIF = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"


class _Ctx:
    def __init__(self, dex=None, files=None, contents=None) -> None:
        self._dex = dex or []
        self._files = files or []
        self._contents = contents or {}

    def dex_strings(self):
        return list(self._dex)

    def list_files(self):
        return list(self._files)

    def read_file(self, path: str):
        return self._contents.get(path)


def _leads(ctx: _Ctx):
    return WalletSecretAnalyzer().analyze(cast(AnalysisContext, ctx)).leads


def test_public_conformance_vector_does_not_become_case_evidence() -> None:
    assert walletsecret.find_mnemonics(_M12)  # This is a valid, published test vector.
    assert is_public_test_vector("mnemonic", "  " + _M12.upper() + "  ")
    assert not is_public_test_vector("wif", _M12)
    assert sum(map(len, PUBLIC_TEST_VECTOR_FINGERPRINTS.values())) == 41
    assert _leads(_Ctx(dex=[f"backup seed = {_M12} ;"])) == []


def test_valid_mnemonic_with_catalogue_miss_produces_high_lead(monkeypatch: pytest.MonkeyPatch) -> None:
    # Change only the catalogue input to the real lookup; retain the real checksum parser and analyzer.
    fingerprint = hashlib.sha256(_M12.encode('utf-8')).hexdigest()
    known = PUBLIC_TEST_VECTOR_FINGERPRINTS["mnemonic"]
    assert fingerprint in known
    lookup = partial(is_public_test_vector, catalog={**PUBLIC_TEST_VECTOR_FINGERPRINTS, "mnemonic": known - {fingerprint}})
    monkeypatch.setattr(wallet_secret, "is_public_test_vector", lookup)
    leads = _leads(_Ctx(dex=[f"backup seed = {_M12} ;"]))
    assert len(leads) == 1
    lead = leads[0]
    assert lead.category is LeadCategory.WALLET_SECRET
    assert lead.confidence is Confidence.HIGH
    same_observation = lead.value == _M12
    assert same_observation


def test_random_words_no_lead() -> None:
    assert _leads(_Ctx(dex=[f"ui strings: {_BAD12}"])) == []


def test_low_distinctness_css_words_no_lead() -> None:
    # 真样本(示例应用 uni-app)误报根因：CSS/常见英文词(day/color/top/left,皆在 BIP-39 词表)凑出过
    # 校验和的 12 词窗口，但只有 3-4 个互异词 → 互异度护栏滤掉，不产假助记词。
    assert _leads(_Ctx(dex=["day color day color this day color day color this day color"])) == []
    assert _leads(_Ctx(dex=["top left left top top right right top bottom left left bottom"])) == []


def test_wif_detected_and_corrupted_rejected() -> None:
    good = _leads(_Ctx(dex=[f"privkey:{_WIF}"]))
    assert len(good) == 1
    assert good[0].value == _WIF
    # 改最后 3 位 → 校验和失败 → 不产线索。
    assert _leads(_Ctx(dex=[f"privkey:{_WIF[:-3]}AAA"])) == []


def test_evm_privkey_requires_context() -> None:
    pk = "0x" + "a" * 64
    # 有上下文关键词 → 采信。
    with_ctx = _leads(_Ctx(dex=[f"私钥 = {pk}"]))
    assert len(with_ctx) == 1
    assert with_ctx[0].value == pk
    # 无上下文（与哈希同形）→ 不采信。
    assert _leads(_Ctx(dex=[f"sha256 digest {pk} done"])) == []


def test_resource_public_vector_excluded() -> None:
    ctx = _Ctx(
        files=["assets/www/config.js", "res/raw/icon.png"],
        contents={
            "assets/www/config.js": f'var w="{_M12}";'.encode(),
            "res/raw/icon.png": b"\x89PNG binary",
        },
    )
    leads = _leads(ctx)
    assert not leads


def test_embedded_wordlist_asset_no_false_mnemonic() -> None:
    # APK 自带 BIP-39 词表（2048 连续词）→ run 护栏整段跳过，不产误报（亦防性能放大）。
    from fxapk.core.walletsecret import load_wordlist

    index, _wordset = load_wordlist()
    wordlist_text = " ".join(index)  # 2048 个连续 BIP-39 词
    assert _leads(_Ctx(dex=[wordlist_text])) == []


def test_dedup_non_catalogue_observation_across_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    # Use an inert parser result (not a credential); actual checksum parsing has separate tests.
    monkeypatch.setattr(walletsecret, "scan_mnemonics_for_analyzer",
                        lambda text, is_public: ([walletsecret.WalletSecret("mnemonic", "fixture marker")], False))
    ctx = _Ctx(dex=["fixture marker"], files=["assets/x.json"],
               contents={"assets/x.json": b'{"m":"fixture marker"}'})
    leads = _leads(ctx)
    assert len(leads) == 1
    assert leads[0].category is LeadCategory.WALLET_SECRET
    assert leads[0].confidence is Confidence.HIGH
    assert leads[0].advice == "建议调证"
    assert leads[0].evidence_to_obtain



def test_synthetic_field_crossing_window_is_not_a_second_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    # Deliberately not BIP-39 words or credentials. Inject the two accepted shapes
    # without ever asking the real checksum parser to validate a shifted phrase.
    words = tuple("toyfixture" + letter for letter in ascii_lowercase[:24])
    overlap = ("seed", *words[:11])
    interior = words[6:18]
    indices = {word: index for index, word in enumerate(("seed", *words))}
    public = " ".join(words)
    separate = " ".join(overlap)
    monkeypatch.setattr(walletsecret, "load_wordlist", lambda: (indices, frozenset(indices)))
    monkeypatch.setattr(walletsecret, "validate_mnemonic", lambda candidate: tuple(candidate) in {words, overlap, interior})
    monkeypatch.setattr(wallet_secret, "is_public_test_vector", lambda kind, value: kind == "mnemonic" and value == public)
    labelled = f"backup seed = [{public}] ;"
    assert len(walletsecret.find_mnemonics(labelled)) == 3  # Old prefix, interior, and whole-value windows.
    assert not _leads(_Ctx(dex=[labelled]))
    assert not _leads(_Ctx(files=["assets/inert.json"], contents={"assets/inert.json": labelled.encode()}))
    assert [lead.value for lead in _leads(_Ctx(dex=[labelled + " boundary " + separate]))] == [separate]
    # A bare space is not a field separator; leave the old result alone.
    assert {lead.value for lead in _leads(_Ctx(dex=[f"seed {public}"]))} == {separate, " ".join(interior)}
    # A bracketed field without a closing bracket cannot establish full-value containment.
    assert len(_leads(_Ctx(dex=[f"backup seed = [{public} ;"]))) == 2


@pytest.mark.parametrize("previous", [False, True])
def test_public_mnemonic_passphrase_label_is_redacted_review_only(previous: bool) -> None:
    def result(preamble: str):
        key = f'bip39Passphrase = "{preamble}";'
        plain = f'backup seed = "{_M12}";'
        unit = key + " " + plain if previous else plain + " " + key
        return WalletSecretAnalyzer().analyze(cast(AnalysisContext, _Ctx(dex=[unit])))

    for marker in ("inert-review-sentinel", ""):
        report = result(marker)
        finding, = report.findings
        assert finding.id == "wallet_public_vector_passphrase_label_review" and finding.confidence is Confidence.LOW
        assert not report.leads and not finding.evidences and report.meta["wallet_secret_count"] == 0
        assert _M12 not in repr(asdict(report))
        assert "inert-review-sentinel" not in repr(asdict(report))
    assert result("inert-review-sentinel").findings == result("").findings


def test_passphrase_flag_requires_same_unit_and_bounded_nearness() -> None:
    analyzer = WalletSecretAnalyzer()
    marker = 'passphrase = "inert-review-sentinel";'
    for rows in ([_M12, marker], [_M12 + " " * 120 + marker], [marker]):
        assert not analyzer.analyze(cast(AnalysisContext, _Ctx(dex=rows))).findings


def test_public_exclusions_are_rule_digest_input(monkeypatch: pytest.MonkeyPatch) -> None:
    original = registry.ruleset_digest()
    assert len(original) == 16 and original != "unknown"
    reordered = dict(reversed(tuple(PUBLIC_TEST_VECTOR_FINGERPRINTS.items())))
    monkeypatch.setattr(_public_wallet_vectors, "PUBLIC_TEST_VECTOR_FINGERPRINTS", reordered)
    assert registry.ruleset_digest() == original
    reordered["mnemonic"] = frozenset()
    assert registry.ruleset_digest() != original
    assert not is_public_test_vector("mnemonic", _M12)
