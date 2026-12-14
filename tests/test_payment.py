"""PaymentAnalyzer 测试：支付 SDK 指纹 + 资金关键字 → PAYMENT 线索。

用 FakeContext 喂合成数据，配真实 fxapk/rules/payment.yaml 规则验证命中/不命中。
"""

from __future__ import annotations

from fxapk.analyzers.payment import PaymentAnalyzer
from fxapk.core.models import Confidence, LeadCategory

from tests.conftest import FakeContext


def _pay_leads(result):
    return [l for l in result.leads if l.category == LeadCategory.PAYMENT]


def test_alipay_sdk_hit_via_dex_prefix():
    ctx = FakeContext(dex_strings=["com.alipay.sdk.app.PayTask", "随便一条无关字符串"])
    result = PaymentAnalyzer().analyze(ctx)

    leads = _pay_leads(result)
    assert leads, "应识别到支付宝 SDK"
    lead = next(l for l in leads if "支付宝" in l.value or "Alipay" in l.value)
    assert "支付宝" in (lead.subject or "")
    assert lead.evidence_to_obtain  # 有可调取证据
    assert lead.source_refs and lead.source_refs[0].source == "dex"
    assert "支付宝 (Alipay SDK)" in result.meta["payment_sdks"]


def test_sdk_so_hit_is_high_confidence():
    ctx = FakeContext(
        native_libs=["lib/arm64-v8a/libalipayssl.so"],
        files={"lib/arm64-v8a/libalipayssl.so": b"\x7fELF"},
    )
    result = PaymentAnalyzer().analyze(ctx)
    leads = _pay_leads(result)
    assert leads
    # 命中 .so（强特征）→ HIGH
    assert any(l.confidence == Confidence.HIGH for l in leads)


def test_merchant_id_keyword_is_strong_high():
    ctx = FakeContext(dex_strings=['{"mch_id":"1900000109","body":"x"}'])
    result = PaymentAnalyzer().analyze(ctx)
    leads = _pay_leads(result)
    assert leads
    mch = next(l for l in leads if "商户号" in l.value)
    assert mch.confidence == Confidence.HIGH  # strong=true
    assert "商户号 (mch_id / merchant id)" in result.meta["payment_keywords"]


def test_usdt_keyword_hit():
    # 只放强规则 USDT（'充值' 是弱关键词、不产 Lead），避免测试名实不符、命中来源含混。
    ctx = FakeContext(dex_strings=["USDT TRC20 到账"])
    result = PaymentAnalyzer().analyze(ctx)
    leads = _pay_leads(result)
    assert any("USDT" in l.value or "虚拟货币" in l.value for l in leads)


def test_crypto_address_lead_is_per_address_with_chain():
    """归一：wallet_address 命中产「每地址一条」Lead（value=真地址 + 链 + 校验通过），
    不再产泛化的『加密货币钱包地址』规则名 Lead（避免双轨）。"""
    addr = "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE"  # 合法 Base58Check TRON
    ctx = FakeContext(dex_strings=[f"收款地址 {addr}"])
    result = PaymentAnalyzer().analyze(ctx)
    leads = _pay_leads(result)
    lead = next((l for l in leads if l.value == addr), None)
    assert lead is not None, "应产出 value=真地址的线索"
    assert "TRON" in lead.notes
    assert lead.confidence == Confidence.HIGH  # 校验和通过
    assert lead.where_to_request  # 带调证落点
    assert not any(l.value.startswith("加密货币钱包地址") for l in leads), "不应再有泛化规则名 Lead"


def test_crypto_address_random_string_filtered_by_checksum():
    """校验和降噪：T 开头但校验失败的随机串不产线索。"""
    bad = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6X"  # 末位改动 → Base58Check 失败
    ctx = FakeContext(dex_strings=[f"噪声 {bad} 结束"])
    result = PaymentAnalyzer().analyze(ctx)
    leads = _pay_leads(result)
    assert not any(l.value == bad for l in leads)


def test_evm_lowercase_address_marked_low_confidence():
    """EVM 全小写无法 EIP-55 校验 → 仍出线索但标低可信、不给 HIGH。"""
    addr = "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"
    ctx = FakeContext(dex_strings=[f"eth {addr}"])
    result = PaymentAnalyzer().analyze(ctx)
    leads = _pay_leads(result)
    lead = next((l for l in leads if l.value == addr), None)
    assert lead is not None
    assert lead.confidence != Confidence.HIGH
    assert "未" in lead.notes  # 标注未通过大小写校验


def test_keyword_hit_in_text_resource():
    # 用强关键词（商户号）验证资源命中 + 证据来源=resource（弱关键词如 notify_url 不再产 Lead）。
    ctx = FakeContext(
        files={"assets/config.json": b'{"mch_id":"1900000109"}'}
    )
    result = PaymentAnalyzer().analyze(ctx)
    leads = _pay_leads(result)
    assert any("商户号" in l.value or "mch_id" in l.value for l in leads)
    # 证据来源应为 resource
    hit = next(l for l in leads if l.source_refs)
    assert any(ev.source == "resource" for ev in hit.source_refs)


def test_weak_keyword_recorded_in_meta_but_no_lead():
    # 弱关键词（提现/充值/收款码/notify 等 strong=false）：检测仍记入 meta 喂分类，但不产无值 Lead。
    ctx = FakeContext(
        files={"assets/config.json": b'{"notify_url":"https://evil.example/cb"}'}
    )
    result = PaymentAnalyzer().analyze(ctx)
    assert any("notify" in k or "回调" in k for k in result.meta["payment_keywords"])
    assert not any("notify" in l.value or "回调" in l.value for l in _pay_leads(result))


def test_keyword_hit_survives_homoglyph_prefilter():
    """回归：关键字预筛优化必须保行为——同形字变体仍被 re.IGNORECASE 命中。

    payment 给纯 ASCII 字面量 pattern 加了 str.lower() 子串预筛提速；但 re.IGNORECASE
    用 Unicode case-folding，会把 ſ(U+017F 长 s)折叠为 s、ı(U+0131 无点 i)匹配 i 等，
    而 str.lower() 不会——若对含非 ASCII 的语料也套预筛，会把 'caſhier' 这类同形字
    规避变体漏掉（涉诈样本作者的真实手法）。修复后含非 ASCII 文本退回直接跑正则。
    """
    # 'caſhier' = cashier 的长 s 同形字变体；re.IGNORECASE 命中、str.lower() 预筛不命中。
    # cashier 是弱关键词（不再产 Lead），故验证「检测命中」走 meta["payment_keywords"]。
    # 关键：语料里**不放**任何其它 cashier 规则的明文词（收银台/收款码…），否则那些词会
    # 独立把规则名灌进 meta，使断言无论同形字是否命中都通过——回归就守不住了。此处命中
    # 只能来自 'caſhier'→'cashier' 的 Unicode case-fold 匹配；若预筛漏掉非 ASCII 语料，meta 为空、断言失败。
    ctx = FakeContext(dex_strings=["caſhier amount=100"])
    result = PaymentAnalyzer().analyze(ctx)
    assert any("cashier" in k for k in result.meta["payment_keywords"]), (
        "同形字 'caſhier' 应仍命中 cashier 规则（预筛不得漏掉非 ASCII 语料）；"
        "语料中已无其它触发词，命中只能来自同形字匹配"
    )


def test_no_payment_signal_yields_no_leads():
    ctx = FakeContext(
        dex_strings=["android.app.Activity", "java.lang.String", "hello world"],
    )
    result = PaymentAnalyzer().analyze(ctx)
    assert _pay_leads(result) == []
    assert result.meta["payment_sdks"] == []
    assert result.meta["payment_keywords"] == []
    assert result.error is None


def test_robust_against_empty_context():
    result = PaymentAnalyzer().analyze(FakeContext())
    assert result.error is None
    assert _pay_leads(result) == []


def test_chinese_literal_matcher_parity_and_lazy_dex_truncation():
    """Chinese literal fast path matches re.IGNORECASE spans bit-for-bit and lazily truncates DEX locations."""
    import re

    from fxapk.analyzers.payment import _SNIPPET_MAX, _compile_matcher, _truncate

    patterns = ["商户号", "收款码", "数字货币钱包", "通道_1", "cashier", r"(?<![A-Za-z0-9_])USDT(?![A-Za-z0-9_])"]
    texts = [
        "前缀 商户号=1900000109 再出现一次 商户号",
        "打开收款码完成支付",
        "数字货币钱包充值通道_1",
        "no match here at all 12345",
        "prefix caſhier suffix",
        "pay with usdt now",
    ]
    for pat in patterns:
        matcher = _compile_matcher(pat)
        rx = re.compile(pat, re.IGNORECASE)
        for text in texts:
            got = matcher(text)
            ref = rx.search(text)
            if ref is None:
                assert got is None, f"pattern={pat!r} text={text!r}"
            else:
                assert got is not None, f"pattern={pat!r} text={text!r}"
                assert (got.start(), got.end()) == (ref.start(), ref.end())

    long_dex = ("x" * (_SNIPPET_MAX + 30)) + " 商户号=SYNTH_MCH_001"
    result = PaymentAnalyzer().analyze(FakeContext(dex_strings=[long_dex]))
    mch = next(l for l in _pay_leads(result) if "商户号" in l.value)
    assert mch.source_refs[0].source == "dex"
    assert mch.source_refs[0].location == _truncate(long_dex)


def test_chainaddr_hotloop_prefilter_parity_and_lazy_crypto_location():
    """find_addresses prefilter matches all 4 chains identically to unfiltered _CANDIDATE_RES."""
    import hashlib

    from fxapk.analyzers.payment import _SNIPPET_MAX, _truncate
    from fxapk.core import chainaddr

    def _synth_b58check(payload: bytes) -> str:
        alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
        raw = payload + chk
        num = int.from_bytes(raw, "big")
        chars: list[str] = []
        while num > 0:
            num, rem = divmod(num, 58)
            chars.append(alphabet[rem])
        for b in raw:
            if b == 0:
                chars.append("1")
            else:
                break
        return "".join(reversed(chars))

    def _synth_bech32_p2wpkh(prog: bytes) -> str:
        acc, bits, data = 0, 0, [0]
        for b in prog:
            acc = (acc << 8) | b
            bits += 8
            while bits >= 5:
                bits -= 5
                data.append((acc >> bits) & 31)
        if bits:
            data.append((acc << (5 - bits)) & 31)
        hrp = "bc"
        expand = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
        pm = chainaddr._bech32_polymod(expand + data + [0] * 6) ^ 1
        chk = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
        return hrp + "1" + "".join(chainaddr._BECH32_CHARSET[v] for v in (data + chk))

    def _synth_eip55(hex_body: str) -> str:
        digest = chainaddr.keccak256(hex_body.lower().encode()).hex()
        return "0x" + "".join(
            ch.upper() if (ch.isalpha() and int(digest[i], 16) >= 8) else ch.lower()
            for i, ch in enumerate(hex_body)
        )

    assert len(chainaddr._CANDIDATE_RES) == 4
    tron = _synth_b58check(b"\x41" + bytes(range(0x10, 0x24)))
    evm = _synth_eip55("1234567890abcdef1234567890abcdef12345678")
    bech32 = _synth_bech32_p2wpkh(bytes(range(0x20, 0x34)))
    btc_legacy = _synth_b58check(b"\x00" + bytes(range(0x30, 0x44)))
    for candidate in (tron, evm, bech32, btc_legacy):
        assert chainaddr.validate_address(candidate) is not None

    def _ref_find(text: str):
        seen: dict[str, chainaddr.ChainAddress] = {}
        for pat in chainaddr._CANDIDATE_RES:
            for m in pat.finditer(text):
                addr = chainaddr.validate_address(m.group(0))
                if addr is not None and addr.value not in seen:
                    seen[addr.value] = addr
        return list(seen.values())

    samples = [
        "",
        "short_string_under_26",
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        f"only tron {tron}",
        f"only evm {evm}",
        f"only bech32 {bech32}",
        f"only legacy {btc_legacy}",
        f"mixed {btc_legacy} | {tron} | {evm} | {bech32} | {tron}",
    ]
    for s in samples:
        assert chainaddr.find_addresses(s) == _ref_find(s)

    long_addr_dex = ("p" * (_SNIPPET_MAX + 25)) + f" {tron}"
    result = PaymentAnalyzer().analyze(FakeContext(dex_strings=[long_addr_dex]))
    lead = next(l for l in _pay_leads(result) if l.value == tron)
    assert lead.source_refs[0].location == _truncate(long_addr_dex)
