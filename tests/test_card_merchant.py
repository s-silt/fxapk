"""card_merchant 分析器测试：从 dex 字符串 / 文本资源识别卡商 / 料商关键词 → CARD_MERCHANT 线索。

零真机、零联网：用轻量 stub ctx 喂 dex 字符串 / 文本资源。本类信号 FP 高、无直接调证
对象，故**默认一律 MEDIUM·待核（advice=待核）**，绝不自动「建议调证」；命中多个高区分
关键词时 notes 标「重点」但仍待核。letters 据 where_to_request 占位文案跳过（预期）。
"""

from __future__ import annotations

import pytest

from fxapk.analyzers.card_merchant import CardMerchantAnalyzer
from fxapk.core import infra
from fxapk.core.models import Confidence, LeadCategory
from fxapk.report.letters import build_letters


class _Ctx:
    """最小 AnalysisContext 替身：仅实现 card_merchant 用到的三个接口。"""

    def __init__(
        self,
        dex: list[str] | None = None,
        files: list[str] | None = None,
        contents: dict[str, bytes] | None = None,
    ) -> None:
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
    return CardMerchantAnalyzer().analyze(ctx).leads


def test_single_keyword_is_review() -> None:
    # 命中单个高区分关键词 → 一条线索，MEDIUM·待核，绝不自动建议调证。
    leads = _leads(_Ctx(dex=["欢迎光临本站，专业卡商一手货源"]))
    assert len(leads) == 1
    lead = leads[0]
    assert lead.category is LeadCategory.CARD_MERCHANT
    assert lead.confidence is Confidence.MEDIUM
    assert lead.advice == infra.ADVICE_REVIEW
    assert "卡商" in lead.value


def test_multi_keyword_marks_focus_still_review() -> None:
    # 命中多个不同高区分关键词 → notes 标「重点」，但仍 MEDIUM·待核（不升 advice）。
    leads = _leads(
        _Ctx(dex=["银行卡料 四件套 身份证料 全套供应"])
    )
    assert len(leads) == 1
    lead = leads[0]
    assert lead.confidence is Confidence.MEDIUM
    assert lead.advice == infra.ADVICE_REVIEW
    assert "重点" in lead.notes


def test_short_generic_word_no_lead() -> None:
    # 单字泛词（"料""卡"）不应误报：规则不收，正文里出现也不产线索。
    leads = _leads(_Ctx(dex=["原料充足，库存有卡", "饮料 资料 材料"]))
    assert leads == []


def test_weak_word_alone_no_lead() -> None:
    # 弱区分词"跑分"单独出现（安兔兔跑分）→ 不产线索、不计 title。
    leads = _leads(_Ctx(dex=["安兔兔手机跑分排行"]))
    assert leads == []


def test_weak_word_with_card_merchant_word_is_review() -> None:
    # "跑分" + 另一卡商高区分词共现 → 出"待核·重点"线索（仍 MEDIUM·待核）。
    leads = _leads(_Ctx(dex=["卡商接单跑分代收付"]))
    assert len(leads) == 1
    lead = leads[0]
    assert lead.category is LeadCategory.CARD_MERCHANT
    assert lead.confidence is Confidence.MEDIUM
    assert lead.advice == infra.ADVICE_REVIEW
    assert "重点" in lead.notes
    assert "跑分" in lead.value
    assert "卡商" in lead.value


def test_boundary_word_in_english_string_no_lead() -> None:
    # "收U"嵌在英文长串里（callbackUrl 之类）→ 词边界不成立且无高区分词共现 → 不产线索。
    leads = _leads(_Ctx(dex=["var callback收Url = getReceiveUrl();"]))
    assert leads == []


def test_boundary_word_with_word_boundary_is_review() -> None:
    # "收U"在中文语境（前后非 ASCII 字母数字）→ 词边界成立 → 单独出现即可产待核线索。
    leads = _leads(_Ctx(dex=["长期收U，秒结"]))
    assert len(leads) == 1
    assert leads[0].advice == infra.ADVICE_REVIEW
    assert leads[0].confidence is Confidence.MEDIUM


def test_whitelist_far_context_does_not_swallow_real_hit() -> None:
    # 长文本里别处出现白名单"银行卡管理"，不应吞掉远处的"卡商一手"真命中。
    text = "银行卡管理" + ("帮助说明文档内容" * 60) + "卡商一手货源"
    leads = _leads(_Ctx(dex=[text]))
    assert len(leads) == 1
    assert "卡商" in leads[0].value


def test_whitelist_context_excluded() -> None:
    # 正规票据 / 卡包功能描述行命中白名单 → 跳过该命中（不产线索）。
    leads = _leads(_Ctx(dex=["承兑汇票贴现业务办理指南"]))
    assert leads == []


def test_known_infra_host_excluded() -> None:
    # 含已知正规基础设施 host 的 URL 行 → 视为正规语境，跳过该命中。
    leads = _leads(
        _Ctx(dex=["https://docs.aliyun.com/卡商 接入文档示例"])
    )
    assert leads == []


def test_no_keyword_no_lead() -> None:
    leads = _leads(_Ctx(dex=["https://evilbackend.example.com/home/index", "正常文案"]))
    assert leads == []


def test_dedup_single_lead_across_sources() -> None:
    # 同一关键词在 dex 与资源多处命中 → 仅一条线索（整样本级去重）。
    ctx = _Ctx(
        dex=["卡商一手", "卡商批发"],
        files=["assets/www/app.js"],
        contents={"assets/www/app.js": "卡商联系方式".encode("utf-8")},
    )
    leads = _leads(ctx)
    assert len(leads) == 1
    assert leads[0].value == "卡商"


def test_resource_scan_detects_keyword() -> None:
    ctx = _Ctx(
        files=["assets/www/app-service.js", "res/raw/foo.png"],
        contents={
            "assets/www/app-service.js": "var t='专业料商 银行卡料 全套';".encode("utf-8"),
            "res/raw/foo.png": b"\x89PNG not-text",
        },
    )
    leads = _leads(ctx)
    assert len(leads) == 1
    assert leads[0].source_refs[0].source == "resource"
    assert "app-service.js" in leads[0].source_refs[0].location


def test_not_letter_ready_skipped_by_letters() -> None:
    # 本类无直接调证对象 → where_to_request 为占位文案，letters 据此跳过（预期）。
    leads = _leads(_Ctx(dex=["卡商料商一手货源"]))
    lead = leads[0]
    assert "无直接调证对象" in (lead.where_to_request or "")
    report = {
        "leads": [
            {
                "category": lead.category.value,
                "value": lead.value,
                "where_to_request": lead.where_to_request,
                "evidence_to_obtain": lead.evidence_to_obtain,
                "advice": lead.advice,
                "subject": lead.subject,
            }
        ]
    }
    drafts = build_letters(report)
    assert drafts == []  # 待核 + 无受文机关 → 不套打


# ---------------------------------------------------------------------------
# 资源面覆盖缺口（路线 B 样板）：count=0 必须能区分「确实没有」与「没扫全」
# ---------------------------------------------------------------------------


def _meta(ctx: _Ctx) -> dict:
    return CardMerchantAnalyzer().analyze(ctx).meta


def test_oversize_resource_skip_writes_coverage() -> None:
    """★超大资源被整个跳过时，报告里必须留下痕迹。

    此前这里是裸 `continue`、连日志都没有：H5 bundle 常有 2–10MB，卡商文案恰最可能落在里面，
    而读报告的人只会看到 card_merchant_count=0，与「样本确实没有」完全同形。

    突变：把 `oversize += 1` 删掉 → 键缺失 → 本测试红。
    """
    big = b"x" * (4_000_001)          # 超 _MAX_RESOURCE_BYTES
    ctx = _Ctx(files=["assets/big.json", "assets/hit.json"],
               contents={"assets/big.json": big,
                         "assets/hit.json": "专业卡商一手货源".encode()})
    meta = _meta(ctx)
    assert meta.get("card_merchant_oversize_skipped") == 1, "超大资源被跳过却没留痕迹"
    # 缺口与命中互不影响：没被跳过的那份照常扫出线索。
    assert meta.get("card_merchant_count", 0) >= 1


def test_read_failure_is_counted_not_swallowed() -> None:
    """读取失败要计数——读不到 ≠ 里面没有。突变：删 `read_failed += 1` → 红。"""

    class _BoomCtx(_Ctx):
        def read_file(self, path: str):
            raise OSError("合成读失败")

    meta = _meta(_BoomCtx(files=["assets/a.json"]))
    assert meta.get("card_merchant_read_failed") == 1


def test_clean_scan_writes_no_coverage_keys() -> None:
    """★缺失=无事件：一切正常时不得写零值，否则消费方会把「没发生」渲染成缺口警告。"""
    meta = _meta(_Ctx(files=["assets/ok.json"], contents={"assets/ok.json": b"nothing here"}))
    for suffix in ("list_failed", "read_failed", "oversize_skipped", "budget_exhausted"):
        assert f"card_merchant_{suffix}" not in meta


def test_distant_known_infra_url_in_h5_bundle_does_not_suppress_real_hit() -> None:
    """大 H5 bundle 头部含已知公共基础设施 URL 时，不得短路屏蔽远处（>1000 字符）真实关键词命中。"""
    infra_host = ".".join(("res", "wx", "qq", "com"))
    bundle = (
        f'var sdkUrl = "https://{infra_host}/open/js/jweixin-1.6.0.js";\n'
        + ("/* normal bundle padding */\n" * 50)
        + 'var notice = "长期合作专业卡商一手货源";\n'
    )
    leads = _leads(
        _Ctx(
            files=["assets/www/app.js"],
            contents={"assets/www/app.js": bundle.encode("utf-8")},
        )
    )
    assert len(leads) == 1
    assert "卡商" in leads[0].value
    assert "卡商" in leads[0].source_refs[0].snippet


def test_nearby_known_infra_url_still_suppresses_while_later_hit_survives() -> None:
    """近邻窗口内已知基础设施 URL 仍抑制该处命中，但同文件远处另一处命中仍可被检出。"""
    docs_host = ".".join(("docs", "aliyun", "com"))
    bundle = (
        f'var doc = "https://{docs_host}/guide 卡商示例";\n'
        + ("/* bundle body */\n" * 40)
        + 'var ad = "专业卡商批发渠道";\n'
    )
    leads = _leads(
        _Ctx(
            files=["assets/www/bundle.js"],
            contents={"assets/www/bundle.js": bundle.encode("utf-8")},
        )
    )
    assert len(leads) == 1
    assert "卡商" in leads[0].value
    assert docs_host not in leads[0].source_refs[0].snippet


def test_long_known_infra_url_overlapping_window_still_suppresses_hit() -> None:
    """超长（>600 字符）已知基础设施 URL 尾部与近邻窗口重叠时，须回溯至完整 URL 令牌并抑制该处命中。"""
    docs_host = ".".join(("docs", "aliyun", "com"))
    long_url = f"https://{docs_host}/" + ("segment/" * 80) + "guide"
    assert len(long_url) > 600
    assert _leads(_Ctx(dex=[f"{long_url} 卡商接入示例"])) == []
    # 超过窗口距离的另一处仍正常检出
    bundle = f"{long_url} 卡商接入示例" + ("/* pad */\n" * 60) + "专业卡商一手货源"
    leads = _leads(_Ctx(files=["assets/www/long.js"], contents={"assets/www/long.js": bundle.encode("utf-8")}))
    assert len(leads) == 1
    assert "卡商" in leads[0].value


@pytest.mark.wallclock
def test_long_alnum_blob_with_url_scans_in_linear_time() -> None:
    """长连续字母数字块与 URL 共现时，单趟无正则 URL 区间预计算保持线性耗时（<1s）。"""
    import time

    blob = "https://a.example.test " + ("a" * 200_000) + " 专业卡商一手货源"
    t0 = time.perf_counter()
    leads = _leads(_Ctx(dex=[blob]))
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.0, f"expected linear scan <1s, took {elapsed:.3f}s"
    assert len(leads) == 1
    assert "卡商" in leads[0].value
