"""Pure-stdlib int64 fixed-point calibrated classifier for RD6 integration.

Consumes only pre-extracted report signal fields aligned with
``fxapk.analyzers.classify._build_signal_view`` (permissions, SDKs, endpoint
path shapes, corpus text, payment keywords, contact kinds, crypto presence,
candidate/runtime-observed C2 lead presence, repack identity verdict, and
hardening indicator). Never reads APK archives or scans DEX bytecode.

All rule-weight loading verifies exact canonical JSON encoding and SHA-256
integrity via :mod:`fxapk.core.recognition_codec` (fail-closed).
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import importlib.resources
import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, NoReturn, TypeGuard

from fxapk.core.recognition_codec import canonical_json_v1, parse_json_v1
from fxapk.core.recognition_contract import CanonicalCodecError

logger = logging.getLogger(__name__)

SCHEMA_VERSION: str = "1.0"
MODEL_VERSION: str = "rd6_app_classify_v1"
WEIGHT_SCALE: int = 10_000
DEFAULT_WEIGHTS_FILENAME: str = "app_type_calibrated_weights.v1.json"

INT64_MIN: int = -(2**63)
INT64_MAX: int = 2**63 - 1
# Aggregate load-time safety bound: guarantees |dot_product| <= INT64_MAX // 4,
# |score_bp[c]| <= INT64_MAX // 4, and |score_bp[c1] - score_bp[c2]| <= INT64_MAX // 2
# for every x in {0, 1}^D and every summation order.
MAX_SAFE_SCORE_ABS: int = INT64_MAX // 4
MAX_ARTIFACT_BYTES: int = 2 * 1024 * 1024
MAX_JSON_DEPTH: int = 32

# Explicit bounded input envelope for deterministic latency on large reports.
MAX_FINDINGS: int = 128
MAX_LEADS: int = 128
MAX_ENDPOINTS: int = 256
MAX_PERMISSIONS: int = 128
MAX_SDKS: int = 64
MAX_PAYMENT_KEYWORDS: int = 64
MAX_CONTACTS: int = 64
MAX_SOURCE_REFS_PER_LEAD: int = 32
MAX_ITEM_CHARS: int = 512
MAX_ENDPOINT_CHARS: int = 192
MAX_CORPUS_CHARS: int = 16_384
MAX_ENDPOINT_CORPUS_CHARS: int = 1_024
MAX_PATHS_CHARS: int = 8_192
MAX_SDKS_CHARS: int = 4_096
MAX_PAY_KW_CHARS: int = 4_096

UNDETERMINED_CLASS: str = "未定"
BENIGN_CLASS: str = "未定_良性背景"

FRAUD_CLASSES: tuple[str, ...] = (
    "刷单返利",
    "虚假投资/杀猪盘",
    "网络博彩",
    "冒充公检法/客服",
    "裸聊敲诈",
    "窃密/短信木马",
    "跑分/四方代收",
    "远程控制",
    "违规放贷",
)

MODEL_CLASSES: tuple[str, ...] = (BENIGN_CLASS, *FRAUD_CLASSES)

COMMERCIAL_SDK_FEATURES: tuple[str, ...] = (
    "sdk_agora_rtc",
    "sdk_trtc",
    "sdk_zego",
    "sdk_alipay",
    "sdk_wechat",
    "sdk_push_analytics",
    "sdk_cross_platform_ui",
)

BENIGN_HOST_PERM_FEATURES: tuple[str, ...] = (
    "perm_camera",
    "perm_record_audio",
    "perm_read_contacts",
)

# Strictly high-specificity, multi-signal or independently corroborated implant /
# stealer behaviors permitted to unlock ``repack_host_sdk_guard``.
INDEPENDENT_C2_OR_STEALER_FEATURES: tuple[str, ...] = (
    "corroborated_implant_c2",
    "sms_stealer_exfil_combo",
    "rat_stealth_combo",
    "text_sms_trojan_forward",
    "path_rat_remote_control",
    "text_blackmail_extortion",
)

# Regular scored risk signals (NOT in repack-guard unlock list).
CANDIDATE_RISK_FEATURES: tuple[str, ...] = (
    "c2_present",
    "runtime_c2_confirmed",
    "crypto_present",
    "contact_telegram",
    "perm_sms_stealer_combo",
    "perm_sms_read_receive",
    "perm_send_sms_call_log",
    "perm_accessibility_rat",
    "perm_media_projection",
    "text_rat_remote_control",
)

CONTEXT_META_FEATURES: tuple[str, ...] = (
    "repack_suspected",
    "repack_self_built",
    "is_hardened",
)

DOMAIN_PATH_FEATURES: tuple[str, ...] = (
    "path_task_rebate",
    "path_invest_trade",
    "path_gambling_bet",
    "path_impersonation_cs",
    "path_video_rtc",
    "path_runner_fourth_pay",
    "path_loan_credit",
    "path_contacts_upload",
)

DOMAIN_CORPUS_FEATURES: tuple[str, ...] = (
    "text_task_rebate",
    "text_invest_finance",
    "text_gambling_bet",
    "text_impersonation_official",
    "text_video_social",
    "text_runner_fourth_pay",
    "text_loan_credit",
    "pay_kw_fourth_crypto",
    "pay_kw_rebate_commission",
    "contact_qq_wechat",
)

FEATURE_NAMES: tuple[str, ...] = (
    *COMMERCIAL_SDK_FEATURES,
    *BENIGN_HOST_PERM_FEATURES,
    *INDEPENDENT_C2_OR_STEALER_FEATURES,
    *CANDIDATE_RISK_FEATURES,
    *CONTEXT_META_FEATURES,
    *DOMAIN_PATH_FEATURES,
    *DOMAIN_CORPUS_FEATURES,
)

FEATURE_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(FEATURE_NAMES)}
_FEATURE_NAME_SET: frozenset[str] = frozenset(FEATURE_NAMES)
_INDEPENDENT_C2_INDICES: tuple[int, ...] = tuple(
    FEATURE_INDEX[name] for name in INDEPENDENT_C2_OR_STEALER_FEATURES
)
_REPACK_SUSPECTED_IDX: int = FEATURE_INDEX["repack_suspected"]

_ADVICE_INVESTIGATE: str = "建议调证"
_PRIOR_CLASSIFIER_LEAD_PREFIX: str = "涉诈类型研判"  # leak-scan: allow existing generic report field label
_PRIOR_CLASSIFIER_LEAD_PREFIXES: tuple[str, ...] = (_PRIOR_CLASSIFIER_LEAD_PREFIX, "应用类型研判")
_OBSERVED_CONTACT_SOURCES: frozenset[str] = frozenset({"runtime", "runtime-pcap"})
_NON_DIRECT_CASE_SOURCES: frozenset[str] = frozenset(
    {"derived-native", "derived-hermes", "external-web-observation"}
)
_ADMISSION_WEAK_STRUCTURE: frozenset[str] = frozenset(
    {"invalid", "malformed", "failed", "unsupported", "name-only"}
)
_ADMISSION_WEAK_REFERENCE: frozenset[str] = frozenset(
    {"name-only", "name_only", "comment-only", "comment_only"}
)
_ADMISSION_UNREACHABLE: frozenset[str] = frozenset({"unreachable", "non-executable"})
_NON_PACKER_VALUES: frozenset[str] = frozenset(
    {"", "false", "0", "none", "null", "no", "unknown", "unpacked", "n/a", "na", "nil", "-"}
)
_RE_PRIOR_CLASSIFIER_HITS: re.Pattern[str] = re.compile(
    r"（命中(?:信号|特征)[:：][^）\n]{0,512}）|命中(?:信号|特征)[:：][^\s。；;\n]{0,512}"
)
_ANTI_FRAUD_WARNING_MARKERS: tuple[str, ...] = (
    "反诈",
    "防诈",
    "警惕",
    "提醒",
    "防范",
    "防骗",
    "谨防",
    "勿信",
    "教育宣传",
    "案例警示",
)
_RE_ANTI_FRAUD_MARKER: re.Pattern[str] = re.compile(
    "|".join(re.escape(m) for m in _ANTI_FRAUD_WARNING_MARKERS)
)
_EXPLICIT_ANTI_FRAUD_CONTEXT_MARKERS: tuple[str, ...] = (
    "反诈",
    "防诈",
    "防骗",
    "谨防",
    "勿信",
    "教育宣传",
    "案例警示",
)
_RE_EXPLICIT_ANTI_FRAUD_CONTEXT: re.Pattern[str] = re.compile(
    "|".join(re.escape(m) for m in _EXPLICIT_ANTI_FRAUD_CONTEXT_MARKERS)
)
_RE_CLAUSE_SPLIT: re.Pattern[str] = re.compile(r"[。！？!?；;\n]+")
_VIEW_DISCRIMINATOR_KEYS: tuple[str, ...] = (
    "perms",
    "paths_text",
    "corpus",
    "sdks_text",
    "payment_kw_text",
    "contact_kinds",
    "crypto_present",
    "c2_present",
    "runtime_c2_confirmed",
    "repack_identity",
    "repack_verdict",
    "is_hardened",
    "packer",
)
_REPORT_DISCRIMINATOR_KEYS: tuple[str, ...] = ("meta", "endpoints", "findings", "leads")

# Pre-lowercased matching vocabularies.
_SDK_AGORA_TOKENS: tuple[str, ...] = ("agora", "声网")
_SDK_TRTC_TOKENS: tuple[str, ...] = ("trtc", "腾讯云音视频", "txliteav")
_SDK_ZEGO_TOKENS: tuple[str, ...] = ("zego", "即构")
_SDK_ALIPAY_TOKENS: tuple[str, ...] = ("alipay", "支付宝")
_SDK_WECHAT_TOKENS: tuple[str, ...] = ("wechat", "weixin", "wxapi", "微信sdk", "微信支付")
_SDK_PUSH_TOKENS: tuple[str, ...] = (
    "jpush",
    "极光",
    "getui",
    "个推",
    "umeng",
    "友盟",
    "bugly",
    "firebase",
    "hms",
    "mipush",
)
_SDK_UI_STACK_TOKENS: tuple[str, ...] = (
    "react_native",
    "react-native",
    "hermes",
    "flutter",
    "uni-app",
    "uniapp",
    "dcloud",
    "opencv",
    "sqlcipher",
    "cardio",
)

_PERM_SMS_READ_RECEIVE: frozenset[str] = frozenset({"READ_SMS", "RECEIVE_SMS"})
_PERM_SEND_SMS_CALL_LOG: frozenset[str] = frozenset(
    {"SEND_SMS", "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS"}
)
_PERM_ACCESSIBILITY_RAT: frozenset[str] = frozenset({"BIND_ACCESSIBILITY_SERVICE"})
_PERM_MEDIA_PROJECTION: frozenset[str] = frozenset(
    {"MEDIA_PROJECTION", "FOREGROUND_SERVICE_MEDIA_PROJECTION"}
)

_PATH_RAT_TOKENS: tuple[str, ...] = (
    "/rat/cmd",
    "/rat/heartbeat",
    "/rat/exec",
    "/rat/ping",
    "/accessibility/inject",
    "/accessibility/hijack",
    "/hook/sms",
    "/sms/exfil",
)
_PATH_TASK_REBATE_TOKENS: tuple[str, ...] = (
    "/task/grab",
    "/order/grab",
    "/commission",
    "/rebate",
    "/brush",
    "/task/list",
)
_PATH_INVEST_TRADE_TOKENS: tuple[str, ...] = (
    "/recharge",
    "/withdraw",
    "/deposit",
    "/invest",
    "/trade",
    "/kline",
    "/futures",
    "/otc",
)
_PATH_GAMBLING_BET_TOKENS: tuple[str, ...] = (
    "/bet",
    "/lottery",
    "/odds",
    "/wager",
    "/draw",
    "/casino",
    "/baccarat",
    "/game/bet",
)
_PATH_IMPERSONATION_CS_TOKENS: tuple[str, ...] = (
    "/kefu",
    "/service/verify",
    "/case/query",
    "/safe/account",
    "/notice/order",
    "/remote/assist",
)
_PATH_VIDEO_RTC_TOKENS: tuple[str, ...] = (
    "/vchat",
    "/video/call",
    "/rtc",
    "/live/room",
    "/1v1",
    "/cam/push",
)
_PATH_RUNNER_PAY_TOKENS: tuple[str, ...] = (
    "/pay/daishou",
    "/pay/daifu",
    "/order/match",
    "/runner",
    "/score/grab",
    "/merchant/pool",
    "/channel/pay",
    "/fourthpay",
)
_PATH_LOAN_CREDIT_TOKENS: tuple[str, ...] = (
    "/loan",
    "/apply/credit",
    "/repay",
    "/borrow",
    "/credit/limit",
    "/cashloan",
    "/installment",
)
_PATH_CONTACTS_UPLOAD_TOKENS: tuple[str, ...] = (
    "/contacts/upload",
    "/addressbook",
    "/upload/phonebook",
    "/sync/contacts",
    "/sms/sync",
    "/phonebook/push",
)
_PATH_SMS_EXFIL_TOKENS: tuple[str, ...] = (
    "/sms/upload",
    "/sms/forward",
    "/sms/exfil",
    "/hook/sms",
)

_TEXT_SMS_TROJAN_TOKENS: tuple[str, ...] = (
    "短信转发木马",
    "拦截银行验证码",
    "劫持短信上传",
    "验证码劫持上传",
    "窃取短信验证码",
    "sms_trojan_forward",
    "sms_stealer_upload",
)
_TEXT_RAT_CONTROL_TOKENS: tuple[str, ...] = (
    "无障碍静默劫持",
    "远控木马",
    "隐藏桌面图标控屏",
    "黑屏保活控屏",
    "劫持锁屏控屏",
    "静默无障碍点击",
    "rat_stealth_control",
)
_TEXT_BLACKMAIL_TOKENS: tuple[str, ...] = (
    "通讯录群发敲诈",
    "录屏勒索",
    "裸聊敲诈上传通讯录",
    "通讯录群发威胁",
    "录屏敲诈勒索",
    "私密视频勒索",
)
_TEXT_TASK_REBATE_TOKENS: tuple[str, ...] = (
    "刷单",
    "返佣",
    "垫付",
    "抢单",
    "做任务",
    "佣金",
    "兼职返利",
    "拉手",
    "连单任务",
)
_TEXT_INVEST_FINANCE_TOKENS: tuple[str, ...] = (
    "虚假投资",
    "杀猪盘",
    "数字货币",
    "合约交易",
    "导师带单",
    "内幕消息",
    "收益翻倍",
    "稳赚",
    "高额回报",
    "配资",
    "黄金期货",
)
_TEXT_GAMBLING_BET_TOKENS: tuple[str, ...] = (
    "下注",
    "投注",
    "开奖",
    "彩票",
    "棋牌",
    "赔率",
    "六合",
    "时时彩",
    "返水",
    "庄家",
    "百家乐",
    "网赌",
)
_TEXT_IMPERSONATION_TOKENS: tuple[str, ...] = (
    "冒充公检法",
    "安全账户",
    "资金清查",
    "通缉令",
    "冻结令",
    "协查通知",
    "百万保障",
    "取消扣费",
    "官方客服退款",
    "征信修复",
    "屏幕客服",
)
_TEXT_VIDEO_SOCIAL_TOKENS: tuple[str, ...] = (
    "视频认证",
    "一对一",
    "视频通话",
    "同城交友",
    "真人认证",
    "私密直播",
    "语音约会",
)
_TEXT_RUNNER_PAY_TOKENS: tuple[str, ...] = (
    "跑分",
    "四方支付",
    "四方代收",
    "代收代付",
    "供码",
    "接码抢单",
    "二清通道",
    "承兑商",
    "码商",
    "料商",
)
_TEXT_LOAN_CREDIT_TOKENS: tuple[str, ...] = (
    "放款",
    "借款",
    "下款",
    "违规放贷",
    "砍头息",
    "高息借贷",
    "无视黑白户",
    "秒批额度",
    "强制下款",
    "逾期爆通讯录",
)
_PAY_KW_FOURTH_CRYPTO_TOKENS: tuple[str, ...] = (
    "聚合支付",
    "usdt",
    "代收",
    "代付",
    "四方",
    "跑分",
    "承兑",
    "trc20",
    "erc20",
)
_PAY_KW_REBATE_TOKENS: tuple[str, ...] = (
    "返佣",
    "佣金",
    "垫付",
    "返利",
    "刷单结算",
)

_PATH_BIT_RAT: int = 1 << 0
_PATH_BIT_TASK_REBATE: int = 1 << 1
_PATH_BIT_INVEST_TRADE: int = 1 << 2
_PATH_BIT_GAMBLING_BET: int = 1 << 3
_PATH_BIT_IMPERSONATION_CS: int = 1 << 4
_PATH_BIT_VIDEO_RTC: int = 1 << 5
_PATH_BIT_RUNNER_PAY: int = 1 << 6
_PATH_BIT_LOAN_CREDIT: int = 1 << 7
_PATH_BIT_CONTACTS_UPLOAD: int = 1 << 8
_PATH_BIT_SMS_EXFIL: int = 1 << 9
_PATH_ALL_MASK: int = (1 << 10) - 1

_EXPECTED_TOP_KEYS: frozenset[str] = frozenset(
    {
        "artifact_sha256",
        "benign_class",
        "benign_host_perm_features",
        "bias_bp",
        "classes",
        "commercial_sdk_features",
        "feature_names",
        "fraud_classes",
        "independent_c2_or_stealer_features",
        "investigations",
        "min_benign_margin_bp",
        "min_runner_up_margin_bp",
        "min_score_threshold_bp",
        "model_version",
        "repack_host_sdk_guard",
        "scale",
        "schema_version",
        "temperature_bp",
        "training_summary",
        "undetermined_class",
        "weights_bp",
    }
)
_EXPECTED_INVESTIGATION_KEYS: frozenset[str] = frozenset(
    {"where_to_request", "evidence_to_obtain", "notes"}
)


class CalibratedModelError(ValueError):
    """Fail-closed validation error for calibrated model artifacts and inputs."""

    def __init__(self, code: str, field_path: str = "$") -> None:
        self.code = code
        self.field_path = field_path
        super().__init__(f"{code} at {field_path}")


CalibratedClassifierError = CalibratedModelError


def _fail(code: str, path: str = "$") -> NoReturn:
    raise CalibratedModelError(code, field_path=path)


def _build_path_scanner() -> tuple[re.Pattern[str], dict[str, int]]:
    tok_to_bit: dict[str, int] = {}
    groups: tuple[tuple[int, tuple[str, ...]], ...] = (
        (_PATH_BIT_RAT, _PATH_RAT_TOKENS),
        (_PATH_BIT_TASK_REBATE, _PATH_TASK_REBATE_TOKENS),
        (_PATH_BIT_INVEST_TRADE, _PATH_INVEST_TRADE_TOKENS),
        (_PATH_BIT_GAMBLING_BET, _PATH_GAMBLING_BET_TOKENS),
        (_PATH_BIT_IMPERSONATION_CS, _PATH_IMPERSONATION_CS_TOKENS),
        (_PATH_BIT_VIDEO_RTC, _PATH_VIDEO_RTC_TOKENS),
        (_PATH_BIT_RUNNER_PAY, _PATH_RUNNER_PAY_TOKENS),
        (_PATH_BIT_LOAN_CREDIT, _PATH_LOAN_CREDIT_TOKENS),
        (_PATH_BIT_CONTACTS_UPLOAD, _PATH_CONTACTS_UPLOAD_TOKENS),
        (_PATH_BIT_SMS_EXFIL, _PATH_SMS_EXFIL_TOKENS),
    )
    for bit, tokens in groups:
        for raw_tok in tokens:
            norm = raw_tok.strip("/")
            tok_to_bit[norm] = tok_to_bit.get(norm, 0) | bit
    ordered = sorted(tok_to_bit.keys(), key=len, reverse=True)
    pattern = re.compile(
        r"/(" + "|".join(re.escape(tok) for tok in ordered) + r")(?=/|$|\?|#|\s)"
    )
    return pattern, tok_to_bit


_RE_ALL_PATHS, _PATH_TOK_TO_BIT = _build_path_scanner()


def _contains_any(haystack: str, needles: tuple[str, ...]) -> bool:
    if not haystack:
        return False
    return any(needle in haystack for needle in needles)


def _truncate_path_at_segment_boundary(path: str, max_chars: int) -> str:
    """Truncate a URL path at a '/' segment boundary so /beta_feature never becomes /bet."""
    if max_chars <= 0 or not path:
        return ""
    if len(path) <= max_chars:
        return path
    if path[max_chars] == "/":
        return path[:max_chars]
    last_slash = path.rfind("/", 0, max_chars)
    return path[:last_slash] if last_slash > 0 else ""


def _extract_url_path_bounded(raw: str, max_chars: int = MAX_ENDPOINT_CHARS) -> str:
    """Extract URL path within bounded work while preserving trailing segment boundaries."""
    if not raw or max_chars <= 0:
        return ""
    was_truncated = len(raw) > max_chars
    probe = raw[: max_chars + 1] if was_truncated else raw
    end = len(probe)
    q_idx = probe.find("?")
    if q_idx >= 0:
        end = q_idx
        was_truncated = False
    h_idx = probe.find("#", 0, end)
    if h_idx >= 0:
        end = h_idx
        was_truncated = False
    head = probe[:end]
    if not head:
        return ""
    scheme = head.find("://")
    if scheme >= 0:
        slash = head.find("/", scheme + 3)
        if slash < 0:
            return ""
        path = head[slash:]
    elif head.startswith("/"):
        path = head
    else:
        slash = head.find("/")
        if slash < 0:
            return ""
        path = head[slash:]
    if was_truncated:
        return _truncate_path_at_segment_boundary(path, len(path) - 1)
    return path


def _extract_paths_from_view_text(paths_raw: str) -> str:
    """Extract bounded, query/fragment-stripped, segment-safe paths from view.paths_text."""
    if not paths_raw:
        return ""
    cap = MAX_PATHS_CHARS * 4
    if len(paths_raw) > cap:
        window = paths_raw[:cap]
        if window and not window[-1].isspace() and not paths_raw[cap].isspace():
            tokens = window.split(None, MAX_ENDPOINTS)
            tokens.pop()
            tokens = tokens[:MAX_ENDPOINTS]
        else:
            tokens = window.split(None, MAX_ENDPOINTS)[:MAX_ENDPOINTS]
    else:
        tokens = paths_raw.split(None, MAX_ENDPOINTS)[:MAX_ENDPOINTS]

    parts: list[str] = []
    rem = MAX_PATHS_CHARS
    for tok in tokens:
        if rem <= 0:
            break
        path_only = _extract_url_path_bounded(tok, MAX_ENDPOINT_CHARS)
        if path_only:
            bounded = _truncate_path_at_segment_boundary(path_only, rem)
            if bounded:
                parts.append(bounded)
                rem -= len(bounded) + 1
    return " ".join(parts).lower() if parts else ""


def _strip_prior_classifier_corpus(corpus: str) -> str:
    """Remove prior classifier lead segments from view corpus to prevent self-reinforcement."""
    if not corpus:
        return ""
    if (
        not any(pfx in corpus for pfx in _PRIOR_CLASSIFIER_LEAD_PREFIXES)
        and "命中信号" not in corpus
        and "命中特征" not in corpus
    ):
        return corpus

    cleaned = corpus
    for pfx in _PRIOR_CLASSIFIER_LEAD_PREFIXES:
        if pfx not in cleaned:
            continue
        out: list[str] = []
        pos = 0
        n = len(cleaned)
        while pos < n:
            hit = cleaned.find(pfx, pos)
            if hit < 0:
                out.append(cleaned[pos:])
                break
            after_pfx = hit + len(pfx)
            if after_pfx >= n or cleaned[after_pfx] not in (":", "："):
                out.append(cleaned[pos:after_pfx])
                pos = after_pfx
                continue
            out.append(cleaned[pos:hit])
            head_end = after_pfx + 1
            while head_end < n and not cleaned[head_end].isspace():
                head_end += 1
            search_limit = min(n, head_end + 640)
            nl_idx = cleaned.find("\n", head_end, search_limit)
            if nl_idx >= 0:
                search_limit = nl_idx
            next_pfx = cleaned.find(pfx, head_end, search_limit)
            if next_pfx >= 0:
                search_limit = next_pfx
            marker_idx = -1
            for m_tok in ("（命中信号：", "（命中信号:", "（命中特征：", "（命中特征:"):
                cand = cleaned.find(m_tok, head_end, search_limit)
                if cand >= 0 and (marker_idx < 0 or cand < marker_idx):
                    marker_idx = cand
            if marker_idx >= 0:
                close_paren = cleaned.find("）", marker_idx, min(n, marker_idx + 512))
                if close_paren >= 0:
                    out.append(" ")
                    pos = close_paren + 1
                    continue
            out.append(" ")
            pos = head_end
        cleaned = "".join(out)

    if "命中信号" in cleaned or "命中特征" in cleaned:
        cleaned = _RE_PRIOR_CLASSIFIER_HITS.sub(" ", cleaned)
    return cleaned


def _strip_anti_fraud_warning_clauses(text: str) -> str:
    """Drop sentence/clause spans containing anti-fraud or educational warning markers."""
    if not text or _RE_ANTI_FRAUD_MARKER.search(text) is None:
        return text
    af_search = _RE_ANTI_FRAUD_MARKER.search
    kept: list[str] = []
    for raw_clause in _RE_CLAUSE_SPLIT.split(text):
        clause = raw_clause.strip()
        if not clause:
            continue
        if af_search(clause) is not None:
            continue
        kept.append(clause)
    return " ".join(kept)


def _scan_path_mask(paths: str) -> int:
    """Single-pass compiled path-segment matcher immune to /beta, /drawable, hostnames."""
    if not paths:
        return 0
    cleaned = paths.replace("://", ":_")
    mask = 0
    for hit in _RE_ALL_PATHS.finditer(cleaned):
        mask |= _PATH_TOK_TO_BIT[hit.group(1)]
        if mask == _PATH_ALL_MASK:
            break
    return mask


def _check_json_depth(value: object, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        _fail("json_depth_exceeded")
    if isinstance(value, list | tuple):
        for item in value:
            _check_json_depth(item, depth + 1)
    elif isinstance(value, Mapping):
        for item in value.values():
            _check_json_depth(item, depth + 1)


@dataclass(frozen=True)
class InvestigationGuidance:
    """Structured investigation pointers attached to a fine-grained class."""

    where_to_request: str
    evidence_to_obtain: tuple[str, ...]
    notes: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "where_to_request": self.where_to_request,
            "evidence_to_obtain": list(self.evidence_to_obtain),
            "notes": self.notes,
        }


@dataclass(frozen=True)
class CalibratedModel:
    """Validated int64 fixed-point calibrated classifier model."""

    schema_version: str
    model_version: str
    scale: int
    temperature_bp: int
    classes: tuple[str, ...]
    fraud_classes: tuple[str, ...]
    feature_names: tuple[str, ...]
    weights_bp: tuple[tuple[int, ...], ...]
    bias_bp: tuple[int, ...]
    min_benign_margin_bp: tuple[int, ...]
    min_score_threshold_bp: tuple[int, ...]
    min_runner_up_margin_bp: int
    repack_host_sdk_guard: bool
    investigations: dict[str, InvestigationGuidance]
    artifact_sha256: str
    repack_suspected_idx: int
    independent_c2_indices: tuple[int, ...]
    commercial_sdk_indices: tuple[int, ...]
    benign_host_perm_indices: tuple[int, ...]


@dataclass(frozen=True)
class ClassificationResult:
    """Structured output of calibrated int64 classification.

    On abstention (``produce_investigation_lead=False``), ``all_scores_bp`` is
    ``None`` in public output so rejected fraud rankings are never exposed;
    auditing callers can inspect ``diagnostic_scores_bp`` or call
    ``to_dict(include_diagnostics=True)``.
    """

    type: str
    produce_investigation_lead: bool
    investigation: dict[str, Any] | None
    score_bp: int
    margin_bp: int
    runner_up: dict[str, Any] | None
    runner_up_margin_bp: int
    signals_matched: tuple[str, ...]
    reason: str
    top_candidate: str | None
    all_scores_bp: dict[str, int] | None
    diagnostic_scores_bp: dict[str, int]

    def to_dict(self, *, include_diagnostics: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": self.type,
            "produce_investigation_lead": self.produce_investigation_lead,
            "investigation": self.investigation,
            "score_bp": self.score_bp,
            "margin_bp": self.margin_bp,
            "runner_up": self.runner_up,
            "runner_up_margin_bp": self.runner_up_margin_bp,
            "signals_matched": list(self.signals_matched),
            "reason": self.reason,
            "top_candidate": self.top_candidate,
            "all_scores_bp": dict(self.all_scores_bp) if self.all_scores_bp is not None else None,
        }
        if include_diagnostics:
            payload["diagnostic_scores_bp"] = dict(self.diagnostic_scores_bp)
        return payload


def _require_strict_int(value: object, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _fail("integer_required", path)
    if not INT64_MIN <= value <= INT64_MAX:
        _fail("integer_out_of_range", path)
    return value


def _require_str_tuple(value: object, path: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        _fail("list_required", path)
    out: list[str] = []
    for idx, item in enumerate(value):
        if not isinstance(item, str) or not item:
            _fail("non_empty_string_required", f"{path}[{idx}]")
        out.append(item)
    return tuple(out)


def _require_int_tuple(value: object, expected_len: int, path: str) -> tuple[int, ...]:
    if not isinstance(value, list) or len(value) != expected_len:
        _fail("int_vector_length_mismatch", path)
    return tuple(_require_strict_int(item, f"{path}[{idx}]") for idx, item in enumerate(value))


def _is_sha256_hex(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _read_bounded_file(path: Path) -> bytes:
    if "\x00" in str(path):
        _fail("model_file_unreadable")
    try:
        with path.open("rb") as fh:
            raw_bytes = fh.read(MAX_ARTIFACT_BYTES + 1)
    except (OSError, ValueError) as exc:
        raise CalibratedModelError("model_file_unreadable") from exc
    if len(raw_bytes) > MAX_ARTIFACT_BYTES:
        _fail("model_file_too_large")
    return raw_bytes


def load_calibrated_weights(
    source: str | Path | bytes,
    *,
    require_canonical_bytes: bool | None = None,
) -> CalibratedModel:
    """Load and fail-closed validate ``app_type_calibrated_weights.v1.json``."""
    raw_bytes: bytes | None = None
    raw_text: str
    enforce_canonical = require_canonical_bytes

    if isinstance(source, bytes):
        if len(source) > MAX_ARTIFACT_BYTES:
            _fail("model_file_too_large")
        raw_bytes = source
        try:
            raw_text = source.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CalibratedModelError("invalid_utf8") from exc
        if enforce_canonical is None:
            enforce_canonical = True
    elif isinstance(source, Path):
        raw_bytes = _read_bounded_file(source)
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CalibratedModelError("invalid_utf8") from exc
        if enforce_canonical is None:
            enforce_canonical = True
    elif isinstance(source, str):
        if source.lstrip().startswith("{"):
            encoded = source.encode("utf-8", errors="replace")
            if len(encoded) > MAX_ARTIFACT_BYTES:
                _fail("model_file_too_large")
            raw_text = source
            raw_bytes = encoded
            if enforce_canonical is None:
                enforce_canonical = False
        else:
            raw_bytes = _read_bounded_file(Path(source))
            try:
                raw_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CalibratedModelError("invalid_utf8") from exc
            if enforce_canonical is None:
                enforce_canonical = True
    else:
        _fail("invalid_model_source")

    try:
        parsed = parse_json_v1(raw_text)
    except CanonicalCodecError as exc:
        raise CalibratedModelError(exc.code, field_path=exc.field_path) from exc

    _check_json_depth(parsed)
    if not isinstance(parsed, dict):
        _fail("root_object_required")

    if enforce_canonical and raw_bytes is not None:
        try:
            expected_bytes = canonical_json_v1(parsed)
        except CanonicalCodecError as exc:
            raise CalibratedModelError(exc.code, field_path=exc.field_path) from exc
        if expected_bytes != raw_bytes:
            _fail("non_canonical_model_bytes")

    return validate_calibrated_weights_dict(parsed)


def validate_calibrated_weights_dict(parsed: Mapping[str, Any]) -> CalibratedModel:
    """Validate an already-parsed calibrated weights mapping (schema, SHA-256, int64 safety)."""
    if not isinstance(parsed, Mapping):
        _fail("root_object_required")
    _check_json_depth(parsed)

    if set(parsed.keys()) != _EXPECTED_TOP_KEYS:
        _fail("top_level_schema_mismatch")

    artifact_sha256 = parsed["artifact_sha256"]
    if not _is_sha256_hex(artifact_sha256):
        _fail("invalid_artifact_sha256", "$.artifact_sha256")
    assert isinstance(artifact_sha256, str)

    unsigned_payload = {k: v for k, v in parsed.items() if k != "artifact_sha256"}
    try:
        unsigned_bytes = canonical_json_v1(unsigned_payload)
    except CanonicalCodecError as exc:
        raise CalibratedModelError(exc.code, field_path=exc.field_path) from exc
    expected_sha256 = hashlib.sha256(unsigned_bytes).hexdigest()
    if not hmac.compare_digest(artifact_sha256, expected_sha256):
        _fail("artifact_sha256_mismatch", "$.artifact_sha256")

    if parsed["schema_version"] != SCHEMA_VERSION:
        _fail("schema_version_mismatch", "$.schema_version")
    if parsed["model_version"] != MODEL_VERSION:
        _fail("model_version_mismatch", "$.model_version")
    if _require_strict_int(parsed["scale"], "$.scale") != WEIGHT_SCALE:
        _fail("scale_mismatch", "$.scale")

    temperature_bp = _require_strict_int(parsed["temperature_bp"], "$.temperature_bp")
    if temperature_bp <= 0:
        _fail("temperature_must_be_positive", "$.temperature_bp")

    if parsed["benign_class"] != BENIGN_CLASS:
        _fail("benign_class_mismatch", "$.benign_class")
    if parsed["undetermined_class"] != UNDETERMINED_CLASS:
        _fail("undetermined_class_mismatch", "$.undetermined_class")

    classes = _require_str_tuple(parsed["classes"], "$.classes")
    if classes != MODEL_CLASSES:
        _fail("classes_mismatch", "$.classes")

    fraud_classes = _require_str_tuple(parsed["fraud_classes"], "$.fraud_classes")
    if fraud_classes != FRAUD_CLASSES:
        _fail("fraud_classes_mismatch", "$.fraud_classes")

    feature_names = _require_str_tuple(parsed["feature_names"], "$.feature_names")
    if feature_names != FEATURE_NAMES:
        _fail("feature_names_mismatch", "$.feature_names")

    if (
        _require_str_tuple(parsed["commercial_sdk_features"], "$.commercial_sdk_features")
        != COMMERCIAL_SDK_FEATURES
    ):
        _fail("commercial_sdk_features_mismatch", "$.commercial_sdk_features")
    if (
        _require_str_tuple(parsed["benign_host_perm_features"], "$.benign_host_perm_features")
        != BENIGN_HOST_PERM_FEATURES
    ):
        _fail("benign_host_perm_features_mismatch", "$.benign_host_perm_features")
    if (
        _require_str_tuple(
            parsed["independent_c2_or_stealer_features"],
            "$.independent_c2_or_stealer_features",
        )
        != INDEPENDENT_C2_OR_STEALER_FEATURES
    ):
        _fail("independent_c2_features_mismatch", "$.independent_c2_or_stealer_features")

    repack_guard = parsed["repack_host_sdk_guard"]
    if not isinstance(repack_guard, bool):
        _fail("boolean_required", "$.repack_host_sdk_guard")
    if repack_guard is not True:
        _fail("repack_host_sdk_guard_must_be_true", "$.repack_host_sdk_guard")

    num_classes = len(MODEL_CLASSES)
    num_features = len(FEATURE_NAMES)

    raw_weights = parsed["weights_bp"]
    if not isinstance(raw_weights, list) or len(raw_weights) != num_classes:
        _fail("weights_rows_mismatch", "$.weights_bp")
    weights_bp = tuple(
        _require_int_tuple(row, num_features, f"$.weights_bp[{idx}]")
        for idx, row in enumerate(raw_weights)
    )
    bias_bp = _require_int_tuple(parsed["bias_bp"], num_classes, "$.bias_bp")

    for c_idx in range(num_classes):
        worst_abs_score = sum(abs(w) for w in weights_bp[c_idx]) + abs(bias_bp[c_idx])
        if worst_abs_score > MAX_SAFE_SCORE_ABS:
            _fail("weight_aggregate_overflow_risk", f"$.weights_bp[{c_idx}]")

    min_benign_margin_bp = _require_int_tuple(
        parsed["min_benign_margin_bp"], num_classes, "$.min_benign_margin_bp"
    )
    min_score_threshold_bp = _require_int_tuple(
        parsed["min_score_threshold_bp"], num_classes, "$.min_score_threshold_bp"
    )
    min_runner_up_margin_bp = _require_strict_int(
        parsed["min_runner_up_margin_bp"], "$.min_runner_up_margin_bp"
    )
    if min_runner_up_margin_bp < 1:
        _fail("min_runner_up_margin_must_be_positive", "$.min_runner_up_margin_bp")

    raw_inv = parsed["investigations"]
    if not isinstance(raw_inv, dict) or set(raw_inv.keys()) != set(FRAUD_CLASSES):
        _fail("investigations_keys_mismatch", "$.investigations")

    investigations: dict[str, InvestigationGuidance] = {}
    for cls_name in FRAUD_CLASSES:
        entry = raw_inv[cls_name]
        path = f"$.investigations.{cls_name}"
        if not isinstance(entry, dict) or set(entry.keys()) != _EXPECTED_INVESTIGATION_KEYS:
            _fail("investigation_entry_schema_mismatch", path)
        where_req = entry["where_to_request"]
        notes = entry["notes"]
        ev_list = entry["evidence_to_obtain"]
        if not isinstance(where_req, str) or not where_req.strip():
            _fail("non_empty_string_required", f"{path}.where_to_request")
        if not isinstance(notes, str) or not notes.strip():
            _fail("non_empty_string_required", f"{path}.notes")
        ev_tuple = _require_str_tuple(ev_list, f"{path}.evidence_to_obtain")
        if not ev_tuple:
            _fail("non_empty_list_required", f"{path}.evidence_to_obtain")
        investigations[cls_name] = InvestigationGuidance(
            where_to_request=where_req,
            evidence_to_obtain=ev_tuple,
            notes=notes,
        )

    if not isinstance(parsed["training_summary"], dict):
        _fail("training_summary_object_required", "$.training_summary")

    return CalibratedModel(
        schema_version=SCHEMA_VERSION,
        model_version=MODEL_VERSION,
        scale=WEIGHT_SCALE,
        temperature_bp=temperature_bp,
        classes=classes,
        fraud_classes=fraud_classes,
        feature_names=feature_names,
        weights_bp=weights_bp,
        bias_bp=bias_bp,
        min_benign_margin_bp=min_benign_margin_bp,
        min_score_threshold_bp=min_score_threshold_bp,
        min_runner_up_margin_bp=min_runner_up_margin_bp,
        repack_host_sdk_guard=repack_guard,
        investigations=investigations,
        artifact_sha256=artifact_sha256,
        repack_suspected_idx=_REPACK_SUSPECTED_IDX,
        independent_c2_indices=_INDEPENDENT_C2_INDICES,
        commercial_sdk_indices=tuple(FEATURE_INDEX[name] for name in COMMERCIAL_SDK_FEATURES),
        benign_host_perm_indices=tuple(
            FEATURE_INDEX[name] for name in BENIGN_HOST_PERM_FEATURES
        ),
    )


@functools.lru_cache(maxsize=1)
def load_default_calibrated_weights() -> CalibratedModel:
    """Load and cryptographically verify the packaged RD6 calibrated weights JSON."""
    try:
        resource = importlib.resources.files("fxapk") / "rules" / DEFAULT_WEIGHTS_FILENAME
        raw_bytes = resource.read_bytes()
    except (FileNotFoundError, OSError, ModuleNotFoundError) as exc:
        raise CalibratedModelError("default_model_unreadable") from exc
    return load_calibrated_weights(raw_bytes, require_canonical_bytes=True)


_MISSING: Any = object()


def _safe_field(obj: object, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    try:
        val = getattr(obj, key, _MISSING)
        if val is not _MISSING:
            return val
    except Exception:
        logger.debug("[rd6] getattr(%r) failed", key, exc_info=True)
        return default
    if isinstance(obj, Mapping):
        try:
            return obj.get(key, default)
        except Exception:
            logger.debug("[rd6] mapping.get(%r) failed", key, exc_info=True)
            return default
    return default


def _safe_map_get(obj: object, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    if isinstance(obj, Mapping):
        try:
            return obj.get(key, default)
        except Exception:
            logger.debug("[rd6] mapping.get(%r) failed", key, exc_info=True)
            return default
    return default


def _safe_has_field(obj: object, key: str) -> bool:
    if obj is None:
        return False
    if isinstance(obj, dict):
        return key in obj
    if isinstance(obj, Mapping):
        try:
            return key in obj
        except Exception:
            logger.debug("[rd6] mapping membership(%r) failed", key, exc_info=True)
            return False
    try:
        return hasattr(obj, key)
    except Exception:
        logger.debug("[rd6] hasattr(%r) failed", key, exc_info=True)
        return False


def _safe_dict(obj: object, *, max_items: int = 256) -> dict[Any, Any]:
    if isinstance(obj, dict):
        if len(obj) <= max_items:
            return obj
        out_d: dict[Any, Any] = {}
        for idx, (key, val) in enumerate(obj.items()):
            if idx >= max_items:
                break
            out_d[key] = val
        return out_d
    if not isinstance(obj, Mapping):
        return {}
    out: dict[Any, Any] = {}
    try:
        for idx, key in enumerate(obj):
            if idx >= max_items:
                break
            try:
                out[key] = obj[key]
            except Exception:
                logger.debug("[rd6] mapping read failed for key", exc_info=True)
    except Exception:
        logger.debug("[rd6] mapping iteration failed", exc_info=True)
    return out


def _safe_iter(value: object, *, max_items: int) -> list[Any]:
    if isinstance(value, (list, tuple)):
        return list(value[:max_items]) if len(value) > max_items else list(value)
    if not isinstance(value, (set, frozenset)):
        return []
    out: list[Any] = []
    try:
        for idx, item in enumerate(value):
            if idx >= max_items:
                break
            out.append(item)
    except Exception:
        logger.debug("[rd6] sequence iteration failed", exc_info=True)
    return out


def _strict_scope_str(raw_scope: object) -> str:
    if isinstance(raw_scope, str):
        return raw_scope
    if isinstance(raw_scope, Enum):
        return raw_scope.value if isinstance(raw_scope.value, str) else ""
    return ""


def _safe_bool(value: object) -> bool:
    return value if isinstance(value, bool) else False


def _require_override_bool(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        _fail("boolean_required", f"$.override.{name}")
    return value


def _safe_packer_flag(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() not in _NON_PACKER_VALUES
    return False


def _as_str_list(
    value: object, *, max_items: int = 128, max_item_chars: int = MAX_ITEM_CHARS
) -> list[str]:
    out: list[str] = []
    for item in _safe_iter(value, max_items=max_items):
        if isinstance(item, str):
            stripped = item[:max_item_chars].strip()
            if stripped:
                out.append(stripped)
    return out


def _truthy_count(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value > 0
    if isinstance(value, float):
        return value == value and value > 0.0
    if isinstance(value, str):
        norm = value.strip().lower()
        return bool(norm) and norm not in {"0", "false", "no", "none", "null"}
    try:
        return bool(value)
    except Exception:
        logger.debug("[rd6] truthy check failed", exc_info=True)
        return False


def _append_bounded(parts: list[str], remaining: int, raw: object, item_cap: int) -> int:
    if remaining <= 0 or not isinstance(raw, str) or not raw:
        return remaining
    cleaned = _strip_anti_fraud_warning_clauses(raw[:item_cap])
    if not cleaned:
        return remaining
    chunk = cleaned[:remaining]
    if chunk:
        parts.append(chunk)
        return remaining - len(chunk) - 1
    return remaining


def _append_cleaned_bounded(
    parts: list[str],
    remaining: int,
    raw: object,
    *,
    read_cap: int = MAX_ITEM_CHARS,
    emit_cap: int = 128,
) -> int:
    """Strip anti-fraud warning clauses before applying the shorter emission cap."""
    if remaining <= 0 or not isinstance(raw, str) or not raw:
        return remaining
    cleaned = _strip_anti_fraud_warning_clauses(raw[:read_cap])
    if not cleaned:
        return remaining
    chunk = cleaned[: min(emit_cap, remaining)]
    if chunk:
        parts.append(chunk)
        return remaining - len(chunk) - 1
    return remaining


def _is_admitted_flag(value: object) -> bool:
    """Strictly accept only omitted (None) or boolean True; reject False, 0, 1, strings."""
    return value is None or value is True


def usable_hermes_feature_candidates(hermes: object) -> list[object]:
    """Feature candidates of every decoded, admitted Hermes receipt: the top level, then each scanned extra split.

    The top-level gate covers the whole receipt; an extra split counts only when it decoded on its own.
    Duplicate strings are kept once so later splits do not spend the consumers' caps on repeats.
    """
    def usable(receipt: object) -> TypeGuard[Mapping[str, Any]]:
        return (
            isinstance(receipt, Mapping)
            and receipt.get("status") in ("ok", "partial")
            and _is_admitted_flag(receipt.get("admitted"))
        )

    if not usable(hermes):
        return []
    extras = hermes.get("additional_split_members")
    receipts = [hermes, *(row for row in extras if usable(row))] if isinstance(extras, list) else [hermes]
    out: list[object] = []
    seen: set[str] = set()
    for receipt in receipts:
        raw = receipt.get("feature_candidates")
        for item in raw if isinstance(raw, (list, tuple)) else ():
            if isinstance(item, str):
                if item in seen:
                    continue
                seen.add(item)
            out.append(item)
    return out


def _evidence_item_is_direct(ev: object) -> bool:
    source = ev.get("source") if isinstance(ev, dict) else _safe_field(ev, "source", None)
    if isinstance(source, str) and source.strip().casefold() in _NON_DIRECT_CASE_SOURCES:
        return False
    raw_scope = ev.get("scope") if isinstance(ev, dict) else _safe_field(ev, "scope", None)
    if raw_scope is None:
        raw_scope = (
            ev.get("evidence_scope")
            if isinstance(ev, dict)
            else _safe_field(ev, "evidence_scope", None)
        )
    if raw_scope is not None and _strict_scope_str(raw_scope) != "case_evidence":
        return False
    return True


def _refs_are_direct(raw_refs: object) -> bool:
    refs = _safe_iter(raw_refs, max_items=MAX_SOURCE_REFS_PER_LEAD)
    structured = [
        ev
        for ev in refs
        if ev is not None
        and not isinstance(ev, (str, bytes, int, float, bool, list, tuple, set))
    ]
    if not structured:
        return True
    return any(_evidence_item_is_direct(ev) for ev in structured)


def _endpoint_is_direct(ep: object) -> bool:
    """Return False when an endpoint carries non-direct source or non-case-evidence scope."""
    ep_source = ep.get("source") if isinstance(ep, dict) else _safe_field(ep, "source", None)
    if isinstance(ep_source, str) and ep_source.strip().casefold() in _NON_DIRECT_CASE_SOURCES:
        return False
    ep_scope = (
        ep.get("evidence_scope")
        if isinstance(ep, dict)
        else _safe_field(ep, "evidence_scope", None)
    )
    if ep_scope is None:
        ep_scope = ep.get("scope") if isinstance(ep, dict) else _safe_field(ep, "scope", None)
    if ep_scope is not None and _strict_scope_str(ep_scope) != "case_evidence":
        return False
    raw_evs = ep.get("evidences") if isinstance(ep, dict) else _safe_field(ep, "evidences", None)
    return _refs_are_direct(raw_evs)


def _refs_derived_sources(raw_refs: object) -> tuple[str, ...]:
    """Return normalized derived source labels for non-direct evidence refs (empty if direct)."""
    if _refs_are_direct(raw_refs):
        return ()
    out: list[str] = []
    for ev in _safe_iter(raw_refs, max_items=MAX_SOURCE_REFS_PER_LEAD):
        if ev is None or isinstance(ev, (str, bytes, int, float, bool, list, tuple, set)):
            continue
        raw_src = ev.get("source") if isinstance(ev, dict) else _safe_field(ev, "source", None)
        if isinstance(raw_src, str):
            src = raw_src.strip().casefold()
            if src and src not in out:
                out.append(src)
    return tuple(out) if out else ("non-direct-reference",)


def _endpoint_derived_sources(ep: object) -> tuple[str, ...]:
    """Return normalized derived source labels for a non-direct endpoint (empty if direct)."""
    if _endpoint_is_direct(ep):
        return ()
    out: list[str] = []
    ep_source = ep.get("source") if isinstance(ep, dict) else _safe_field(ep, "source", None)
    if isinstance(ep_source, str):
        src = ep_source.strip().casefold()
        if src and src not in out:
            out.append(src)
    raw_evs = ep.get("evidences") if isinstance(ep, dict) else _safe_field(ep, "evidences", None)
    for ev in _safe_iter(raw_evs, max_items=MAX_SOURCE_REFS_PER_LEAD):
        if ev is None or isinstance(ev, (str, bytes, int, float, bool, list, tuple, set)):
            continue
        raw_src = ev.get("source") if isinstance(ev, dict) else _safe_field(ev, "source", None)
        if isinstance(raw_src, str):
            src = raw_src.strip().casefold()
            if src and src not in out:
                out.append(src)
    return tuple(out) if out else ("non-direct-reference",)


def _is_prior_classifier_lead(lead: object) -> bool:
    raw_val = lead.get("value") if isinstance(lead, dict) else _safe_field(lead, "value", None)
    refs = (
        lead.get("source_refs") if isinstance(lead, dict) else _safe_field(lead, "source_refs", None)
    )
    if (
        isinstance(raw_val, str)
        and raw_val[:MAX_ITEM_CHARS].lstrip().startswith(_PRIOR_CLASSIFIER_LEAD_PREFIXES)
    ):
        return True
    for ev in _safe_iter(refs, max_items=MAX_SOURCE_REFS_PER_LEAD):
        src = ev.get("source") if isinstance(ev, dict) else _safe_field(ev, "source", None)
        if isinstance(src, str) and src[:64].strip().lower() == "analysis-derived":
            return True
    return False


def _lead_has_downgrades(lead: object) -> bool:
    raw_dg = (
        lead.get("downgrades") if isinstance(lead, dict) else _safe_field(lead, "downgrades", None)
    )
    if raw_dg is None:
        return False
    if isinstance(raw_dg, dict):
        return len(raw_dg) > 0
    if isinstance(raw_dg, Mapping):
        try:
            return len(raw_dg) > 0
        except Exception:
            logger.debug("[rd6] downgrades length check failed", exc_info=True)
            return True
    return True


def _lead_is_c2(lead: object) -> bool:
    """Authoritative C2-candidate predicate matching Lead.is_c2."""
    adv = lead.get("advice") if isinstance(lead, dict) else _safe_field(lead, "advice", None)
    raw_cat = (
        lead.get("category") if isinstance(lead, dict) else _safe_field(lead, "category", None)
    )
    if not isinstance(adv, str) or adv != _ADVICE_INVESTIGATE:
        return False
    if _lead_has_downgrades(lead):
        return False
    if isinstance(raw_cat, Enum):
        cat = raw_cat.value
    elif isinstance(raw_cat, str):
        cat = raw_cat
    else:
        return False
    return cat in ("DOMAIN", "IP")


def _evidence_is_admitted_runtime_contact(ev: object) -> tuple[bool, bool]:
    """Mirror admission checks for runtime-observed contact evidence."""
    if ev is None:
        return False, False
    if _strict_scope_str(_safe_field(ev, "scope", None)) != "case_evidence":
        return False, False
    source = _safe_field(ev, "source", None)
    if not isinstance(source, str) or source not in _OBSERVED_CONTACT_SOURCES:
        return False, False

    prov: Any = None
    if _safe_has_field(ev, "provenance"):
        prov = _safe_field(ev, "provenance", None)
        if not isinstance(prov, Mapping):
            return False, False
    if _safe_has_field(ev, "locator"):
        if not isinstance(_safe_field(ev, "locator", None), Mapping):
            return False, False

    for field_name, blocked_set in (
        ("structure_status", _ADMISSION_WEAK_STRUCTURE),
        ("reference_status", _ADMISSION_WEAK_REFERENCE),
        ("reachability", _ADMISSION_UNREACHABLE),
    ):
        if _safe_has_field(ev, field_name):
            sval = _safe_field(ev, field_name, None)
            if not isinstance(sval, str) or sval in blocked_set:
                return False, False

    if _safe_has_field(ev, "suspicions"):
        susp = _safe_field(ev, "suspicions", None)
        if susp is None or susp == "":
            pass
        elif isinstance(susp, list):
            if len(susp) > 0:
                return False, False
        else:
            return False, False

    ev_implant_attr = _safe_map_get(prov, "implant_attributed", None) is True
    return True, ev_implant_attr


def _lead_runtime_c2_status(lead: object) -> tuple[bool, bool]:
    """Return ``(runtime_c2_confirmed, implant_attributed)`` strictly from admitted refs."""
    if not _lead_is_c2(lead):
        return False, False
    raw_refs = (
        lead.get("source_refs") if isinstance(lead, dict) else _safe_field(lead, "source_refs", None)
    )
    has_rt = False
    has_implant_attr = False
    for ev in _safe_iter(raw_refs, max_items=MAX_SOURCE_REFS_PER_LEAD):
        admitted, ev_imp = _evidence_is_admitted_runtime_contact(ev)
        if admitted:
            has_rt = True
            if ev_imp:
                has_implant_attr = True
                break
    return has_rt, has_implant_attr


_RD6_GENERIC_BRAND_TOKENS: frozenset[str] = frozenset(
    {
        "com",
        "net",
        "org",
        "cn",
        "io",
        "app",
        "android",
        "mobile",
        "client",
        "wallet",
        "official",
        "example",
        "test",
    }
)
_RD6_COMMON_SDK_PREFIXES: tuple[str, ...] = (
    "android.",
    "androidx.",
    "java.",
    "javax.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "com.android.",
    "com.google.",
    "com.firebase.",
    "com.crashlytics.",
    "com.facebook.",
    "com.tencent.",
    "com.tencentcloudapi.",
    "com.trtc.",
    "com.qq.",
    "com.alipay.",
    "com.alibaba.",
    "com.aliyun.",
    "com.taobao.",
    "com.umeng.",
    "com.huawei.",
    "com.honor.",
    "com.xiaomi.",
    "com.heytap.",
    "com.oppo.",
    "com.coloros.",
    "com.vivo.",
    "com.meizu.",
    "com.samsung.",
    "com.bytedance.",
    "com.pangle.",
    "com.ss.android.",
    "com.volcengine.",
    "com.baidu.",
    "com.amap.",
    "com.autonavi.",
    "com.squareup.",
    "com.bumptech.",
    "com.appsflyer.",  # leak-scan: allow public third-party SDK prefix
    "com.adjust.",
    "io.sentry.",
    "com.amazonaws.",
    "com.microsoft.",
    "com.sina.",
    "com.weibo.",
    "com.netease.",
    "com.kuaishou.",
    "com.kwad.",
    "com.meituan.",
    "com.jd.",
    "com.pdd.",
    "com.xunmeng.",
    "com.igexin.",
    "com.getui.",
    "cn.jpush.",
    "cn.jiguang.",
    "com.mob.",
    "com.sharesdk.",
    "com.geetest.",
    "com.shumei.",
    "com.ishumei.",
    "com.talkingdata.",
    "com.sensorsdata.",
    "com.growingio.",
    "com.qiniu.",
    "com.qcloud.",
    "io.agora.",
    "com.agora.",
    "com.zego.",
    "im.zego.",
    "io.rong.",
    "com.hyphenate.",
    "com.easemob.",
    "io.flutter.",
    "io.reactivex.",
    "io.card.",
    "org.opencv.",
    "org.webrtc.",
    "net.sqlcipher.",
    "org.bouncycastle.",
    "org.greenrobot.",
    "org.jetbrains.",
    "okhttp3.",
    "okio.",
    "retrofit2.",
    "retrofit.",
    "rx.",
    "dagger.",
    "butterknife.",
    "timber.",
    "com.airbnb.",
    "com.fasterxml.",
    "com.github.",
    "com.jakewharton.",
    "com.drakeet.",
    "com.blankj.",
    "com.unity3d.",
    "com.flurry.",
    "com.ironsource.",
    "com.applovin.",
    "com.vungle.",
    "com.chartboost.",
    "com.mbridge.",
    "com.anythink.",
    "com.sigmob.",
    "com.stripe.",
    "com.paypal.",
    "com.braintreepayments.",
    "com.twilio.",
    "com.branch.",
    "com.mixpanel.",
    "com.amplitude.",
    "com.segment.",
    "com.onesignal.",
    "com.braze.",
    "com.zendesk.",
    "com.intercom.",
    "com.datadog.",
    "com.newrelic.",
    "com.bugsnag.",
    "com.instabug.",
    "com.mapbox.",
    "com.iflytek.",
    "com.megvii.",
    "com.sensetime.",
    "com.sun.",
    "com.ibm.",
    "com.oracle.",
    "com.apple.",
    "com.mozilla.",
    "org.apache.",
    "org.json.",
    "org.slf4j.",
    "org.chromium.",
    "com.reactnative.",
)
_RD6_NON_ADMITTED_ISOLATED_SOURCES: frozenset[str] = (
    _NON_DIRECT_CASE_SOURCES | frozenset({"static-dex-xref", "sdk"})
)
_RD6_URL_AUTHORITY_RE = re.compile(
    r"^[a-z][a-z0-9+.-]*://(?P<auth>[^/?#\s]+)(?:[/?#]|$)"
)
_RD6_IPV6_LITERAL_RE = re.compile(r"^[0-9a-f:.]+$")
_RD6_PORT_SUFFIX_RE = re.compile(r"^:\d{1,5}$")
_RD6_YAML_DEX_PREFIX_RE = re.compile(r'^\s*-\s*["\']?([A-Za-z0-9_./$]+)["\']?\s*(?:#.*)?$')


@functools.lru_cache(maxsize=1)
def _all_rd6_sdk_prefixes() -> tuple[str, ...]:
    """Union built-in SDK prefixes with ``dex_prefixes`` from ``fxapk/rules/sdks.yaml`` (stdlib-only)."""
    prefixes: set[str] = set(_RD6_COMMON_SDK_PREFIXES)
    try:
        raw_yaml = importlib.resources.files("fxapk.rules").joinpath("sdks.yaml").read_text(
            encoding="utf-8"
        )
    except Exception:
        logger.debug("[rd6] failed to load sdks.yaml for SDK prefix exclusion", exc_info=True)
        raw_yaml = ""
    in_dex_prefixes = False
    section_indent = 0
    for line in raw_yaml.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if stripped.startswith("dex_prefixes:"):
            in_dex_prefixes = True
            section_indent = indent
            continue
        if in_dex_prefixes:
            if indent <= section_indent and not stripped.startswith("-"):
                in_dex_prefixes = False
                continue
            m = _RD6_YAML_DEX_PREFIX_RE.match(line)
            if m is not None:
                norm = m.group(1).strip().lstrip("L").rstrip(";").replace("/", ".").strip(".").lower()
                if "." in norm:
                    prefixes.add(f"{norm}.")
    return tuple(sorted(prefixes))


def _normalize_java_coord(coord: object) -> str:
    if not isinstance(coord, str):
        return ""
    raw = coord.strip()
    if not raw:
        return ""
    if raw.startswith("L") and ";" in raw:
        raw = raw[1:].split(";", 1)[0]
    if raw.lower().endswith((".java", ".kt")):
        raw = raw.rsplit(".", 1)[0]
    raw = raw.replace("\\", "/").replace("/", ".").replace(":", ".").strip(".")
    low = raw.lower()
    if low.startswith("sources."):
        low = low[len("sources."):]
    return low


def _extract_url_host_bare(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    val = raw.strip().lower()
    if not val:
        return ""
    m = _RD6_URL_AUTHORITY_RE.match(val)
    if m is None:
        return ""
    auth = m.group("auth").strip()
    if not auth or "@" in auth:
        return ""
    if auth.startswith("["):
        inner, close, rest = auth[1:].partition("]")
        if not close:
            return ""
        if rest and _RD6_PORT_SUFFIX_RE.fullmatch(rest) is None:
            return ""
        inner = inner.strip().rstrip(".")
        if ":" not in inner or _RD6_IPV6_LITERAL_RE.fullmatch(inner) is None:
            return ""
        return inner
    if "[" in auth or "]" in auth:
        return ""
    if ":" in auth:
        if auth.count(":") != 1:
            return ""
        host, port = auth.split(":", 1)
        if not port.isdigit():
            return ""
        return host.rstrip(".")
    return auth.rstrip(".")


def _strip_host_port_proto(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    val = raw.strip().lower()
    if not val or "://" in val:
        return ""
    head, proto_sep, _proto = val.partition("/")
    head = head.strip()
    if not head:
        return ""
    if head.startswith("["):
        inner, close, _rest = head[1:].partition("]")
        return inner.strip().rstrip(".") if close else ""
    colons = head.count(":")
    if colons == 0:
        return head.rstrip(".")
    if colons == 1:
        host_part, port_part = head.rsplit(":", 1)
        return (host_part if port_part.isdigit() else head).rstrip(".")
    if not proto_sep:
        return head.rstrip(".")
    bare, _, port_s = head.rpartition(":")
    return (bare if port_s.isdigit() else head).rstrip(".")


def _extract_rd8_isolated_prefixes(
    repack_obj: object, raw_meta: object
) -> tuple[tuple[str, ...], tuple[str, ...], frozenset[str]]:
    if not isinstance(repack_obj, Mapping):
        return (), (), frozenset()
    status = _safe_map_get(repack_obj, "prefix_isolation_status", None)
    if isinstance(status, str) and status.startswith("unavailable"):
        return (), (), frozenset()
    raw_candidates = _safe_map_get(repack_obj, "isolated_package_prefix_candidates", None)
    if not isinstance(raw_candidates, (list, tuple)):
        return (), (), frozenset()
    brand_tokens: set[str] = set()
    brand_sources: list[str] = []
    for key in ("host_package", "host_package_prefix", "matched_brand", "brand"):
        val = _safe_map_get(repack_obj, key, None)
        if isinstance(val, str) and val.strip():
            brand_sources.append(val.strip().lower())
    pkg = _safe_map_get(raw_meta, "package_name", None)
    if isinstance(pkg, str) and pkg.strip():
        brand_sources.append(pkg.strip().lower())
    for src in brand_sources:
        for seg in re.split(r"[._\-/]+", src):
            if len(seg) >= 3 and seg not in _RD6_GENERIC_BRAND_TOKENS:
                brand_tokens.add(seg)

    sdk_prefixes = _all_rd6_sdk_prefixes()
    allowed: list[str] = []
    blocked: list[str] = []
    for item in _safe_iter(raw_candidates, max_items=64):
        if not isinstance(item, Mapping):
            continue
        raw_pref = _safe_map_get(item, "prefix", None)
        if not isinstance(raw_pref, str) or not raw_pref.strip():
            raw_pref = _safe_map_get(item, "package_prefix", None)
        if not isinstance(raw_pref, str):
            continue
        pref = raw_pref.strip().lower().strip(".")
        if not pref or "." not in pref:
            continue
        pref_dot = f"{pref}."
        is_blocked = (
            _safe_map_get(item, "isolation_action", None) != "review_pending_official_diff"
            or any(pref_dot.startswith(sdk) for sdk in sdk_prefixes)
            or bool(brand_tokens and (set(pref.split(".")) & brand_tokens))
        )
        if is_blocked:
            if pref not in blocked:
                blocked.append(pref)
            continue
        if pref not in allowed:
            allowed.append(pref)
    return tuple(allowed), tuple(blocked), frozenset(brand_tokens)


def _evidence_matches_isolated_prefixes(
    ev: object,
    isolated_rules: tuple[tuple[str, ...], tuple[str, ...], frozenset[str]],
) -> bool:
    allowed_prefixes, blocked_prefixes, brand_tokens = isolated_rules
    if not allowed_prefixes or ev is None:
        return False
    if not _evidence_item_is_direct(ev):
        return False
    raw_source = ev.get("source") if isinstance(ev, dict) else _safe_field(ev, "source", None)
    if not isinstance(raw_source, str) or not raw_source.strip():
        return False
    if raw_source.strip().casefold() in _RD6_NON_ADMITTED_ISOLATED_SOURCES:
        return False
    raw_scope = ev.get("scope") if isinstance(ev, dict) else _safe_field(ev, "scope", None)
    if _strict_scope_str(raw_scope) != "case_evidence":
        return False
    if _safe_has_field(ev, "provenance"):
        if not isinstance(_safe_field(ev, "provenance", None), Mapping):
            return False
    if _safe_has_field(ev, "locator"):
        if not isinstance(_safe_field(ev, "locator", None), Mapping):
            return False
    for field_name, blocked_set in (
        ("structure_status", _ADMISSION_WEAK_STRUCTURE),
        ("reference_status", _ADMISSION_WEAK_REFERENCE),
        ("reachability", _ADMISSION_UNREACHABLE),
    ):
        if _safe_has_field(ev, field_name):
            sval = _safe_field(ev, field_name, None)
            if not isinstance(sval, str) or sval in blocked_set:
                return False
    if _safe_has_field(ev, "suspicions"):
        susp = _safe_field(ev, "suspicions", None)
        if susp is None or susp == "":
            pass
        elif isinstance(susp, list):
            if len(susp) > 0:
                return False
        else:
            return False

    locator = ev.get("locator") if isinstance(ev, dict) else _safe_field(ev, "locator", None)
    raw_desc = _safe_map_get(locator, "class_descriptor", None) if isinstance(locator, Mapping) else None
    raw_loc = ev.get("location") if isinstance(ev, dict) else _safe_field(ev, "location", None)
    coord = raw_desc if isinstance(raw_desc, str) and raw_desc.strip() else raw_loc
    norm = _normalize_java_coord(coord)
    if not norm:
        return False
    norm_dot = f"{norm}."
    if any(norm_dot.startswith(sdk) for sdk in _all_rd6_sdk_prefixes()):
        return False
    if brand_tokens and (set(norm.split(".")) & brand_tokens):
        return False
    best_allowed = max(
        (len(pref) for pref in allowed_prefixes if norm == pref or norm.startswith(f"{pref}.")),
        default=-1,
    )
    if best_allowed < 0:
        return False
    best_blocked = max(
        (len(pref) for pref in blocked_prefixes if norm == pref or norm.startswith(f"{pref}.")),
        default=-1,
    )
    return best_allowed > best_blocked


def _extract_repack_verdict(raw_repack: object) -> str:
    if isinstance(raw_repack, Mapping):
        verdict = _safe_field(raw_repack, "verdict", None)
    elif isinstance(raw_repack, str):
        verdict = raw_repack
    else:
        verdict = _safe_field(raw_repack, "verdict", None)
    if isinstance(verdict, str):
        norm = verdict.strip().lower()
        if norm in {"self_built", "repack_suspected", "unknown"}:
            return norm
    return "unknown"


def _build_signal_fields(
    report_or_view: Any,
    *,
    repack_identity: Any = None,
    is_hardened: bool | None = None,
    runtime_c2_confirmed: bool | None = None,
    implant_attributed: bool | None = None,
    collect_attribution: bool = False,
) -> dict[str, Any]:
    """Build bounded normalized signal fields from Report or _SignalView."""
    hardened_override = (
        _require_override_bool(is_hardened, "is_hardened") if is_hardened is not None else None
    )
    rt_c2_override = (
        _require_override_bool(runtime_c2_confirmed, "runtime_c2_confirmed")
        if runtime_c2_confirmed is not None
        else None
    )
    implant_override = (
        _require_override_bool(implant_attributed, "implant_attributed")
        if implant_attributed is not None
        else None
    )

    fields: dict[str, Any] = {
        "perms": set(),
        "path_mask": 0,
        "direct_path_mask": 0,
        "corpus": "",
        "direct_corpus": "",
        "sdks_text": "",
        "payment_kw_text": "",
        "contact_kinds": set(),
        "crypto_present": False,
        "c2_present": False,
        "runtime_c2_confirmed": False,
        "implant_attributed": False,
        "repack_verdict": "unknown",
        "is_hardened": False,
        "corpus_provenance_verified": True,
    }

    if report_or_view is not None and not isinstance(
        report_or_view, (str, bytes, int, float, bool, list, tuple, set)
    ):
        has_report_fields = any(
            _safe_field(report_or_view, k, None) is not None for k in _REPORT_DISCRIMINATOR_KEYS
        )
        is_view_like = (not has_report_fields) and any(
            _safe_field(report_or_view, k, None) is not None for k in _VIEW_DISCRIMINATOR_KEYS
        )

        if is_view_like:
            perms = {
                p.rsplit(".", 1)[-1].upper()
                for p in _as_str_list(
                    _safe_field(report_or_view, "perms", []),
                    max_items=MAX_PERMISSIONS,
                    max_item_chars=128,
                )
            }
            paths_raw = _safe_field(report_or_view, "paths_text", "")
            corpus_raw = _safe_field(report_or_view, "corpus", "")
            sdks_raw = _safe_field(report_or_view, "sdks_text", "")
            pay_raw = _safe_field(report_or_view, "payment_kw_text", "")
            contact_raw = _safe_field(report_or_view, "contact_kinds", [])
            if isinstance(contact_raw, Mapping):
                safe_contacts = _safe_dict(contact_raw, max_items=MAX_CONTACTS)
                contact_kinds = {
                    k.strip().lower()
                    for k, v in safe_contacts.items()
                    if isinstance(k, str) and k.strip() and _truthy_count(v)
                }
            else:
                contact_kinds = {
                    k.lower()
                    for k in _as_str_list(contact_raw, max_items=MAX_CONTACTS, max_item_chars=64)
                }
            repack_src = _safe_field(report_or_view, "repack_identity", None)
            if repack_src is None:
                repack_src = _safe_field(report_or_view, "repack_verdict", None)
            repack_verdict_view = (
                "repack_suspected"
                if (repack_src is None and repack_identity is None)
                else _extract_repack_verdict(repack_src)
            )
            hardened_flag = _safe_bool(_safe_field(report_or_view, "is_hardened", False)) or (
                _safe_packer_flag(_safe_field(report_or_view, "packer", None))
            )
            rt_c2 = _safe_bool(_safe_field(report_or_view, "runtime_c2_confirmed", False))
            c2_flag = _safe_bool(_safe_field(report_or_view, "c2_present", False)) or rt_c2
            paths_lower = (
                _extract_paths_from_view_text(paths_raw) if isinstance(paths_raw, str) else ""
            )
            corpus_clean = (
                _strip_anti_fraud_warning_clauses(
                    _strip_prior_classifier_corpus(corpus_raw[:MAX_CORPUS_CHARS])
                ).lower()
                if isinstance(corpus_raw, str)
                else ""
            )
            view_path_mask = _scan_path_mask(paths_lower)
            fields = {
                "perms": perms,
                "path_mask": view_path_mask,
                "direct_path_mask": view_path_mask,
                "corpus": corpus_clean,
                "direct_corpus": corpus_clean,
                "sdks_text": sdks_raw[:MAX_SDKS_CHARS].lower() if isinstance(sdks_raw, str) else "",
                "payment_kw_text": pay_raw[:MAX_PAY_KW_CHARS].lower()
                if isinstance(pay_raw, str)
                else "",
                "contact_kinds": contact_kinds,
                "crypto_present": _safe_bool(_safe_field(report_or_view, "crypto_present", False)),
                "c2_present": c2_flag,
                "runtime_c2_confirmed": rt_c2,
                "implant_attributed": False,
                "repack_verdict": repack_verdict_view,
                "is_hardened": hardened_flag,
                "corpus_provenance_verified": False,
            }
        else:
            raw_meta = _safe_field(report_or_view, "meta", None)
            raw_endpoints_obj = _safe_field(report_or_view, "endpoints", None)
            endpoints = _safe_iter(raw_endpoints_obj, max_items=MAX_ENDPOINTS)
            findings = _safe_iter(_safe_field(report_or_view, "findings", None), max_items=MAX_FINDINGS)
            leads = _safe_iter(_safe_field(report_or_view, "leads", None), max_items=MAX_LEADS)

            perms_set: set[str] = set()
            for short in _as_str_list(
                _safe_map_get(raw_meta, "dangerous_matched"),
                max_items=MAX_PERMISSIONS,
                max_item_chars=128,
            ):
                perms_set.add(short.upper())
            for full in _as_str_list(
                _safe_map_get(raw_meta, "permissions"),
                max_items=MAX_PERMISSIONS,
                max_item_chars=128,
            ):
                short = full.rsplit(".", 1)[-1]
                if short:
                    perms_set.add(short.upper())

            ep_path_parts: list[str] = []
            direct_ep_path_parts: list[str] = []
            ep_corpus_parts: list[str] = []
            direct_ep_corpus_parts: list[str] = []
            ep_corpus_meta: list[tuple[tuple[str, ...], bool]] = []
            ep_trunc_counts: dict[str, dict[str, int]] = {}
            attr_path_items: list[tuple[tuple[str, ...], str]] = []
            attr_ep_corpus_items: list[tuple[tuple[str, ...], str]] = []
            attr_corpus_items: list[tuple[tuple[str, ...], str]] = []
            attr_c2_items: list[tuple[tuple[str, ...], bool, bool]] = []
            rem_paths = MAX_PATHS_CHARS
            rem_direct_paths = MAX_PATHS_CHARS
            rem_ep_c_init = MAX_ENDPOINT_CORPUS_CHARS
            rem_direct_ep_c_init = MAX_ENDPOINT_CORPUS_CHARS

            def _ep_bucket(src: str) -> dict[str, int]:
                return ep_trunc_counts.setdefault(
                    src, {"total": 0, "included": 0, "truncated": 0, "dropped": 0}
                )

            for ep in endpoints:
                val = ep.get("value") if isinstance(ep, dict) else _safe_field(ep, "value", None)
                if isinstance(val, str) and val:
                    is_direct_ep = _endpoint_is_direct(ep)
                    ep_srcs: tuple[str, ...] = () if is_direct_ep else _endpoint_derived_sources(ep)
                    path_only = (
                        _extract_url_path_bounded(val, MAX_ENDPOINT_CHARS)
                        if (rem_paths > 0 or (is_direct_ep and rem_direct_paths > 0))
                        else ""
                    )
                    if path_only:
                        if rem_paths > 0:
                            bounded = _truncate_path_at_segment_boundary(path_only, rem_paths)
                            if bounded:
                                ep_path_parts.append(bounded)
                                if collect_attribution:
                                    attr_path_items.append((ep_srcs, bounded))
                                rem_paths -= len(bounded) + 1
                        if is_direct_ep and rem_direct_paths > 0:
                            bounded_d = _truncate_path_at_segment_boundary(
                                path_only, rem_direct_paths
                            )
                            if bounded_d:
                                direct_ep_path_parts.append(bounded_d)
                                rem_direct_paths -= len(bounded_d) + 1
                    ep_clean = (
                        _strip_anti_fraud_warning_clauses(val[:MAX_ENDPOINT_CHARS])
                        if (
                            rem_ep_c_init > 0
                            or (is_direct_ep and rem_direct_ep_c_init > 0)
                            or bool(ep_srcs)
                        )
                        else ""
                    )
                    if ep_clean:
                        if rem_ep_c_init > 0:
                            ep_piece = ep_clean[:rem_ep_c_init]
                            ep_corpus_parts.append(ep_piece)
                            cut1_trunc = (len(val) > MAX_ENDPOINT_CHARS) or (
                                len(ep_piece) < len(ep_clean)
                            )
                            ep_corpus_meta.append((ep_srcs, cut1_trunc))
                            if collect_attribution:
                                attr_ep_corpus_items.append((ep_srcs, ep_piece))
                            rem_ep_c_init -= len(ep_clean) + 1
                        elif ep_srcs:
                            for src in ep_srcs:
                                bucket = _ep_bucket(src)
                                bucket["total"] += 1
                                bucket["dropped"] += 1
                        if is_direct_ep and rem_direct_ep_c_init > 0:
                            direct_ep_corpus_parts.append(ep_clean[:rem_direct_ep_c_init])
                            rem_direct_ep_c_init -= len(ep_clean) + 1
            if isinstance(raw_endpoints_obj, (list, tuple)) and len(raw_endpoints_obj) > MAX_ENDPOINTS:
                overflow_cap = MAX_ENDPOINTS + 4096
                for overflow_ep in raw_endpoints_obj[MAX_ENDPOINTS:overflow_cap]:
                    ov_val = (
                        overflow_ep.get("value")
                        if isinstance(overflow_ep, dict)
                        else _safe_field(overflow_ep, "value", None)
                    )
                    if not isinstance(ov_val, str) or not ov_val or _endpoint_is_direct(overflow_ep):
                        continue
                    for src in _endpoint_derived_sources(overflow_ep):
                        bucket = _ep_bucket(src)
                        bucket["total"] += 1
                        bucket["dropped"] += 1
                        bucket["list_cap_dropped"] = bucket.get("list_cap_dropped", 0) + 1
            paths_lower = " ".join(ep_path_parts).lower() if ep_path_parts else ""
            path_mask = _scan_path_mask(paths_lower)
            direct_paths_lower = (
                " ".join(direct_ep_path_parts).lower() if direct_ep_path_parts else ""
            )
            direct_path_mask = _scan_path_mask(direct_paths_lower)

            corpus_parts: list[str] = []
            direct_corpus_parts: list[str] = []
            rem_corpus = MAX_CORPUS_CHARS
            rem_direct_corpus = MAX_CORPUS_CHARS
            for finding in findings:
                f_title = (
                    finding.get("title")
                    if isinstance(finding, dict)
                    else _safe_field(finding, "title", None)
                )
                f_desc = (
                    finding.get("description")
                    if isinstance(finding, dict)
                    else _safe_field(finding, "description", None)
                )
                f_refs = (
                    finding.get("evidences")
                    if isinstance(finding, dict)
                    else _safe_field(finding, "evidences", None)
                )
                is_direct_finding = _refs_are_direct(f_refs)
                f_srcs: tuple[str, ...] = (
                    ()
                    if (not collect_attribution or is_direct_finding)
                    else _refs_derived_sources(f_refs)
                )
                skip_desc = False
                if isinstance(f_title, str) and f_title:
                    title_raw = f_title[:MAX_ITEM_CHARS]
                    title_clean = _strip_anti_fraud_warning_clauses(title_raw)
                    if not title_clean and _RE_ANTI_FRAUD_MARKER.search(title_raw) is not None:
                        skip_desc = True
                    elif title_clean:
                        if rem_corpus > 0:
                            chunk = title_clean[:rem_corpus]
                            corpus_parts.append(chunk)
                            if collect_attribution:
                                attr_corpus_items.append((f_srcs, chunk))
                            rem_corpus -= len(chunk) + 1
                        if is_direct_finding and rem_direct_corpus > 0:
                            d_chunk = title_clean[:rem_direct_corpus]
                            direct_corpus_parts.append(d_chunk)
                            rem_direct_corpus -= len(d_chunk) + 1
                        if rem_corpus <= 0 and rem_direct_corpus <= 0:
                            break
                if (not skip_desc) and isinstance(f_desc, str) and f_desc:
                    desc_clean = _strip_anti_fraud_warning_clauses(f_desc[:MAX_ITEM_CHARS])
                    if desc_clean:
                        if rem_corpus > 0:
                            chunk = desc_clean[:rem_corpus]
                            corpus_parts.append(chunk)
                            if collect_attribution:
                                attr_corpus_items.append((f_srcs, chunk))
                            rem_corpus -= len(chunk) + 1
                        if is_direct_finding and rem_direct_corpus > 0:
                            d_chunk = desc_clean[:rem_direct_corpus]
                            direct_corpus_parts.append(d_chunk)
                            rem_direct_corpus -= len(d_chunk) + 1
                        if rem_corpus <= 0 and rem_direct_corpus <= 0:
                            break

            c2_present = False
            rt_c2_present = False
            rt_implant_attr = False
            repack_obj_eff = (
                repack_identity
                if repack_identity is not None
                else _safe_map_get(raw_meta, "repack_identity")
            )
            repack_verdict_eff = _extract_repack_verdict(repack_obj_eff)
            repack_obj_for_prefixes = (
                repack_identity
                if isinstance(repack_identity, Mapping)
                else _safe_map_get(raw_meta, "repack_identity")
            )
            isolated_rules = (
                _extract_rd8_isolated_prefixes(repack_obj_for_prefixes, raw_meta)
                if repack_verdict_eff == "repack_suspected"
                else ((), (), frozenset())
            )
            isolated_host_eps_by_kind: dict[str, set[str]] = {"domain": set(), "ip": set()}
            isolated_url_hosts: set[str] = set()
            if isolated_rules[0]:
                for ep in endpoints:
                    if not _endpoint_is_direct(ep):
                        continue
                    raw_kind = (
                        ep.get("kind") if isinstance(ep, dict) else _safe_field(ep, "kind", None)
                    )
                    if isinstance(raw_kind, Enum):
                        raw_kind = raw_kind.value
                    ep_kind = raw_kind.strip().lower() if isinstance(raw_kind, str) else ""
                    if ep_kind not in ("domain", "ip", "url"):
                        continue
                    ep_val_raw = (
                        ep.get("value") if isinstance(ep, dict) else _safe_field(ep, "value", None)
                    )
                    host_bare = (
                        _extract_url_host_bare(ep_val_raw)
                        if ep_kind == "url"
                        else _strip_host_port_proto(ep_val_raw)
                    )
                    if not host_bare:
                        continue
                    ep_evs = (
                        ep.get("evidences")
                        if isinstance(ep, dict)
                        else _safe_field(ep, "evidences", None)
                    )
                    if any(
                        _evidence_matches_isolated_prefixes(ev, isolated_rules)
                        for ev in _safe_iter(ep_evs, max_items=MAX_SOURCE_REFS_PER_LEAD)
                    ):
                        if ep_kind == "url":
                            isolated_url_hosts.add(host_bare)
                        else:
                            isolated_host_eps_by_kind[ep_kind].add(host_bare)
            for lead in leads:
                if _is_prior_classifier_lead(lead):
                    continue
                l_refs = (
                    lead.get("source_refs")
                    if isinstance(lead, dict)
                    else _safe_field(lead, "source_refs", None)
                )
                is_direct_lead = _refs_are_direct(l_refs)
                l_srcs: tuple[str, ...] = (
                    ()
                    if (not collect_attribution or is_direct_lead)
                    else _refs_derived_sources(l_refs)
                )
                if rem_corpus > 0 or rem_direct_corpus > 0:
                    l_val = (
                        lead.get("value")
                        if isinstance(lead, dict)
                        else _safe_field(lead, "value", None)
                    )
                    l_notes = (
                        lead.get("notes")
                        if isinstance(lead, dict)
                        else _safe_field(lead, "notes", None)
                    )
                    skip_notes = False
                    if isinstance(l_val, str) and l_val:
                        val_raw = l_val[:MAX_ITEM_CHARS]
                        val_clean = _strip_anti_fraud_warning_clauses(val_raw)
                        if not val_clean and _RE_ANTI_FRAUD_MARKER.search(val_raw) is not None:
                            skip_notes = True
                        elif val_clean:
                            if rem_corpus > 0:
                                chunk = val_clean[:rem_corpus]
                                corpus_parts.append(chunk)
                                if collect_attribution:
                                    attr_corpus_items.append((l_srcs, chunk))
                                rem_corpus -= len(chunk) + 1
                            if is_direct_lead and rem_direct_corpus > 0:
                                d_chunk = val_clean[:rem_direct_corpus]
                                direct_corpus_parts.append(d_chunk)
                                rem_direct_corpus -= len(d_chunk) + 1
                    if (
                        (not skip_notes)
                        and (rem_corpus > 0 or (is_direct_lead and rem_direct_corpus > 0))
                        and isinstance(l_notes, str)
                        and l_notes
                    ):
                        notes_clean = _strip_anti_fraud_warning_clauses(l_notes[:MAX_ITEM_CHARS])
                        if notes_clean:
                            if rem_corpus > 0:
                                chunk = notes_clean[:rem_corpus]
                                corpus_parts.append(chunk)
                                if collect_attribution:
                                    attr_corpus_items.append((l_srcs, chunk))
                                rem_corpus -= len(chunk) + 1
                            if is_direct_lead and rem_direct_corpus > 0:
                                d_chunk = notes_clean[:rem_direct_corpus]
                                direct_corpus_parts.append(d_chunk)
                                rem_direct_corpus -= len(d_chunk) + 1
                if collect_attribution or not (rt_c2_present and rt_implant_attr):
                    if _lead_is_c2(lead):
                        c2_present = True
                        has_rt, has_imp = _lead_runtime_c2_status(lead)
                        if has_rt and not has_imp and isolated_rules[0]:
                            if any(
                                _evidence_matches_isolated_prefixes(ev, isolated_rules)
                                for ev in _safe_iter(l_refs, max_items=MAX_SOURCE_REFS_PER_LEAD)
                            ):
                                has_imp = True
                            else:
                                lead_val_raw = (
                                    lead.get("value")
                                    if isinstance(lead, dict)
                                    else _safe_field(lead, "value", None)
                                )
                                raw_lcat = (
                                    lead.get("category")
                                    if isinstance(lead, dict)
                                    else _safe_field(lead, "category", None)
                                )
                                if isinstance(raw_lcat, Enum):
                                    raw_lcat = raw_lcat.value
                                lcat = raw_lcat.strip().lower() if isinstance(raw_lcat, str) else ""
                                lead_bare = _strip_host_port_proto(lead_val_raw)
                                if lead_bare and (
                                    lead_bare in isolated_host_eps_by_kind.get(lcat, set())
                                    or lead_bare in isolated_url_hosts
                                ):
                                    has_imp = True
                        if has_rt:
                            rt_c2_present = True
                        if has_imp:
                            rt_implant_attr = True
                        if collect_attribution:
                            attr_c2_items.append((l_srcs, has_rt, has_imp))

            payment_kws = _as_str_list(
                _safe_map_get(raw_meta, "payment_keywords"),
                max_items=MAX_PAYMENT_KEYWORDS,
                max_item_chars=128,
            )
            for kw in payment_kws:
                if rem_corpus > 0:
                    chunk = kw[: min(128, rem_corpus)]
                    corpus_parts.append(chunk)
                    if collect_attribution:
                        attr_corpus_items.append(((), chunk))
                    rem_corpus -= len(chunk) + 1
                if rem_direct_corpus > 0:
                    d_chunk = kw[: min(128, rem_direct_corpus)]
                    direct_corpus_parts.append(d_chunk)
                    rem_direct_corpus -= len(d_chunk) + 1
                if rem_corpus <= 0 and rem_direct_corpus <= 0:
                    break

            version_name_raw = _safe_map_get(raw_meta, "version_name")
            uni_app_name_raw = _safe_map_get(raw_meta, "uni_app_name")
            n_before_ver = len(corpus_parts)
            rem_corpus = _append_bounded(corpus_parts, rem_corpus, version_name_raw, 256)
            if collect_attribution and len(corpus_parts) > n_before_ver:
                attr_corpus_items.append(((), corpus_parts[-1]))
            rem_direct_corpus = _append_bounded(
                direct_corpus_parts, rem_direct_corpus, version_name_raw, 256
            )
            n_before_uni = len(corpus_parts)
            rem_corpus = _append_bounded(corpus_parts, rem_corpus, uni_app_name_raw, 256)
            if collect_attribution and len(corpus_parts) > n_before_uni:
                attr_corpus_items.append(((), corpus_parts[-1]))
            rem_direct_corpus = _append_bounded(
                direct_corpus_parts, rem_direct_corpus, uni_app_name_raw, 256
            )

            rem_ep_c = min(MAX_ENDPOINT_CORPUS_CHARS, rem_corpus)
            for ep_idx, ep_val in enumerate(ep_corpus_parts):
                ep_srcs_i, cut1_trunc = ep_corpus_meta[ep_idx]
                if rem_ep_c <= 0:
                    for rem_srcs, _ in ep_corpus_meta[ep_idx:]:
                        for src in rem_srcs:
                            bucket = _ep_bucket(src)
                            bucket["total"] += 1
                            bucket["dropped"] += 1
                    break
                chunk = ep_val[: min(MAX_ENDPOINT_CHARS, rem_ep_c)]
                corpus_parts.append(chunk)
                if collect_attribution:
                    attr_corpus_items.append((attr_ep_corpus_items[ep_idx][0], chunk))
                if ep_srcs_i:
                    was_trunc = cut1_trunc or (len(chunk) < len(ep_val))
                    for src in ep_srcs_i:
                        bucket = _ep_bucket(src)
                        bucket["total"] += 1
                        if was_trunc:
                            bucket["truncated"] += 1
                        else:
                            bucket["included"] += 1
                used = len(chunk) + 1
                rem_ep_c -= used
                rem_corpus -= used

            rem_direct_ep_c = min(MAX_ENDPOINT_CORPUS_CHARS, rem_direct_corpus)
            for ep_val in direct_ep_corpus_parts:
                if rem_direct_ep_c <= 0:
                    break
                d_chunk = ep_val[: min(MAX_ENDPOINT_CHARS, rem_direct_ep_c)]
                direct_corpus_parts.append(d_chunk)
                used_d = len(d_chunk) + 1
                rem_direct_ep_c -= used_d
                rem_direct_corpus -= used_d

            derived_truncation: dict[str, Any] = {}
            ep_trunc_reported = {
                src: counts
                for src, counts in ep_trunc_counts.items()
                if counts["truncated"] > 0 or counts["dropped"] > 0
            }
            if ep_trunc_reported:
                derived_truncation["endpoints"] = ep_trunc_reported

            def _ingest_derived_candidates(raw_list: object, src_key: str) -> None:
                nonlocal rem_corpus
                if not isinstance(raw_list, (list, tuple)):
                    return
                valid_idx = 0
                total = 0
                included = 0
                truncated = 0
                dropped = 0
                scan_cap = MAX_ENDPOINTS
                for seen_idx, raw_item in enumerate(raw_list):
                    if seen_idx >= scan_cap:
                        excess = len(raw_list) - scan_cap
                        if excess > 0:
                            total += excess
                            dropped += excess
                        break
                    if not isinstance(raw_item, str):
                        continue
                    stripped = raw_item.strip()
                    if not stripped:
                        continue
                    valid_idx += 1
                    raw_cut = len(stripped) > MAX_ITEM_CHARS
                    raw_head = stripped[:MAX_ITEM_CHARS]
                    # Drop the entire derived candidate string only when an explicit anti-fraud
                    # educational context marker appears (e.g. "反诈科普。无障碍静默劫持权限案例"),
                    # while keeping clause-level stripping for generic words like "提醒"
                    # (e.g. "无障碍静默劫持。断开时提醒").
                    if _RE_EXPLICIT_ANTI_FRAUD_CONTEXT.search(raw_head) is not None:
                        continue
                    cleaned = _strip_anti_fraud_warning_clauses(raw_head)
                    if not cleaned:
                        continue
                    total += 1
                    if valid_idx > 128 or rem_corpus <= 0:
                        dropped += 1
                        continue
                    chunk = cleaned[: min(128, rem_corpus)]
                    corpus_parts.append(chunk)
                    if collect_attribution:
                        attr_corpus_items.append(((src_key,), chunk))
                    rem_corpus -= len(chunk) + 1
                    if raw_cut or len(chunk) < len(cleaned):
                        truncated += 1
                    else:
                        included += 1
                if truncated > 0 or dropped > 0:
                    derived_truncation[src_key] = {
                        "total": total,
                        "included": included,
                        "truncated": truncated,
                        "dropped": dropped,
                    }

            hermes_candidates = usable_hermes_feature_candidates(_safe_map_get(raw_meta, "hermes_analysis"))
            if hermes_candidates:
                _ingest_derived_candidates(hermes_candidates, "derived-hermes")

            flutter_meta = _safe_map_get(raw_meta, "flutter_analysis")
            if (
                isinstance(flutter_meta, dict)
                and flutter_meta.get("status") in ("ok", "partial")
                and _is_admitted_flag(flutter_meta.get("admitted"))
            ):
                _ingest_derived_candidates(flutter_meta.get("business_terms"), "derived-native")

            corpus = " ".join(corpus_parts).lower()
            direct_corpus = " ".join(direct_corpus_parts).lower()
            sdks_list = _as_str_list(
                _safe_map_get(raw_meta, "sdks"), max_items=MAX_SDKS, max_item_chars=128
            )
            sdks_text = " ".join(sdks_list)[:MAX_SDKS_CHARS].lower()
            payment_kw_text = " ".join(payment_kws)[:MAX_PAY_KW_CHARS].lower()

            contact_kinds_set: set[str] = set()
            for k, v in _safe_dict(_safe_map_get(raw_meta, "contacts"), max_items=MAX_CONTACTS).items():
                if isinstance(k, str) and k.strip() and _truthy_count(v):
                    contact_kinds_set.add(k.strip().lower())

            crypto_present = bool(
                _as_str_list(
                    _safe_map_get(raw_meta, "crypto_addresses"),
                    max_items=32,
                    max_item_chars=128,
                )
            )
            repack_verdict = _extract_repack_verdict(_safe_map_get(raw_meta, "repack_identity"))
            hardened_flag = _safe_bool(_safe_map_get(raw_meta, "is_hardened")) or (
                _safe_packer_flag(_safe_map_get(raw_meta, "packer"))
            )

            fields = {
                "perms": perms_set,
                "path_mask": path_mask,
                "direct_path_mask": direct_path_mask,
                "corpus": corpus,
                "direct_corpus": direct_corpus,
                "sdks_text": sdks_text,
                "payment_kw_text": payment_kw_text,
                "contact_kinds": contact_kinds_set,
                "crypto_present": crypto_present,
                "c2_present": c2_present,
                "runtime_c2_confirmed": rt_c2_present,
                "implant_attributed": rt_implant_attr,
                "repack_verdict": repack_verdict,
                "is_hardened": hardened_flag,
                "corpus_provenance_verified": True,
                "derived_corpus_truncation": derived_truncation,
            }
            if collect_attribution:
                fields["_attr_path_items"] = attr_path_items
                fields["_attr_corpus_items"] = attr_corpus_items
                fields["_attr_c2_items"] = attr_c2_items

    if repack_identity is not None:
        fields["repack_verdict"] = _extract_repack_verdict(repack_identity)
    if hardened_override is not None:
        fields["is_hardened"] = hardened_override
    if rt_c2_override is not None:
        fields["runtime_c2_confirmed"] = rt_c2_override
        if rt_c2_override:
            fields["c2_present"] = True
    if implant_override is not None:
        fields["implant_attributed"] = implant_override

    return fields


def _score_signal_fields(fields: dict[str, Any]) -> list[int]:
    """Compute ordered binary signal feature vector ``x in {0, 1}^D`` from normalized fields."""
    perms: set[str] = fields["perms"]
    path_mask: int = fields["path_mask"]
    corpus: str = fields["corpus"]
    sdks: str = fields["sdks_text"]
    pay_kw: str = fields["payment_kw_text"]
    contacts: set[str] = fields["contact_kinds"]
    repack_verdict: str = fields["repack_verdict"]

    allow_corpus_guard_unlock = bool(
        fields["corpus_provenance_verified"] or repack_verdict != "repack_suspected"
    )

    perm_acc = bool(perms & _PERM_ACCESSIBILITY_RAT)
    perm_mp = bool(perms & _PERM_MEDIA_PROJECTION)
    sms_stealer_combo = ("READ_SMS" in perms and "RECEIVE_SMS" in perms) or (
        "SEND_SMS" in perms and "RECEIVE_SMS" in perms
    )
    guard_corpus: str = (
        fields["direct_corpus"] if repack_verdict == "repack_suspected" else corpus
    )
    guard_path_mask: int = (
        fields["direct_path_mask"] if repack_verdict == "repack_suspected" else path_mask
    )
    has_path_rat = bool(guard_path_mask & _PATH_BIT_RAT)
    has_path_sms_exfil = bool(guard_path_mask & _PATH_BIT_SMS_EXFIL)
    has_text_rat = _contains_any(guard_corpus, _TEXT_RAT_CONTROL_TOKENS)
    has_text_sms_trojan = allow_corpus_guard_unlock and _contains_any(
        guard_corpus, _TEXT_SMS_TROJAN_TOKENS
    )
    has_text_blackmail = allow_corpus_guard_unlock and _contains_any(
        guard_corpus, _TEXT_BLACKMAIL_TOKENS
    )
    sms_stealer_exfil_combo = sms_stealer_combo and (
        has_text_sms_trojan or has_path_sms_exfil or bool(fields["implant_attributed"])
    )
    rat_stealth_combo = perm_acc and (
        has_path_rat or (allow_corpus_guard_unlock and has_text_rat)
    )
    corroborated_implant_c2 = bool(fields["runtime_c2_confirmed"]) and bool(fields["implant_attributed"])

    return [
        # Commercial SDK features (0..6)
        1 if _contains_any(sdks, _SDK_AGORA_TOKENS) else 0,
        1 if _contains_any(sdks, _SDK_TRTC_TOKENS) else 0,
        1 if _contains_any(sdks, _SDK_ZEGO_TOKENS) else 0,
        1 if _contains_any(sdks, _SDK_ALIPAY_TOKENS) else 0,
        1 if _contains_any(sdks, _SDK_WECHAT_TOKENS) else 0,
        1 if _contains_any(sdks, _SDK_PUSH_TOKENS) else 0,
        1 if _contains_any(sdks, _SDK_UI_STACK_TOKENS) else 0,
        # Benign host permission features (7..9)
        1 if "CAMERA" in perms else 0,
        1 if "RECORD_AUDIO" in perms else 0,
        1 if "READ_CONTACTS" in perms else 0,
        # Strictly corroborated / high-specificity guard-unlock features (10..15)
        1 if corroborated_implant_c2 else 0,
        1 if sms_stealer_exfil_combo else 0,
        1 if rat_stealth_combo else 0,
        1 if has_text_sms_trojan else 0,
        1 if has_path_rat else 0,
        1 if has_text_blackmail else 0,
        # Regular candidate / dual-use risk features (16..25)
        1 if fields["c2_present"] else 0,
        1 if fields["runtime_c2_confirmed"] else 0,
        1 if fields["crypto_present"] else 0,
        1 if ("telegram" in contacts or "telegram_bot" in contacts) else 0,
        1 if sms_stealer_combo else 0,
        1 if bool(perms & _PERM_SMS_READ_RECEIVE) else 0,
        1 if bool(perms & _PERM_SEND_SMS_CALL_LOG) else 0,
        1 if perm_acc else 0,
        1 if perm_mp else 0,
        1 if has_text_rat else 0,
        # Context / structural metadata features (26..28)
        1 if repack_verdict == "repack_suspected" else 0,
        1 if repack_verdict == "self_built" else 0,
        1 if fields["is_hardened"] else 0,
        # Domain endpoint path features with exact path-segment boundaries (29..36)
        1 if (path_mask & _PATH_BIT_TASK_REBATE) else 0,
        1 if (path_mask & _PATH_BIT_INVEST_TRADE) else 0,
        1 if (path_mask & _PATH_BIT_GAMBLING_BET) else 0,
        1 if (path_mask & _PATH_BIT_IMPERSONATION_CS) else 0,
        1 if (path_mask & _PATH_BIT_VIDEO_RTC) else 0,
        1 if (path_mask & _PATH_BIT_RUNNER_PAY) else 0,
        1 if (path_mask & _PATH_BIT_LOAN_CREDIT) else 0,
        1 if (path_mask & _PATH_BIT_CONTACTS_UPLOAD) else 0,
        # Domain corpus / payment keyword / contact features (37..46)
        1 if _contains_any(corpus, _TEXT_TASK_REBATE_TOKENS) else 0,
        1 if _contains_any(corpus, _TEXT_INVEST_FINANCE_TOKENS) else 0,
        1 if _contains_any(corpus, _TEXT_GAMBLING_BET_TOKENS) else 0,
        1 if _contains_any(corpus, _TEXT_IMPERSONATION_TOKENS) else 0,
        1 if _contains_any(corpus, _TEXT_VIDEO_SOCIAL_TOKENS) else 0,
        1 if _contains_any(corpus, _TEXT_RUNNER_PAY_TOKENS) else 0,
        1 if _contains_any(corpus, _TEXT_LOAN_CREDIT_TOKENS) else 0,
        1 if _contains_any(pay_kw, _PAY_KW_FOURTH_CRYPTO_TOKENS) else 0,
        1 if _contains_any(pay_kw, _PAY_KW_REBATE_TOKENS) else 0,
        1 if ("qq" in contacts or "wechat" in contacts) else 0,
    ]


def extract_signal_features_with_receipts(
    report_or_view: Any,
    *,
    repack_identity: Any = None,
    is_hardened: bool | None = None,
    runtime_c2_confirmed: bool | None = None,
    implant_attributed: bool | None = None,
) -> tuple[list[int], dict[str, Any]]:
    """Extract ordered binary feature vector plus per-source derived corpus truncation receipts."""
    fields = _build_signal_fields(
        report_or_view,
        repack_identity=repack_identity,
        is_hardened=is_hardened,
        runtime_c2_confirmed=runtime_c2_confirmed,
        implant_attributed=implant_attributed,
    )
    trunc = fields.get("derived_corpus_truncation")
    receipts: dict[str, Any] = dict(trunc) if isinstance(trunc, dict) else {}
    return _score_signal_fields(fields), receipts


def extract_signal_features(
    report_or_view: Any,
    *,
    repack_identity: Any = None,
    is_hardened: bool | None = None,
    runtime_c2_confirmed: bool | None = None,
    implant_attributed: bool | None = None,
) -> list[int]:
    """Extract ordered binary signal feature vector ``x in {0, 1}^D``."""
    fields = _build_signal_fields(
        report_or_view,
        repack_identity=repack_identity,
        is_hardened=is_hardened,
        runtime_c2_confirmed=runtime_c2_confirmed,
        implant_attributed=implant_attributed,
    )
    return _score_signal_fields(fields)


def collect_contributing_derived_sources(
    report: Any,
    *,
    matched_signals: Sequence[str] | None = None,
    direct_features: Sequence[int] | None = None,
) -> list[str]:
    """Return derived sources whose actually retained (post-truncation) fragments contributed to RD6."""
    fields = _build_signal_fields(report, collect_attribution=True)
    attr_path_items: list[tuple[tuple[str, ...], str]] = fields.get("_attr_path_items") or []
    attr_corpus_items: list[tuple[tuple[str, ...], str]] = fields.get("_attr_corpus_items") or []
    attr_c2_items: list[tuple[tuple[str, ...], bool, bool]] = fields.get("_attr_c2_items") or []
    if not attr_path_items and not attr_corpus_items and not attr_c2_items:
        return []

    candidate_sources: list[str] = []
    seen_candidates: set[str] = set()
    for srcs, _ in attr_path_items:
        for src in srcs:
            if src not in seen_candidates:
                seen_candidates.add(src)
                candidate_sources.append(src)
    for srcs, _ in attr_corpus_items:
        for src in srcs:
            if src not in seen_candidates:
                seen_candidates.add(src)
                candidate_sources.append(src)
    for srcs, _, _ in attr_c2_items:
        for src in srcs:
            if src not in seen_candidates:
                seen_candidates.add(src)
                candidate_sources.append(src)
    if not candidate_sources:
        return []

    def _filtered_vec(keep_srcs: Any) -> list[int]:
        kept_paths = " ".join(chunk for srcs, chunk in attr_path_items if keep_srcs(srcs)).lower()
        kept_corpus = " ".join(chunk for srcs, chunk in attr_corpus_items if keep_srcs(srcs)).lower()
        kept_c2 = [item for item in attr_c2_items if keep_srcs(item[0])]
        sub_fields = dict(fields)
        sub_fields["path_mask"] = _scan_path_mask(kept_paths) if kept_paths else 0
        sub_fields["corpus"] = kept_corpus
        sub_fields["c2_present"] = bool(kept_c2)
        sub_fields["runtime_c2_confirmed"] = any(item[1] for item in kept_c2)
        sub_fields["implant_attributed"] = any(item[2] for item in kept_c2)
        return _score_signal_fields(sub_fields)

    full_vec = _score_signal_fields(fields)
    frozen_direct_vec = _filtered_vec(lambda srcs: not srcs)
    ref_direct_vec = (
        list(direct_features)
        if (direct_features is not None and len(direct_features) == len(full_vec))
        else frozen_direct_vec
    )
    diff_indices = [
        idx
        for idx in range(len(full_vec))
        if full_vec[idx] != frozen_direct_vec[idx] or full_vec[idx] != ref_direct_vec[idx]
    ]
    if not diff_indices:
        return []
    if matched_signals is not None:
        matched_set = set(matched_signals)
        matched_diff = [idx for idx in diff_indices if FEATURE_NAMES[idx] in matched_set]
        target_indices = matched_diff if matched_diff else diff_indices
    else:
        target_indices = diff_indices

    contributing: list[str] = []
    for src in candidate_sources:
        add_vec = _filtered_vec(lambda srcs, _s=src: (not srcs) or (_s in srcs))
        if any(add_vec[idx] != frozen_direct_vec[idx] for idx in target_indices):
            contributing.append(src)
            continue
        sub_vec = _filtered_vec(lambda srcs, _s=src: _s not in srcs)
        if any(sub_vec[idx] != full_vec[idx] for idx in target_indices):
            contributing.append(src)
    return contributing


def extract_signal_feature_dict(
    report_or_view: Any,
    *,
    repack_identity: Any = None,
    is_hardened: bool | None = None,
    runtime_c2_confirmed: bool | None = None,
    implant_attributed: bool | None = None,
) -> dict[str, int]:
    """Extract named binary signal feature dictionary."""
    vec = extract_signal_features(
        report_or_view,
        repack_identity=repack_identity,
        is_hardened=is_hardened,
        runtime_c2_confirmed=runtime_c2_confirmed,
        implant_attributed=implant_attributed,
    )
    return dict(zip(FEATURE_NAMES, vec, strict=True))


def repack_guard_blocks_vector(features: Sequence[int]) -> bool:
    """Return True iff repack_suspected==1 and no independent C2/stealer feature is active."""
    if len(features) != len(FEATURE_NAMES):
        return False
    if features[_REPACK_SUSPECTED_IDX] != 1:
        return False
    return features[FEATURE_INDEX["corroborated_implant_c2"]] != 1


def _coerce_binary_vector(
    features: Sequence[int] | Mapping[str, int],
    feature_names: tuple[str, ...],
) -> tuple[int, ...]:
    expected_len = len(feature_names)
    if isinstance(features, Mapping):
        for key in features:
            if key not in _FEATURE_NAME_SET:
                _fail("unknown_feature_key", f"$.features.{key}")
        vec: list[int] = []
        for name in feature_names:
            raw = features.get(name, 0)
            if isinstance(raw, bool) or not isinstance(raw, int) or raw not in (0, 1):
                _fail("binary_feature_required", f"$.features.{name}")
            vec.append(raw)
        return tuple(vec)
    if isinstance(features, (list, tuple)) and len(features) == expected_len:
        out: list[int] = []
        for idx, raw in enumerate(features):
            if isinstance(raw, bool) or not isinstance(raw, int) or raw not in (0, 1):
                _fail("binary_feature_required", f"$.features[{idx}]")
            out.append(raw)
        return tuple(out)
    _fail("feature_vector_length_mismatch", "$.features")


def _abstain_result(
    *,
    score_bp: int,
    margin_bp: int,
    runner_up_margin_bp: int,
    signals_matched: tuple[str, ...],
    reason: str,
    diagnostic_scores_bp: dict[str, int],
) -> ClassificationResult:
    return ClassificationResult(
        type=UNDETERMINED_CLASS,
        produce_investigation_lead=False,
        investigation=None,
        score_bp=score_bp,
        margin_bp=margin_bp,
        runner_up=None,
        runner_up_margin_bp=runner_up_margin_bp,
        signals_matched=signals_matched,
        reason=reason,
        top_candidate=None,
        all_scores_bp=None,
        diagnostic_scores_bp=diagnostic_scores_bp,
    )


def classify_feature_vector(
    features: Sequence[int] | Mapping[str, int],
    model: CalibratedModel,
) -> ClassificationResult:
    """Run exact int64 fixed-point calibrated classification on a binary vector."""
    vec = _coerce_binary_vector(features, model.feature_names)
    active_indices = [idx for idx, val in enumerate(vec) if val]
    matched_names = tuple(model.feature_names[idx] for idx in active_indices)

    weights = model.weights_bp
    biases = model.bias_bp
    num_classes = len(model.classes)

    scores: list[int] = [0] * num_classes
    for c_idx in range(num_classes):
        row = weights[c_idx]
        total = biases[c_idx]
        for j_idx in active_indices:
            total += row[j_idx]
        scores[c_idx] = total

    benign_score = scores[0]
    all_scores_map = {model.classes[c_idx]: scores[c_idx] for c_idx in range(num_classes)}

    best_idx = 1
    best_score = scores[1]
    second_idx = 2
    second_score = scores[2]
    if second_score > best_score:
        best_idx, second_idx = second_idx, best_idx
        best_score, second_score = second_score, best_score

    for c_idx in range(3, num_classes):
        sc = scores[c_idx]
        if sc > best_score:
            second_idx, second_score = best_idx, best_score
            best_idx, best_score = c_idx, sc
        elif sc > second_score:
            second_idx, second_score = c_idx, sc

    best_class = model.classes[best_idx]
    runner_up_class = model.classes[second_idx]
    best_margin_vs_benign = best_score - benign_score
    runner_up_margin = best_score - second_score

    # Gate 1: Mandatory repackaged host commercial-SDK guard.
    if model.repack_host_sdk_guard and vec[model.repack_suspected_idx] == 1:
        if not any(vec[indep_idx] == 1 for indep_idx in model.independent_c2_indices):
            return _abstain_result(
                score_bp=best_score,
                margin_bp=best_margin_vs_benign,
                runner_up_margin_bp=runner_up_margin,
                signals_matched=matched_names,
                reason="repack_suspected_without_independent_c2_or_stealer",
                diagnostic_scores_bp=all_scores_map,
            )

    # Gate 2: Margin above benign background logit.
    if best_margin_vs_benign < model.min_benign_margin_bp[best_idx]:
        return _abstain_result(
            score_bp=best_score,
            margin_bp=best_margin_vs_benign,
            runner_up_margin_bp=runner_up_margin,
            signals_matched=matched_names,
            reason="below_benign_margin_threshold",
            diagnostic_scores_bp=all_scores_map,
        )

    # Gate 3: Absolute calibrated score threshold.
    if best_score < model.min_score_threshold_bp[best_idx]:
        return _abstain_result(
            score_bp=best_score,
            margin_bp=best_margin_vs_benign,
            runner_up_margin_bp=runner_up_margin,
            signals_matched=matched_names,
            reason="below_min_score_threshold",
            diagnostic_scores_bp=all_scores_map,
        )

    # Gate 4: Minimum separation over runner-up class.
    if runner_up_margin < model.min_runner_up_margin_bp:
        return _abstain_result(
            score_bp=best_score,
            margin_bp=best_margin_vs_benign,
            runner_up_margin_bp=runner_up_margin,
            signals_matched=matched_names,
            reason="ambiguous_runner_up_margin",
            diagnostic_scores_bp=all_scores_map,
        )

    return ClassificationResult(
        type=best_class,
        produce_investigation_lead=True,
        investigation=model.investigations[best_class].to_dict(),
        score_bp=best_score,
        margin_bp=best_margin_vs_benign,
        runner_up={"type": runner_up_class, "score_bp": second_score},
        runner_up_margin_bp=runner_up_margin,
        signals_matched=matched_names,
        reason="calibrated_threshold_passed",
        top_candidate=best_class,
        all_scores_bp=all_scores_map,
        diagnostic_scores_bp=all_scores_map,
    )


def classify_signals(
    report_or_view: Any,
    model: CalibratedModel,
    *,
    repack_identity: Any = None,
    is_hardened: bool | None = None,
    runtime_c2_confirmed: bool | None = None,
    implant_attributed: bool | None = None,
) -> ClassificationResult:
    """Extract report signals and run exact int64 calibrated classification."""
    features = extract_signal_features(
        report_or_view,
        repack_identity=repack_identity,
        is_hardened=is_hardened,
        runtime_c2_confirmed=runtime_c2_confirmed,
        implant_attributed=implant_attributed,
    )
    return classify_feature_vector(features, model)
